//! MITM engine: a local SOCKS5 proxy that terminates TLS with a locally
//! generated CA and connects upstream using a benign SNI while keeping the real
//! HTTP Host header. This keeps the firewall-visible handshake looking normal
//! (no fragmentation) while routing by Host on the upstream frontend.
//!
//! Certs are generated on first run and the CA is installed into the OS trust
//! store on a best-effort basis (Linux, Windows, Android).

use super::Say;
use rcgen::{BasicConstraints, CertificateParams, DnType, DnValue, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub struct Instance {
    pub socks_port: u16,
    alive: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl Instance {
    pub async fn start(store: &super::store::Store, say: Say<'_>) -> Result<Self, String> {
        let dir = store.root().join("mitm");
        std::fs::create_dir_all(&dir).map_err(|e| format!("Can't create MITM dir ({e})"))?;

        say("Preparing MITM certificate authority…".into());
        let ca = Arc::new(Ca::load_or_create(&dir)?);
        say("Installing CA certificate…".into());
        install_ca(&ca.cert_pem, &dir);

        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| format!("Can't open local MITM port ({e})"))?;
        let socks_port = listener.local_addr().map_err(|e| e.to_string())?.port();

        let (stop_tx, stop_rx) = watch::channel(false);
        let alive = Arc::new(AtomicBool::new(true));
        let serve = tokio::spawn(serve(listener, ca, stop_rx, alive.clone()));
        Ok(Self { socks_port, alive, stop: stop_tx, tasks: vec![serve] })
    }

    pub fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed) && self.tasks.iter().all(|t| !t.is_finished())
    }

    pub fn label(&self) -> String {
        "MITM · benign SNI".to_string()
    }

    pub async fn stop(self) {
        let _ = self.stop.send(true);
        for t in self.tasks {
            let _ = t.await;
        }
    }
}

// ---------------------------------------------------------------- CA / certs

struct Ca {
    issuer: Issuer<'static, KeyPair>,
    cert_pem: String,
    leaf_key: KeyPair,
    cache: Mutex<HashMap<String, Arc<rustls::ServerConfig>>>,
}

impl Ca {
    fn load_or_create(dir: &Path) -> Result<Self, String> {
        let ca_cert_path = dir.join("ca.crt");
        let ca_key_path = dir.join("ca.key");
        let leaf_key_path = dir.join("leaf.key");

        let (cert_pem, key_pem) = if ca_cert_path.exists() && ca_key_path.exists() {
            let cert = std::fs::read_to_string(&ca_cert_path).map_err(|e| e.to_string())?;
            let key = std::fs::read_to_string(&ca_key_path).map_err(|e| e.to_string())?;
            (cert, key)
        } else {
            let mut params = CertificateParams::default();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.distinguished_name.push(DnType::CommonName, DnValue::Utf8String("X-VPN MITM CA".into()));
            params.distinguished_name.push(DnType::OrganizationName, DnValue::Utf8String("X-VPN".into()));
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
            let key = KeyPair::generate().map_err(|e| e.to_string())?;
            let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
            let cert_pem = cert.pem();
            let key_pem = key.serialize_pem();
            let _ = std::fs::write(&ca_cert_path, &cert_pem);
            let _ = std::fs::write(&ca_key_path, &key_pem);
            (cert_pem, key_pem)
        };

        let leaf_key_pem = if leaf_key_path.exists() {
            std::fs::read_to_string(&leaf_key_path).map_err(|e| e.to_string())?
        } else {
            let k = KeyPair::generate().map_err(|e| e.to_string())?;
            let pem = k.serialize_pem();
            let _ = std::fs::write(&leaf_key_path, &pem);
            pem
        };

        let ca_key = KeyPair::from_pem(&key_pem).map_err(|e| format!("CA key: {e}"))?;
        let cert_pem_static: &'static str = Box::leak(cert_pem.clone().into_boxed_str());
        let issuer = Issuer::from_ca_cert_pem(cert_pem_static, ca_key).map_err(|e| format!("CA cert: {e}"))?;
        let leaf_key = KeyPair::from_pem(&leaf_key_pem).map_err(|e| format!("leaf key: {e}"))?;

        Ok(Self { issuer, cert_pem, leaf_key, cache: Mutex::new(HashMap::new()) })
    }

    fn server_config(&self, host: &str) -> Result<Arc<rustls::ServerConfig>, String> {
        if let Some(cfg) = self.cache.lock().unwrap().get(host).cloned() {
            return Ok(cfg);
        }
        let mut params = CertificateParams::new(vec![host.to_string()]).map_err(|e| e.to_string())?;
        params.distinguished_name.push(DnType::CommonName, DnValue::Utf8String(host.to_string()));
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        // Use the shared leaf key so we don't generate a key per host.
        let cert = params.signed_by(&self.leaf_key, &self.issuer).map_err(|e| e.to_string())?;
        let cert_der = cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(self.leaf_key.serialize_der().into());

        let mut cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .map_err(|e| e.to_string())?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let cfg = Arc::new(cfg);
        self.cache.lock().unwrap().insert(host.to_string(), cfg.clone());
        Ok(cfg)
    }
}

// ---------------------------------------------------------------- CA install

fn install_ca(cert_pem: &str, dir: &Path) {
    let cert_path = dir.join("ca.crt");
    let _ = std::fs::write(&cert_path, cert_pem);

    #[cfg(target_os = "linux")]
    install_ca_linux(&cert_path, cert_pem);

    #[cfg(target_os = "windows")]
    install_ca_windows(&cert_path);

    #[cfg(target_os = "android")]
    install_ca_android(&cert_path, cert_pem);

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "android")))]
    let _ = (&cert_path, cert_pem);
}

#[cfg(target_os = "linux")]
fn install_ca_linux(cert_path: &Path, _cert_pem: &str) {
    // System trust (requires privileges; best effort).
    let sys = Path::new("/usr/local/share/ca-certificates/x-vpn-mitm-ca.crt");
    if !sys.exists() {
        let _ = std::process::Command::new("pkexec")
            .args(["sh", "-c", &format!(
                "cp '{}' '{}' && update-ca-certificates || trust anchor --store '{}'",
                cert_path.display(), sys.display(), cert_path.display()
            )])
            .status();
    }
    // NSS DBs for Chromium/Firefox (user-level, no root).
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        let mut dbs = vec![home.join(".pki/nssdb")];
        // Firefox profiles
        let ff = home.join(".mozilla/firefox");
        if let Ok(rd) = std::fs::read_dir(&ff) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() { dbs.push(p); }
            }
        }
        for db in dbs {
            if !db.exists() { continue; }
            let dbarg = format!("sql:{}", db.display());
            let status = std::process::Command::new("certutil")
                .args(["-d", &dbarg, "-A", "-t", "C,,", "-n", "X-VPN MITM CA", "-i"])
                .arg(cert_path)
                .status();
            if let Ok(s) = status {
                if s.success() { eprintln!("[mitm] installed CA in NSS {dbarg}"); }
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn install_ca_windows(cert_path: &Path) {
    let _ = std::process::Command::new("certutil")
        .args(["-user", "-addstore", "Root"])
        .arg(cert_path)
        .creation_flags(0x08000000) // CREATE_NO_WINDOW
        .status();
}

#[cfg(target_os = "android")]
fn install_ca_android(cert_path: &Path, cert_pem: &str) {
    // Android apps cannot silently install a CA. Write it to a well-known place
    // and ask the platform to open the cert installer if available.
    let _ = std::fs::write(cert_path, cert_pem);
    if let Some(ctx) = crate::platform::android::files_dir() {
        let dest = ctx.join("x-vpn-mitm-ca.crt");
        let _ = std::fs::write(dest, cert_pem);
    }
}

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

// ---------------------------------------------------------------- TLS client (no verify, benign SNI)

#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

fn client_connector() -> TlsConnector {
    let mut cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

// ---------------------------------------------------------------- DNS over TCP

fn is_sinkhole(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || o[0] == 127 || o[0] == 0
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 169 && o[1] == 254)
}

async fn dns_query_tcp(host: &str, resolver: SocketAddr) -> Option<Ipv4Addr> {
    let mut q = Vec::new();
    q.extend_from_slice(&0x5a5bu16.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 { return None; }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());

    let mut s = timeout(Duration::from_secs(3), TcpStream::connect(resolver)).await.ok()?.ok()?;
    let _ = s.write_all(&(q.len() as u16).to_be_bytes()).await;
    s.write_all(&q).await.ok()?;
    let mut lb = [0u8; 2];
    timeout(Duration::from_secs(4), s.read_exact(&mut lb)).await.ok()?.ok()?;
    let mut resp = vec![0u8; u16::from_be_bytes(lb) as usize];
    timeout(Duration::from_secs(4), s.read_exact(&mut resp)).await.ok()?.ok()?;

    let mut p = 12usize;
    let qd = u16::from_be_bytes([*resp.get(4)?, *resp.get(5)?]) as usize;
    let an = u16::from_be_bytes([*resp.get(6)?, *resp.get(7)?]) as usize;
    for _ in 0..qd { p = skip_name(&resp, p)?; p += 4; }
    for _ in 0..an {
        p = skip_name(&resp, p)?;
        if p + 10 > resp.len() { return None; }
        let ty = u16::from_be_bytes([resp[p], resp[p + 1]]);
        let rdlen = u16::from_be_bytes([resp[p + 8], resp[p + 9]]) as usize;
        p += 10;
        if ty == 1 && rdlen == 4 && p + 4 <= resp.len() {
            return Some(Ipv4Addr::new(resp[p], resp[p + 1], resp[p + 2], resp[p + 3]));
        }
        p += rdlen;
    }
    None
}

fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    for _ in 0..128 {
        let len = *buf.get(pos)? as usize;
        if len & 0xC0 == 0xC0 { return Some(pos + 2); }
        if len == 0 { return Some(pos + 1); }
        pos += 1 + len;
    }
    None
}

async fn resolve(host: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() { return Some(ip); }
    for r in ["1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"] {
        let addr: SocketAddr = r.parse().ok()?;
        if let Some(ip) = dns_query_tcp(host, addr).await {
            if !is_sinkhole(ip) { return Some(ip); }
        }
    }
    // fallback to system DNS
    let addrs = tokio::net::lookup_host((host, 443u16)).await.ok()?;
    for a in addrs {
        if let SocketAddr::V4(v4) = a {
            let ip = *v4.ip();
            if !is_sinkhole(ip) { return Some(ip); }
        }
    }
    None
}

fn benign_sni(host: &str) -> &'static str {
    let h = host.to_ascii_lowercase();
    if h.contains("google")
        || h.contains("youtube")
        || h.contains("ytimg")
        || h.contains("ggpht")
        || h.contains("gvt1")
        || h.contains("gstatic")
        || h.contains("googlevideo")
        || h.contains("googleapis")
        || h.contains("googletagmanager")
        || h.contains("doubleclick")
        || h.contains("blogger")
    {
        "www.google.com"
    } else {
        "example.com"
    }
}

// ---------------------------------------------------------------- SOCKS5 server

async fn serve(listener: TcpListener, ca: Arc<Ca>, mut stop: watch::Receiver<bool>, alive: Arc<AtomicBool>) {
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            r = listener.accept() => {
                let (s, _) = match r {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let ca = ca.clone();
                let alive = alive.clone();
                tokio::spawn(async move {
                    if handle_socks5(s, ca).await.is_err() {
                        // connection-level errors are normal
                    }
                    // keep alive flag true as long as listener runs; individual conn errors don't kill engine
                    let _ = alive;
                });
            }
        }
    }
    alive.store(false, Ordering::Relaxed);
}

async fn handle_socks5(mut client: TcpStream, ca: Arc<Ca>) -> Result<(), String> {
    let e = |x: io::Error| x.to_string();
    // greeting
    let mut h = [0u8; 2];
    timeout(Duration::from_secs(10), client.read_exact(&mut h)).await.map_err(|_| "socks hello timeout".to_string())?.map_err(e)?;
    if h[0] != 0x05 { return Err("not socks5".into()); }
    let nmethods = h[1] as usize;
    let mut methods = vec![0u8; nmethods];
    timeout(Duration::from_secs(10), client.read_exact(&mut methods)).await.map_err(|_| "socks methods timeout".to_string())?.map_err(e)?;
    // no auth
    client.write_all(&[0x05, 0x00]).await.map_err(e)?;

    // request
    let mut req = [0u8; 4];
    timeout(Duration::from_secs(10), client.read_exact(&mut req)).await.map_err(|_| "socks req timeout".to_string())?.map_err(e)?;
    if req[0] != 0x05 || req[1] != 0x01 {
        let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0,0,0,0, 0,0]).await;
        return Err("unsupported socks command".into());
    }
    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await.map_err(e)?;
            Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).to_string()
        }
        0x03 => {
            let mut l = [0u8; 1];
            client.read_exact(&mut l).await.map_err(e)?;
            let mut buf = vec![0u8; l[0] as usize];
            client.read_exact(&mut buf).await.map_err(e)?;
            String::from_utf8_lossy(&buf).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await.map_err(e)?;
            // IPv6 - format as address; benign SNI path may not help, but try.
            let segs: Vec<u16> = ip.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            format!("{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}",
                segs[0],segs[1],segs[2],segs[3],segs[4],segs[5],segs[6],segs[7])
        }
        _ => {
            let _ = client.write_all(&[0x05, 0x08, 0x00, 0x01, 0,0,0,0, 0,0]).await;
            return Err("bad atyp".into());
        }
    };
    let mut pb = [0u8; 2];
    client.read_exact(&mut pb).await.map_err(e)?;
    let port = u16::from_be_bytes(pb);

    // reply success (bound addr irrelevant)
    client.write_all(&[0x05, 0x00, 0x00, 0x01, 127,0,0,1, 0,0]).await.map_err(e)?;

    if port == 443 {
        if let Err(err) = handle_mitm_tls(client, ca, &host).await {
            eprintln!("[mitm] {host}:{port} {err}");
        }
    } else {
        if let Err(err) = handle_tunnel(client, &host, port).await {
            eprintln!("[mitm] tunnel {host}:{port} {err}");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- MITM TLS handler

async fn handle_mitm_tls(client: TcpStream, ca: Arc<Ca>, host: &str) -> Result<(), String> {
    let server_cfg = ca.server_config(host)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let mut browser = timeout(Duration::from_secs(15), acceptor.accept(client))
        .await
        .map_err(|_| "TLS accept timeout".to_string())?
        .map_err(|e| format!("TLS accept: {e}"))?;

    loop {
        let headers = match read_http_headers(&mut browser).await {
            Ok(Some(h)) => h,
            Ok(None) => return Ok(()),
            Err(e) => return Err(e),
        };
        let text = String::from_utf8_lossy(&headers);
        let content_len: usize = text
            .lines()
            .find_map(|l| {
                let lower = l.to_ascii_lowercase();
                lower.strip_prefix("content-length:")
                    .and_then(|v| v.trim().parse().ok())
            })
            .unwrap_or(0);

        let mut request = rewrite_request(&headers, host);
        if content_len > 0 {
            let mut body = vec![0u8; content_len];
            timeout(Duration::from_secs(30), browser.read_exact(&mut body))
                .await
                .map_err(|_| "body read timeout".to_string())?
                .map_err(|e| e.to_string())?;
            request.extend_from_slice(&body);
        }

        let sni = benign_sni(host);
        let upstream = match connect_upstream(host, sni).await {
            Ok(u) => u,
            Err(e) => {
                let _ = browser.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n").await;
                return Err(e);
            }
        };
        let (mut ur, mut uw) = tokio::io::split(upstream);
        if uw.write_all(&request).await.is_err() {
            return Err("upstream write failed".into());
        }
        let _ = uw.flush().await;

        // Pipe response back to browser until upstream closes.
        let mut buf = [0u8; 16384];
        loop {
            let n = match timeout(Duration::from_secs(60), ur.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => n,
                Ok(Err(_)) | Err(_) => break,
            };
            if browser.write_all(&buf[..n]).await.is_err() {
                return Err("browser write failed".into());
            }
        }
        let _ = browser.flush().await;
        // HTTP/1.1 keep-alive: loop to read next request on browser TLS.
        // If upstream closed, we can still serve next request on a new upstream conn.
    }
}

async fn read_http_headers<S: AsyncReadExt + Unpin>(stream: &mut S) -> Result<Option<Vec<u8>>, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut b = [0u8; 1];
    while buf.len() < 65536 {
        let n = match timeout(Duration::from_secs(60), stream.read(&mut b)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return if buf.is_empty() { Ok(None) } else { Err("header timeout".into()) },
        };
        if n == 0 { return if buf.is_empty() { Ok(None) } else { Err("eof in headers".into()) }; }
        buf.push(b[0]);
        if buf.ends_with(b"\r\n\r\n") { return Ok(Some(buf)); }
    }
    Err("headers too large".into())
}

fn rewrite_request(raw: &[u8], host: &str) -> Vec<u8> {
    let text = String::from_utf8_lossy(raw).to_string();
    let mut out: Vec<String> = Vec::new();
    let mut has_connection = false;
    for (i, line) in text.split("\r\n").enumerate() {
        if i == 0 {
            out.push(line.to_string());
        } else if line.to_ascii_lowercase().starts_with("host:") {
            out.push(format!("Host: {host}"));
        } else if line.to_ascii_lowercase().starts_with("connection:") {
            out.push("Connection: close".to_string());
            has_connection = true;
        } else if line.to_ascii_lowercase().starts_with("proxy-") {
            // drop
        } else {
            out.push(line.to_string());
        }
    }
    if !has_connection {
        if let Some(pos) = out.iter().rposition(|l| l.is_empty()) {
            out.insert(pos, "Connection: close".to_string());
        }
    }
    out.join("\r\n").into_bytes()
}

async fn connect_upstream(host: &str, sni: &str) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let ip = resolve(host).await.ok_or_else(|| format!("resolve failed for {host}"))?;
    let addr = SocketAddr::from((ip, 443u16));
    let tcp = timeout(Duration::from_secs(10), TcpStream::connect(addr))
        .await
        .map_err(|_| format!("connect timeout {addr}"))?
        .map_err(|e| format!("connect {addr}: {e}"))?;

    let connector = client_connector();
    let server_name = ServerName::try_from(sni.to_string()).map_err(|e| e.to_string())?;
    let tls = timeout(Duration::from_secs(15), connector.connect(server_name, tcp))
        .await
        .map_err(|_| "upstream TLS timeout".to_string())?
        .map_err(|e| format!("upstream TLS: {e}"))?;
    Ok(tls)
}

// ---------------------------------------------------------------- Plain tunnel (non-443)

async fn handle_tunnel(mut client: TcpStream, host: &str, port: u16) -> Result<(), String> {
    let ip = resolve(host).await.ok_or_else(|| format!("resolve failed for {host}"))?;
    let addr = SocketAddr::from((ip, port));
    let mut upstream = timeout(Duration::from_secs(10), TcpStream::connect(addr))
        .await
        .map_err(|_| format!("connect timeout {addr}"))?
        .map_err(|e| format!("connect {addr}: {e}"))?;

    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = upstream.split();
    let c2u = tokio::io::copy(&mut cr, &mut uw);
    let u2c = tokio::io::copy(&mut ur, &mut cw);
    let _ = tokio::try_join!(c2u, u2c);
    Ok(())
}

// ---------------------------------------------------------------- Verify

pub async fn verify(port: u16) -> Result<Duration, String> {
    let t = std::time::Instant::now();
    // Simple HTTP check through our SOCKS5 tunnel (port 80, no TLS MITM needed).
    let mut s = timeout(Duration::from_secs(10), TcpStream::connect(("127.0.0.1", port)))
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|e| e.to_string())?;
    // SOCKS5 greeting
    s.write_all(&[0x05, 0x01, 0x00]).await.map_err(|e| e.to_string())?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.map_err(|e| e.to_string())?;
    if r != [0x05, 0x00] { return Err("SOCKS handshake failed".into()); }
    let host = b"cp.cloudflare.com";
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&80u16.to_be_bytes());
    s.write_all(&req).await.map_err(|e| e.to_string())?;
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await.map_err(|e| e.to_string())?;
    if h[1] != 0x00 { return Err(format!("SOCKS connect failed ({})", h[1])); }
    // drain bound addr
    let skip = match h[3] { 0x01 => 6, 0x04 => 18, 0x03 => { let mut l=[0u8;1]; s.read_exact(&mut l).await.map_err(|e|e.to_string())?; l[0] as usize + 2 }, _ => 0 };
    if skip > 0 { let mut junk = vec![0u8; skip]; s.read_exact(&mut junk).await.map_err(|e| e.to_string())?; }
    let http = b"GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n";
    s.write_all(http).await.map_err(|e| e.to_string())?;
    let mut buf = [0u8; 128];
    let n = timeout(Duration::from_secs(10), s.read(&mut buf)).await.map_err(|_| "read timeout".to_string())?.map_err(|e| e.to_string())?;
    let head = String::from_utf8_lossy(&buf[..n]);
    if head.contains(" 204") || head.contains(" 200") || head.starts_with("HTTP/") {
        Ok(t.elapsed())
    } else {
        Err("unexpected response".into())
    }
}
