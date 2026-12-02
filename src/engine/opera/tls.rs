//! TLS configs and a tiny HTTP/1.1 client: just what the SurfEasy API and DNS-over-HTTPS need.
//! (No reqwest here so the same code builds on Android too.)

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{client::TlsStream, TlsConnector};

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    static P: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    P.get_or_init(|| Arc::new(rustls::crypto::ring::default_provider())).clone()
}

fn roots() -> RootCertStore {
    let mut r = RootCertStore::empty();
    r.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    r
}

/// Normal verification against the Mozilla roots (used for DNS-over-HTTPS).
pub fn std_config() -> Arc<ClientConfig> {
    static C: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    C.get_or_init(|| {
        Arc::new(
            ClientConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .expect("tls versions")
                .with_root_certificates(roots())
                .with_no_client_auth(),
        )
    })
    .clone()
}

/// Opera's proxies: the chain is verified against the real name (`eu5.sec-tunnel.com`) but **no SNI is sent**
/// (rustls verifies against the `ServerName` given to `connect`, and `enable_sni = false` keeps it off the wire).
pub fn proxy_config() -> Arc<ClientConfig> {
    static C: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    C.get_or_init(|| {
        let mut c = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_root_certificates(roots())
            .with_no_client_auth();
        c.enable_sni = false;
        Arc::new(c)
    })
    .clone()
}

#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The SurfEasy API endpoint uses a certificate that doesn't validate (the original engine skips verification
/// there too, and sends no SNI). Nothing secret travels over it: throw-away anonymous credentials, and the
/// proxy hosts it returns are only trusted when they end in `.sec-tunnel.com` and pass real verification.
pub fn api_config() -> Arc<ClientConfig> {
    static C: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    C.get_or_init(|| {
        let mut c = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny(provider())))
            .with_no_client_auth();
        c.enable_sni = false;
        Arc::new(c)
    })
    .clone()
}

pub async fn connect(
    addr: SocketAddr,
    cfg: Arc<ClientConfig>,
    name: ServerName<'static>,
    secs: u64,
) -> Result<TlsStream<TcpStream>, String> {
    connect_via(None, addr, cfg, name, secs).await
}

/// SOCKS5 CONNECT (by IP) through a local proxy, e.g. a Tor instance that is only there to reach Opera's API.
async fn socks_tcp(port: u16, addr: SocketAddr, d: Duration) -> Result<TcpStream, String> {
    let work = async {
        let e = |x: std::io::Error| x.to_string();
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.map_err(e)?;
        s.write_all(&[5, 1, 0]).await.map_err(e)?;
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await.map_err(e)?;
        if r != [5, 0] {
            return Err("SOCKS handshake failed".to_string());
        }
        let mut req = vec![5u8, 1, 0];
        match addr.ip() {
            std::net::IpAddr::V4(a) => {
                req.push(1);
                req.extend_from_slice(&a.octets());
            }
            std::net::IpAddr::V6(a) => {
                req.push(4);
                req.extend_from_slice(&a.octets());
            }
        }
        req.extend_from_slice(&addr.port().to_be_bytes());
        s.write_all(&req).await.map_err(e)?;
        let mut h = [0u8; 4];
        s.read_exact(&mut h).await.map_err(e)?;
        if h[1] != 0 {
            return Err(format!("the proxy refused the stream (code {})", h[1]));
        }
        let skip = match h[3] {
            1 => 6,
            4 => 18,
            3 => {
                let mut l = [0u8; 1];
                s.read_exact(&mut l).await.map_err(e)?;
                l[0] as usize + 2
            }
            _ => return Err("bad SOCKS reply".to_string()),
        };
        let mut junk = vec![0u8; skip];
        s.read_exact(&mut junk).await.map_err(e)?;
        Ok(s)
    };
    timeout(d, work).await.map_err(|_| format!("{addr}: connect through the proxy timed out"))?
}

/// Like `connect`, but with `upstream = Some(port)` the TCP connection goes through that local SOCKS5 proxy.
/// With `upstream = None` and a relay chain switched on (Settings -> Advanced -> Relay) the connection goes through
/// the relay instead of straight out: every engine's own traffic (API calls, server tests, the data connection) uses
/// this function, so one line here puts all of it behind the relay.
pub async fn connect_via(
    upstream: Option<u16>,
    addr: SocketAddr,
    cfg: Arc<ClientConfig>,
    name: ServerName<'static>,
    secs: u64,
) -> Result<TlsStream<TcpStream>, String> {
    connect_direct(upstream.or_else(crate::engine::relay::port), addr, cfg, name, secs).await
}

/// `connect_via` without the relay: what the relay itself uses to find its own server.
pub async fn connect_direct(
    upstream: Option<u16>,
    addr: SocketAddr,
    cfg: Arc<ClientConfig>,
    name: ServerName<'static>,
    secs: u64,
) -> Result<TlsStream<TcpStream>, String> {
    let d = Duration::from_secs(secs);
    let tcp = match upstream {
        Some(port) => socks_tcp(port, addr, d).await?,
        None => timeout(d, TcpStream::connect(addr))
            .await
            .map_err(|_| format!("{addr}: connect timed out"))?
            .map_err(|e| format!("{addr}: {e}"))?,
    };
    let _ = tcp.set_nodelay(true);
    timeout(d, TlsConnector::from(cfg).connect(name, tcp))
        .await
        .map_err(|_| format!("{addr}: TLS handshake timed out"))?
        .map_err(|e| format!("{addr}: TLS: {e}"))
}

pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    pub fn headers_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers.iter().filter(move |(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

fn dechunk(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        let Some(nl) = find(&data[i..], b"\r\n") else { break };
        let line = std::str::from_utf8(&data[i..i + nl]).unwrap_or("");
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).unwrap_or(0);
        i += nl + 2;
        if size == 0 {
            break;
        }
        let end = (i + size).min(data.len());
        out.extend_from_slice(&data[i..end]);
        i = end + 2;
    }
    out
}

/// One request, one response, `Connection: close`. The body is read to EOF (capped at 1 MiB).
pub async fn http<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> Result<Resp, String> {
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    let e = |x: std::io::Error| x.to_string();
    s.write_all(req.as_bytes()).await.map_err(e)?;
    if !body.is_empty() {
        s.write_all(body).await.map_err(e)?;
    }
    s.flush().await.map_err(e)?;

    let mut raw: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match s.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 1024 * 1024 {
                    break;
                }
            }
            // TLS peers that just close the socket (no close_notify) surface as UnexpectedEof.
            Err(x) if x.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => break,
            Err(x) => return Err(x.to_string()),
        }
    }
    let split = find(&raw, b"\r\n\r\n").ok_or("incomplete HTTP response")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or("bad HTTP status line")?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string())))
        .collect();
    let mut body = raw[split + 4..].to_vec();
    let chunked = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked"));
    if chunked {
        body = dechunk(&body);
    } else if let Some(n) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
    {
        body.truncate(n);
    }
    Ok(Resp { status, headers, body })
}
