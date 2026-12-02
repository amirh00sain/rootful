//! MITM engine: a local SOCKS5 proxy that terminates TLS with a locally
//! generated CA and connects upstream using a benign SNI while keeping the real
//! HTTP Host header. This keeps the firewall-visible handshake looking normal
//! (no obvious target in the handshake) while routing by Host on the upstream frontend.
//!
//! `assets/mitm-domainfronting.json` is the three v25 Xray profiles merged into
//! one, plus an `xvpn` section the Rust engine reads directly:
//!   * ~380 concrete domains in seven lists (Google, Fastly/GitHub, Meta, X,
//!     Cloudflare, direct/bypass, blocked), expanded from the geosite/geoip
//!     aliases used by the original routing rules;
//!   * ordered routes that pick, per host, the **DNS** (DoH, system, or one of
//!     the redirect IP sets), the benign **SNI** (`fromMitM` = the real host)
//!     and the preferred **fragmentation shape** (`oob` / `fragA` / `fragB` /
//!     `race`);
//!   * all three shapes themselves, with ClientHello split lengths/delays.
//!
//! The routing lists are editable at runtime: put a `profile.json` with the same
//! schema in `<config>/x-vpn/mitm/` to override the embedded one without a rebuild.
//! The preferred shape gets an 80 ms head start, then the others race; the winner
//! is remembered. IPs are cached and one upstream HTTP/1.1 connection is reused
//! for the lifetime of a client TLS connection.
//!
//! Certs are generated on first run. On Android the CA is handed to the system
//! installer through an intent (user consent, no root). Apps that don't trust
//! user CAs fall back to a plain TCP tunnel, so they still work.
//!
//! docs: docs/NOTES.md, assets/mitm-domainfronting.json

use super::Say;
use rcgen::{BasicConstraints, CertificateParams, DnType, DnValue, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde::Deserialize;
use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    io,
    net::Ipv4Addr,
    path::Path,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

// ---------------------------------------------------------------- merged profile

/// The merged Xray profile, plus the small section the Rust engine reads.
const PROFILE_JSON: &str = include_str!("../../../assets/mitm-domainfronting.json");

#[derive(Deserialize)]
struct ProfileFile {
    #[serde(default)]
    xvpn: XvpnSection,
}

#[derive(Default, Deserialize)]
struct XvpnSection {
    #[serde(default)]
    upstream: UpstreamCfg,
    #[serde(default)]
    routing: RoutingCfg,
}

/// Domain lists, DNS alias IPs and the ordered per-host routing table.
#[derive(Deserialize)]
struct RoutingCfg {
    #[serde(default)]
    lists: HashMap<String, Vec<String>>,
    #[serde(default)]
    dns_hosts: HashMap<String, Vec<String>>,
    #[serde(default)]
    routes: Vec<RouteCfg>,
}

#[derive(Clone, Deserialize)]
struct RouteCfg {
    #[serde(default)]
    id: String,
    #[serde(default)]
    domains: Vec<String>,
    /// `block`, `direct` or `repack` (default).
    #[serde(default)]
    action: String,
    /// Benign SNI, or `fromMitM` / empty for the original host.
    #[serde(default)]
    sni: String,
    /// `doh`, `system`, or a key from `dns_hosts` (e.g. `fastly.redirect`).
    #[serde(default)]
    dns: String,
    /// Shape id, or `race` / empty for all three.
    #[serde(default)]
    shape: String,
    /// Names accepted from the upstream certificate (informational; we use NoVerify).
    #[allow(dead_code)]
    #[serde(default)]
    certs: Vec<String>,
}

impl Default for RoutingCfg {
    fn default() -> Self {
        Self {
            lists: HashMap::new(),
            dns_hosts: HashMap::new(),
            routes: vec![RouteCfg {
                id: "default".into(), domains: vec!["*".into()], action: "repack".into(),
                sni: "fromMitM".into(), dns: "doh".into(), shape: "race".into(), certs: vec![],
            }],
        }
    }
}

#[derive(Clone, Deserialize)]
struct UpstreamCfg {
    #[serde(default = "d_connect")]
    connect_timeout_ms: u64,
    #[serde(default = "d_handshake")]
    handshake_timeout_ms: u64,
    #[serde(default = "d_read")]
    read_timeout_ms: u64,
    #[serde(default = "d_ttl")]
    dns_ttl_sec: u64,
    #[serde(default = "d_eyeballs")]
    #[allow(dead_code)] // documented in the profile, not needed by TCP connect here
    happy_eyeballs_delay_ms: u64,
    #[serde(default = "d_headstart")]
    winner_headstart_ms: u64,
    #[serde(default = "d_buf")]
    buffer_bytes: usize,
    #[serde(default)]
    tcp_nodelay: bool,
    #[serde(default)]
    shapes: Vec<ShapeCfg>,
    #[serde(default)]
    sni: Vec<SniCfg>,
}

#[derive(Clone, Deserialize)]
struct ShapeCfg {
    #[serde(default)]
    id: String,
    /// TCP out-of-band marker. `oob_urgent` is opt-in; see the profile notes.
    #[serde(default)]
    oob: bool,
    #[serde(default)]
    oob_urgent: bool,
    #[serde(default)]
    hello: Option<FragCfg>,
    #[serde(default)]
    rest: Option<FragCfg>,
}

#[derive(Clone, Deserialize)]
struct FragCfg {
    #[serde(default)]
    lengths: Vec<usize>,
    #[serde(default)]
    delays_ms: Vec<u64>,
    #[serde(default)]
    max_split: usize,
}

#[derive(Clone, Deserialize)]
struct SniCfg {
    #[serde(default)]
    contains: Vec<String>,
    #[serde(default = "d_sni")]
    name: String,
}

fn d_connect() -> u64 { 10_000 }
fn d_handshake() -> u64 { 15_000 }
fn d_read() -> u64 { 60_000 }
fn d_ttl() -> u64 { 300 }
fn d_eyeballs() -> u64 { 300 }
fn d_headstart() -> u64 { 80 }
fn d_buf() -> usize { 65_536 }
fn d_sni() -> String { "example.com".to_string() }

impl Default for UpstreamCfg {
    fn default() -> Self {
        Self {
            connect_timeout_ms: d_connect(),
            handshake_timeout_ms: d_handshake(),
            read_timeout_ms: d_read(),
            dns_ttl_sec: d_ttl(),
            happy_eyeballs_delay_ms: d_eyeballs(),
            winner_headstart_ms: d_headstart(),
            buffer_bytes: d_buf(),
            tcp_nodelay: true,
            shapes: vec![
                ShapeCfg { id: "oob".into(), oob: true, oob_urgent: false,
                    hello: Some(FragCfg { lengths: vec![43], delays_ms: vec![30], max_split: 2 }),
                    rest: Some(FragCfg { lengths: vec![43], delays_ms: vec![30], max_split: 2 }) },
                ShapeCfg { id: "fragA".into(), oob: false, oob_urgent: false,
                    hello: Some(FragCfg { lengths: vec![6, 32, 1], delays_ms: vec![0, 0, 0], max_split: 0 }),
                    rest: Some(FragCfg { lengths: vec![48, 1], delays_ms: vec![1, 1], max_split: 11 }) },
                ShapeCfg { id: "fragB".into(), oob: false, oob_urgent: false,
                    hello: Some(FragCfg { lengths: vec![0, 38, 1], delays_ms: vec![0, 0, 0], max_split: 0 }),
                    rest: Some(FragCfg { lengths: vec![48, 1], delays_ms: vec![1, 1], max_split: 11 }) },
            ],
            sni: vec![
                SniCfg { contains: vec!["google", "youtube", "ytimg", "ggpht", "gvt1", "gstatic",
                    "googlevideo", "googleapis", "googletagmanager", "doubleclick", "blogger"].into_iter().map(String::from).collect(),
                    name: "www.google.com".into() },
                SniCfg { contains: vec![], name: "example.com".into() },
            ],
        }
    }
}

/// The embedded profile, or `<mitm-dir>/profile.json` when the user supplied one.
fn load_profile(dir: Option<&Path>) -> (UpstreamCfg, RoutingCfg) {
    let text = dir
        .and_then(|d| std::fs::read_to_string(d.join("profile.json")).ok())
        .unwrap_or_else(|| PROFILE_JSON.to_string());
    match serde_json::from_str::<ProfileFile>(&text) {
        Ok(p) if !p.xvpn.upstream.shapes.is_empty() => (p.xvpn.upstream, p.xvpn.routing),
        Ok(_) => (UpstreamCfg::default(), RoutingCfg::default()),
        Err(_) => (UpstreamCfg::default(), RoutingCfg::default()),
    }
}

/// Xray-style domain matcher: `domain:x` (x and its subdomains), `full:x` (exact),
/// `list:name` (expand a list from the profile), `*` (catch-all), bare = `domain:x`.
fn domain_matches(host: &str, pattern: &str, lists: &HashMap<String, Vec<String>>) -> bool {
    let p = pattern.trim();
    if p.is_empty() { return false; }
    if p == "*" { return true; }
    if let Some(name) = p.strip_prefix("list:") {
        return lists.get(name).map(|v| v.iter().any(|x| domain_matches(host, x, lists))).unwrap_or(false);
    }
    if let Some(name) = p.strip_prefix("full:") {
        return host.eq_ignore_ascii_case(name);
    }
    let base = p.strip_prefix("domain:").unwrap_or(p);
    host.eq_ignore_ascii_case(base)
        || (host.len() > base.len()
            && host.as_bytes()[host.len() - base.len() - 1] == b'.'
            && host[host.len() - base.len()..].eq_ignore_ascii_case(base))
}

/// A bare host from the system resolver, used for direct/bypass and replay.
async fn resolve_system(host: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() { return Some(ip); }
    let addrs = tokio::net::lookup_host((host, 443u16)).await.ok()?;
    for a in addrs {
        if let std::net::SocketAddr::V4(v4) = a { return Some(*v4.ip()); }
    }
    None
}

// ---------------------------------------------------------------- engine

type Upstream = tokio_rustls::client::TlsStream<Fragmented>;

struct Core {
    cfg: UpstreamCfg,
    routing: RoutingCfg,
    connector: TlsConnector,
    dns: Mutex<HashMap<String, (Ipv4Addr, Instant)>>,
    /// Rotates through the IPv4 addresses of a DNS alias (happy-eyeballs-ish).
    dns_rr: AtomicUsize,
}

struct Engine {
    core: Arc<Core>,
    /// Index of the shape that answered first so far. `usize::MAX` = no winner yet.
    winner: AtomicUsize,
}

impl Engine {
    fn new(dir: Option<&Path>) -> Self {
        let (cfg, routing) = load_profile(dir);
        let mut tls = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            core: Arc::new(Core {
                cfg, routing, connector: TlsConnector::from(Arc::new(tls)),
                dns: Mutex::new(HashMap::new()), dns_rr: AtomicUsize::new(0),
            }),
            winner: AtomicUsize::new(usize::MAX),
        }
    }

    /// First matching route, or the catch-all route.
    fn route(&self, host: &str) -> RouteCfg {
        self.core.routing.routes.iter()
            .find(|r| r.domains.iter().any(|p| domain_matches(host, p, &self.core.routing.lists)))
            .cloned()
            .unwrap_or_else(|| RoutingCfg::default().routes.remove(0))
    }

    fn sni_for(&self, host: &str, route: &RouteCfg) -> String {
        if route.sni.is_empty() || route.sni.eq_ignore_ascii_case("frommitm") { host.to_string() }
        else { route.sni.clone() }
    }

    fn preferred_shape(&self, route: &RouteCfg) -> Option<usize> {
        if route.shape.is_empty() || route.shape.eq_ignore_ascii_case("race") { return None; }
        self.core.cfg.shapes.iter().position(|s| s.id.eq_ignore_ascii_case(&route.shape))
    }

    async fn resolve_for(&self, host: &str, mode: &str) -> Option<Ipv4Addr> {
        let mode = mode.trim();
        if mode.eq_ignore_ascii_case("system") {
            let key = format!("sys:{host}");
            let ttl = Duration::from_secs(self.core.cfg.dns_ttl_sec);
            if let Some((ip, at)) = self.core.dns.lock().unwrap().get(&key) {
                if at.elapsed() < ttl { return Some(*ip); }
            }
            let ip = resolve_system(host).await?;
            self.core.dns.lock().unwrap().insert(key, (ip, Instant::now()));
            return Some(ip);
        }
        if !mode.is_empty() && !mode.eq_ignore_ascii_case("doh") {
            if let Some(ips) = self.core.routing.dns_hosts.get(mode) {
                let v4: Vec<Ipv4Addr> = ips.iter().filter_map(|s| s.parse().ok()).collect();
                if !v4.is_empty() {
                    let i = self.core.dns_rr.fetch_add(1, Ordering::Relaxed) % v4.len();
                    return Some(v4[i]);
                }
            }
        }
        resolve_in(&self.core, host).await
    }

    async fn resolve_cached(&self, host: &str) -> Option<Ipv4Addr> {
        self.resolve_for(host, "doh").await
    }

    async fn connect_upstream(core: &Arc<Core>, host: &str, sni: &str, shape: &ShapeCfg, dns: &str) -> Result<Upstream, String> {
        let ip = if dns.eq_ignore_ascii_case("system") {
            resolve_system(host).await
        } else if !dns.is_empty() && !dns.eq_ignore_ascii_case("doh") {
            core.routing.dns_hosts.get(dns)
                .and_then(|ips| {
                    let v4: Vec<Ipv4Addr> = ips.iter().filter_map(|s| s.parse().ok()).collect();
                    if v4.is_empty() { None } else {
                        let i = core.dns_rr.fetch_add(1, Ordering::Relaxed) % v4.len();
                        Some(v4[i])
                    }
                })
        } else {
            resolve_in(core, host).await
        }.ok_or_else(|| format!("resolve failed for {host} ({dns})"))?;
        let addr = std::net::SocketAddr::from((ip, 443u16));
        let tcp = timeout(Duration::from_millis(core.cfg.connect_timeout_ms), TcpStream::connect(addr))
            .await.map_err(|_| format!("connect timeout {addr}"))?
            .map_err(|e| format!("connect {addr}: {e}"))?;
        if core.cfg.tcp_nodelay { let _ = tcp.set_nodelay(true); }

        #[cfg(unix)]
        let urgent = shape.oob && shape.oob_urgent;
        #[cfg(not(unix))]
        let urgent = false;

        // `dialMode: oob.0,0` from the Xray profile: the first small TCP write goes out on its own,
        // then a short pause, then the rest of the handshake. The real TCP urgent pointer is opt-in
        // (`oob_urgent`) because it needs SO_OOBINLINE on the far end; the segmentation is always on.
        let frag = Fragmented::new(tcp, shape.hello.clone(), shape.rest.clone(), urgent);
        let server_name = ServerName::try_from(sni.to_string()).map_err(|e| e.to_string())?;
        let tls = timeout(Duration::from_millis(core.cfg.handshake_timeout_ms), core.connector.connect(server_name, frag))
            .await.map_err(|_| "upstream TLS timeout".to_string())?
            .map_err(|e| format!("upstream TLS: {e}"))?;
        Ok(tls)
    }

    /// The route's preferred shape (or the remembered winner) gets a short head
    /// start; the rest still race, so a blocked shape never stalls the connect.
    async fn connect_best(&self, host: &str, sni: &str, dns: &str, preferred: Option<usize>) -> Result<Upstream, String> {
        let shapes = self.core.cfg.shapes.clone();
        if shapes.is_empty() { return Err("no upstream shapes in profile".into()); }
        let first = preferred.or_else(|| {
            let w = self.winner.load(Ordering::Relaxed);
            (w < shapes.len()).then_some(w)
        });
        if let Some(i) = first {
            if let Some(shape) = shapes.get(i) {
                let r = timeout(
                    Duration::from_millis(self.core.cfg.winner_headstart_ms),
                    Self::connect_upstream(&self.core, host, sni, shape, dns),
                ).await;
                if let Ok(Ok(stream)) = r { return Ok(stream); }
            }
        }

        let mut set = JoinSet::new();
        for (i, shape) in shapes.iter().enumerate() {
            let core = self.core.clone();
            let (h, s, sh, d) = (host.to_string(), sni.to_string(), shape.clone(), dns.to_string());
            set.spawn(async move { (i, Self::connect_upstream(&core, &h, &s, &sh, &d).await) });
        }
        let mut last_err = "all upstream shapes failed".to_string();
        while let Some(res) = set.join_next().await {
            match res {
                Ok((i, Ok(stream))) => {
                    set.abort_all();
                    self.winner.store(i, Ordering::Relaxed);
                    return Ok(stream);
                }
                Ok((_, Err(e))) => last_err = e,
                Err(e) => last_err = e.to_string(),
            }
        }
        // Unlisted/restricted sites usually have a benign SNI (e.g. example.com).
        // If every shape failed with it, retry once with the original host as SNI —
        // still fragmented — before giving up.
        if !sni.eq_ignore_ascii_case(host) {
            let idx = preferred.or(first).unwrap_or(0);
            if let Some(shape) = shapes.get(idx) {
                let r = timeout(
                    Duration::from_millis(self.core.cfg.connect_timeout_ms + self.core.cfg.handshake_timeout_ms),
                    Self::connect_upstream(&self.core, host, host, shape, dns),
                ).await;
                if let Ok(Ok(stream)) = r {
                    self.winner.store(idx, Ordering::Relaxed);
                    eprintln!("[mitm] {host} fell back to real SNI");
                    return Ok(stream);
                }
            }
        }
        // Xray's `noResponseFallbackDialerProxy`: when a host's own DNS/route
        // fails, try the same handshake against the CDN redirect IPs. This is
        // what lets many otherwise-unreachable sites open. Cloudflare routes by
        // the original host here, so use `host` as SNI (fromMitM).
        if dns.is_empty() || dns.eq_ignore_ascii_case("doh") {
            for alias in ["cloudflare.redirect", "fastly.redirect"] {
                let idx = preferred.or(first).unwrap_or(0);
                if let Some(shape) = shapes.get(idx) {
                    let r = timeout(
                        Duration::from_millis(self.core.cfg.connect_timeout_ms + self.core.cfg.handshake_timeout_ms),
                        Self::connect_upstream(&self.core, host, host, shape, alias),
                    ).await;
                    if let Ok(Ok(stream)) = r {
                        self.winner.store(idx, Ordering::Relaxed);
                        eprintln!("[mitm] {host} fell back to {alias}");
                        return Ok(stream);
                    }
                }
            }
        }
        Err(last_err)
    }

    fn label(&self) -> String {
        let names: Vec<&str> = self.core.cfg.shapes.iter().map(|s| s.id.as_str()).collect();
        let domains: usize = self.core.routing.lists.values().map(|v| v.len()).sum();
        format!("MITM · {} routes / {} domains · {} (fastest wins)",
            self.core.routing.routes.len(), domains, names.join(" + "))
    }
}

// ---------------------------------------------------------------- CA / certs

struct Ca {
    issuer: Issuer<'static, KeyPair>,
    cert_pem: String,
    cert_der: Vec<u8>,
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
        let mut rd = io::Cursor::new(cert_pem.as_bytes());
        let cert_der = rustls_pemfile::certs(&mut rd)
            .next()
            .transpose()
            .map_err(|e| e.to_string())?
            .map(|c| c.to_vec())
            .unwrap_or_default();

        Ok(Self { issuer, cert_pem, cert_der, leaf_key, cache: Mutex::new(HashMap::new()) })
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

fn install_ca(cert_pem: &str, cert_der: &[u8], dir: &Path) {
    let _ = cert_der; // used on Android only
    let cert_path = dir.join("ca.crt");
    let _ = std::fs::write(&cert_path, cert_pem);

    #[cfg(target_os = "linux")]
    install_ca_linux(&cert_path, cert_pem);

    #[cfg(target_os = "windows")]
    install_ca_windows(&cert_path);

    #[cfg(target_os = "android")]
    install_ca_android(&cert_path, cert_pem, cert_der);

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "android")))]
    let _ = (&cert_path, cert_pem, cert_der);
}

/// Settings button / first MITM connect: opens the system CA installer again on Android.
pub fn install_request(store: &super::store::Store) -> Result<(), String> {
    let dir = store.root().join("mitm");
    let _ = &dir;
    let cert_pem = std::fs::read_to_string(dir.join("ca.crt")).map_err(|_| "Connect with MITM once to create the CA".to_string())?;
    let mut rd = io::Cursor::new(cert_pem.as_bytes());
    let der = rustls_pemfile::certs(&mut rd)
        .next()
        .transpose()
        .map_err(|e| e.to_string())?
        .map(|c| c.to_vec())
        .ok_or_else(|| "CA certificate is unreadable".to_string())?;

    #[cfg(target_os = "android")]
    {
        crate::platform::android::ca_install("X-VPN MITM CA", &der)?;
        let _ = std::fs::write(dir.join("ca-install-requested"), b"1");
        Ok(())
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = der;
        Err("The certificate installer is only available on Android".into())
    }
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
    if let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) {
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
fn install_ca_android(cert_path: &Path, cert_pem: &str, cert_der: &[u8]) {
    // Keep a readable copy for the user and for tools that want to import it themselves.
    if let Some(ctx) = crate::platform::android::files_dir() {
        let dest = ctx.join("x-vpn-mitm-ca.crt");
        let _ = std::fs::write(dest, cert_pem);
    }
    // Ask once. The Settings button can open the installer again at any time.
    let marker = cert_path.with_file_name("ca-install-requested");
    if marker.exists() { return; }
    match crate::platform::android::ca_install("X-VPN MITM CA", cert_der) {
        Ok(()) => { let _ = std::fs::write(&marker, b"1"); }
        Err(e) => eprintln!("[mitm] CA install intent: {e}"),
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

// ---------------------------------------------------------------- TCP write shaping (merge / fragment / OOB)

#[cfg(unix)]
fn send_urgent(fd: i32, byte: u8) -> io::Result<usize> {
    unsafe {
        let n = libc::send(fd, [byte].as_ptr().cast(), 1, libc::MSG_OOB);
        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
    }
}

/// Splits the first write (the TLS ClientHello) and, optionally, the next one into
/// the packet sizes from the profile. Splitting doesn't change the byte stream —
/// only how it hits the wire — so this is safe with any TLS implementation.
struct Fragmented {
    inner: TcpStream,
    hello: Option<FragCfg>,
    rest: Option<FragCfg>,
    hello_done: bool,
    queue: VecDeque<Vec<u8>>,
    delays: VecDeque<u64>,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    urgent: bool,
    #[cfg(unix)]
    fd: i32,
}

impl Fragmented {
    #[cfg(unix)]
    fn new(inner: TcpStream, hello: Option<FragCfg>, rest: Option<FragCfg>, urgent: bool) -> Self {
        let fd = inner.as_raw_fd();
        Self { inner, hello, rest, hello_done: false, queue: VecDeque::new(), delays: VecDeque::new(), sleep: None, urgent, fd }
    }
    #[cfg(not(unix))]
    fn new(inner: TcpStream, hello: Option<FragCfg>, rest: Option<FragCfg>, _urgent: bool) -> Self {
        Self { inner, hello, rest, hello_done: false, queue: VecDeque::new(), delays: VecDeque::new(), sleep: None, urgent: false }
    }

    fn plan(frag: &FragCfg, buf: &[u8]) -> Option<(VecDeque<Vec<u8>>, VecDeque<u64>)> {
        let mut lens: Vec<usize> = frag.lengths.iter().copied().filter(|&n| n > 0).collect();
        if frag.max_split > 0 { lens.truncate(frag.max_split); }
        if lens.is_empty() { return None; }
        let mut chunks = VecDeque::new();
        let mut delays = VecDeque::new();
        let mut off = 0;
        delays.push_back(0); // the first chunk goes out now
        for (i, &len) in lens.iter().enumerate() {
            if off >= buf.len() { break; }
            let n = len.min(buf.len() - off);
            chunks.push_back(buf[off..off + n].to_vec());
            delays.push_back(frag.delays_ms.get(i).copied().unwrap_or(0));
            off += n;
        }
        if off < buf.len() {
            chunks.push_back(buf[off..].to_vec());
            delays.push_back(frag.delays_ms.get(lens.len().saturating_sub(1)).copied().unwrap_or(0));
        }
        Some((chunks, delays))
    }
}

impl AsyncRead for Fragmented {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Fragmented {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if buf.is_empty() { return Poll::Ready(Ok(0)); }
        if me.queue.is_empty() && me.sleep.is_none() {
            let plan = if !me.hello_done { me.hello.take() } else { me.rest.clone() };
            if let Some(p) = plan {
                if let Some((q, d)) = Self::plan(&p, buf) {
                    me.queue = q;
                    me.delays = d;
                }
            }
            me.hello_done = true;
        }
        loop {
            if let Some(s) = me.sleep.as_mut() {
                match s.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => me.sleep = None,
                }
            }
            let Some(chunk) = me.queue.front() else { return Poll::Ready(Ok(buf.len())); };

            #[allow(unused_mut)] // only written on unix (MSG_OOB)
            let mut skip = 0usize;
            if me.urgent {
                me.urgent = false;
                #[cfg(unix)]
                {
                    match send_urgent(me.fd, chunk[0]) {
                        Ok(_) => skip = 1,
                        Err(e) => return Poll::Ready(Err(e)),
                    }
                }
            }
            if skip >= chunk.len() {
                me.queue.pop_front();
                if let Some(d) = me.delays.pop_front() {
                    if d > 0 { me.sleep = Some(Box::pin(tokio::time::sleep(Duration::from_millis(d)))); }
                }
                continue;
            }
            match Pin::new(&mut me.inner).poll_write(cx, &chunk[skip..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(n)) => {
                    me.queue.front_mut().unwrap().drain(..skip + n);
                    if me.queue.front().unwrap().is_empty() {
                        me.queue.pop_front();
                        if let Some(d) = me.delays.pop_front() {
                            if d > 0 { me.sleep = Some(Box::pin(tokio::time::sleep(Duration::from_millis(d)))); }
                        }
                    }
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------- DNS over TCP

/// Resolve with a short-lived cache shared by every upstream shape.
async fn resolve_in(core: &Core, host: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() { return Some(ip); }
    let ttl = Duration::from_secs(core.cfg.dns_ttl_sec);
    if let Some((ip, at)) = core.dns.lock().unwrap().get(host) {
        if at.elapsed() < ttl { return Some(*ip); }
    }
    let ip = resolve(host).await?;
    core.dns.lock().unwrap().insert(host.to_string(), (ip, Instant::now()));
    Some(ip)
}

fn is_sinkhole(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || o[0] == 127 || o[0] == 0
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 169 && o[1] == 254)
}

async fn dns_query_tcp(host: &str, resolver: std::net::SocketAddr) -> Option<Ipv4Addr> {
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
        let addr: std::net::SocketAddr = r.parse().ok()?;
        if let Some(ip) = dns_query_tcp(host, addr).await {
            if !is_sinkhole(ip) { return Some(ip); }
        }
    }
    // fallback to system DNS
    let addrs = tokio::net::lookup_host((host, 443u16)).await.ok()?;
    for a in addrs {
        if let std::net::SocketAddr::V4(v4) = a {
            let ip = *v4.ip();
            if !is_sinkhole(ip) { return Some(ip); }
        }
    }
    None
}

// ---------------------------------------------------------------- SOCKS5 server

pub struct Instance {
    pub socks_port: u16,
    alive: Arc<std::sync::atomic::AtomicBool>,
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
        install_ca(&ca.cert_pem, &ca.cert_der, &dir);

        let engine = Arc::new(Engine::new(Some(&dir)));
        say(format!("Routing: {}", engine.label()).into());

        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| format!("Can't open local MITM port ({e})"))?;
        let socks_port = listener.local_addr().map_err(|e| e.to_string())?.port();

        let (stop_tx, stop_rx) = watch::channel(false);
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let serve = tokio::spawn(serve(listener, ca, engine, stop_rx, alive.clone()));
        Ok(Self { socks_port, alive, stop: stop_tx, tasks: vec![serve] })
    }

    pub fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed) && self.tasks.iter().all(|t| !t.is_finished())
    }

    pub fn label(&self) -> String {
        "MITM · domain fronting (fastest of 3)".to_string()
    }

    pub async fn stop(self) {
        let _ = self.stop.send(true);
        for t in self.tasks {
            let _ = t.await;
        }
    }
}

async fn serve(listener: TcpListener, ca: Arc<Ca>, engine: Arc<Engine>, mut stop: watch::Receiver<bool>, alive: Arc<std::sync::atomic::AtomicBool>) {
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            r = listener.accept() => {
                let (s, _) = match r { Ok(v) => v, Err(_) => break };
                let ca = ca.clone();
                let engine = engine.clone();
                let alive = alive.clone();
                tokio::spawn(async move {
                    if handle_socks5(s, ca, engine).await.is_err() {
                        // connection-level errors are normal
                    }
                    let _ = alive;
                });
            }
        }
    }
    alive.store(false, Ordering::Relaxed);
}

async fn handle_socks5(mut client: TcpStream, ca: Arc<Ca>, engine: Arc<Engine>) -> Result<(), String> {
    let e = |x: io::Error| x.to_string();
    // greeting
    let mut h = [0u8; 2];
    timeout(Duration::from_secs(10), client.read_exact(&mut h)).await.map_err(|_| "socks hello timeout".to_string())?.map_err(e)?;
    if h[0] != 0x05 { return Err("not socks5".into()); }
    let nmethods = h[1] as usize;
    let mut methods = vec![0u8; nmethods];
    timeout(Duration::from_secs(10), client.read_exact(&mut methods)).await.map_err(|_| "socks methods timeout".to_string())?.map_err(e)?;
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

    client.write_all(&[0x05, 0x00, 0x00, 0x01, 127,0,0,1, 0,0]).await.map_err(e)?;
    let _ = client.set_nodelay(true);

    let route = engine.route(&host);
    if route.action.eq_ignore_ascii_case("block") || port == 853 {
        // Xray's block rules: ads / DoH / port 853. QUIC+UDP443 can't reach this
        // SOCKS5 CONNECT path in the first place, so they're blocked implicitly.
        return Ok(());
    }
    let direct = route.action.eq_ignore_ascii_case("direct");
    if port == 443 && !direct {
        if let Err(err) = handle_mitm_tls(client, engine, ca, &host, &route).await {
            eprintln!("[mitm] {host}:{port} {err}");
        }
    } else {
        if let Err(err) = handle_tunnel(client, &host, port).await {
            eprintln!("[mitm] tunnel {host}:{port} {err}");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- capture for non-trusting clients

struct Recorded {
    inner: TcpStream,
    cap: Arc<Mutex<Vec<u8>>>,
    done: bool,
}

impl Recorded {
    fn new(inner: TcpStream, cap: Arc<Mutex<Vec<u8>>>) -> Self { Self { inner, cap, done: false } }
    fn into_inner(self) -> TcpStream { self.inner }
}

impl AsyncRead for Recorded {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) if !self.done => {
                let got = buf.filled()[before..].to_vec();
                let mut should_done = false;
                {
                    let mut cap = self.cap.lock().unwrap();
                    if cap.is_empty() && got.first().copied() != Some(0x16) {
                        should_done = true; // not a TLS ClientHello, nothing to replay
                    } else {
                        let need = if cap.len() < 5 { 5 } else {
                            5 + (u16::from_be_bytes([cap[3], cap[4]]) as usize)
                        };
                        let take = got.len().min(need.saturating_sub(cap.len()));
                        cap.extend_from_slice(&got[..take]);
                        if cap.len() >= need { should_done = true; }
                    }
                }
                if should_done { self.done = true; }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for Recorded {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The client rejected our CA (or simply closed): replay its ClientHello to the
/// real host and pipe raw bytes. Apps that don't trust user CAs still work.
async fn tunnel_replay(mut client: TcpStream, host: &str, cap: &Arc<Mutex<Vec<u8>>>) -> Result<(), String> {
    let hello = cap.lock().unwrap().clone();
    if hello.len() < 5 || hello[0] != 0x16 { return Err("no TLS ClientHello to replay".into()); }
    // Replay to the real host, never to a fronted/redirect IP from the cache.
    let ip = resolve_system(host).await.ok_or_else(|| format!("resolve failed for {host}"))?;
    let mut upstream = timeout(Duration::from_secs(10), TcpStream::connect((ip, 443u16)))
        .await.map_err(|_| "replay connect timeout".to_string())?
        .map_err(|e| e.to_string())?;
    let _ = upstream.set_nodelay(true);
    upstream.write_all(&hello).await.map_err(|e| e.to_string())?;
    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = upstream.split();
    let _ = tokio::try_join!(tokio::io::copy(&mut cr, &mut uw), tokio::io::copy(&mut ur, &mut cw));
    Ok(())
}

// ---------------------------------------------------------------- MITM TLS handler

type Browser = tokio_rustls::server::TlsStream<Recorded>;

async fn handle_mitm_tls(client: TcpStream, engine: Arc<Engine>, ca: Arc<Ca>, host: &str, route: &RouteCfg) -> Result<(), String> {
    let server_cfg = ca.server_config(host)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let cap = Arc::new(Mutex::new(Vec::new()));
    // A second handle to the same socket, kept for the "CA not trusted" fallback.
    let std_client = client.into_std().map_err(|e| e.to_string())?;
    let spare = std_client.try_clone().ok().and_then(|s| TcpStream::from_std(s).ok());
    let client = TcpStream::from_std(std_client).map_err(|e| e.to_string())?;
    let recorded = Recorded::new(client, cap.clone());
    let mut browser: Browser = match timeout(Duration::from_secs(15), acceptor.accept(recorded)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            eprintln!("[mitm] {host} client TLS: {e} — falling back to a plain tunnel");
            if let Some(c) = spare { return tunnel_replay(c, host, &cap).await; }
            return Err(format!("client TLS: {e}"));
        }
        Err(_) => return Err("client TLS accept timeout".into()),
    };

    let sni = engine.sni_for(host, route);
    let dns = if route.dns.is_empty() { "doh" } else { &route.dns };
    let preferred = engine.preferred_shape(route);
    eprintln!("[mitm] {host} -> route {} · sni {sni} · dns {dns}", route.id);
    let upstream = match engine.connect_best(host, &sni, dns, preferred).await {
        Ok(u) => u,
        Err(e) => {
            let _ = browser.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n").await;
            return Err(e);
        }
    };
    // Buffered readers keep the bytes after the header, so a request body or the
    // next keep-alive request is never lost. Header reads stop being byte-at-a-time.
    let mut browser = BufReader::new(browser);
    let mut upstream = BufReader::new(upstream);

    let read_timeout = Duration::from_millis(engine.core.cfg.read_timeout_ms);
    let mut requests = 0usize;
    let mut no_request = false;
    loop {
        let headers = match timeout(read_timeout, read_http_headers(&mut browser)).await {
            Ok(Ok(Some(h))) => h,
            Ok(Ok(None)) => {
                // The client never sent an HTTP request: it probably didn't accept our CA.
                no_request = requests == 0;
                break;
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err("client request timeout".into()),
        };
        requests += 1;
        let text = String::from_utf8_lossy(&headers);
        let content_len: usize = text
            .lines()
            .find_map(|l| {
                let lower = l.to_ascii_lowercase();
                lower.strip_prefix("content-length:").and_then(|v| v.trim().parse().ok())
            })
            .unwrap_or(0);
        let client_close = text.lines().any(|l| l.to_ascii_lowercase().starts_with("connection: close"))
            || text.lines().next().map(|l| l.contains("HTTP/1.0")).unwrap_or(false);
        let head_request = text.lines().next().map(|l| l.starts_with("HEAD ")).unwrap_or(false);

        let mut request = rewrite_request(&headers, host);
        if content_len > 0 {
            let mut body = vec![0u8; content_len];
            timeout(read_timeout, browser.read_exact(&mut body)).await
                .map_err(|_| "body read timeout".to_string())?
                .map_err(|e| e.to_string())?;
            request.extend_from_slice(&body);
        }

        if upstream.get_mut().write_all(&request).await.is_err() {
            // A stale pooled connection: retry once on a fresh one.
            upstream = BufReader::new(engine.connect_best(host, &sni, dns, preferred).await?);
            upstream.get_mut().write_all(&request).await.map_err(|e| e.to_string())?;
        }
        let _ = upstream.get_mut().flush().await;

        // Forward interim 1xx responses (e.g. 100 Continue) and wait for the real one.
        let response = loop {
            let h = match timeout(read_timeout, read_http_headers(&mut upstream)).await {
                Ok(Ok(Some(h))) => h,
                Ok(Ok(None)) => return Err("upstream closed without a response".into()),
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err("upstream response timeout".into()),
            };
            browser.write_all(&h).await.map_err(|e| e.to_string())?;
            let code: u16 = String::from_utf8_lossy(&h).split_whitespace().nth(1)
                .and_then(|s| s.parse().ok()).unwrap_or(0);
            if (100..200).contains(&code) && code != 101 { continue; }
            break h;
        };
        let reuse = copy_response(&mut upstream, &mut browser, &response, client_close, head_request, read_timeout).await?;
        if !reuse { break; }
    }

    if no_request {
        let raw = browser.into_inner().into_inner().0.into_inner();
        return tunnel_replay(raw, host, &cap).await;
    }
    Ok(())
}

async fn read_http_headers<S: AsyncRead + Unpin>(stream: &mut BufReader<S>) -> Result<Option<Vec<u8>>, String> {
    let mut out = Vec::with_capacity(4096);
    while out.len() < 65536 {
        let mut line = Vec::with_capacity(256);
        let n = stream.read_until(b'\n', &mut line).await.map_err(|e| e.to_string())?;
        if n == 0 { return if out.is_empty() { Ok(None) } else { Err("eof in headers".into()) }; }
        out.extend_from_slice(&line);
        if out.ends_with(b"\r\n\r\n") || out.ends_with(b"\n\n") { return Ok(Some(out)); }
    }
    Err("headers too large".into())
}

async fn read_line<S: AsyncReadExt + Unpin>(stream: &mut S) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    while out.len() < 65536 {
        stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        out.push(b[0]);
        if b[0] == b'\n' { return Ok(out); }
    }
    Err("chunk line too large".into())
}

async fn copy_exact<U: AsyncReadExt + Unpin, C: AsyncWriteExt + Unpin>(up: &mut U, client: &mut C, len: usize, t: Duration) -> Result<(), String> {
    let mut buf = vec![0u8; 16 * 1024];
    let mut left = len;
    while left > 0 {
        let want = buf.len().min(left);
        let n = timeout(t, up.read(&mut buf[..want])).await
            .map_err(|_| "body timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 0 { return Err("eof in body".into()); }
        client.write_all(&buf[..n]).await.map_err(|e| e.to_string())?;
        left -= n;
    }
    Ok(())
}

/// Copies one response body and returns whether the upstream connection can be reused.
async fn copy_response<U: AsyncReadExt + Unpin, C: AsyncWriteExt + Unpin>(
    up: &mut U, client: &mut C, head: &[u8], client_close: bool, head_request: bool, t: Duration,
) -> Result<bool, String> {
    let text = String::from_utf8_lossy(head).to_string();
    let mut lines = text.split("\r\n");
    let status = lines.next().unwrap_or("");
    let code: u16 = status.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let header = |name: &str| -> Option<String> {
        text.lines().find_map(|l| {
            let lower = l.to_ascii_lowercase();
            lower.strip_prefix(name).map(|v| v.trim().to_string())
        })
    };
    let head_only = head_request || code == 204 || code == 304 || (100..200).contains(&code);

    if !head_only {
        if let Some(v) = header("transfer-encoding:") {
            if v.to_ascii_lowercase().contains("chunked") {
                loop {
                    let line = read_line(up).await?;
                    client.write_all(&line).await.map_err(|e| e.to_string())?;
                    let size_text = String::from_utf8_lossy(&line);
                    let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16).map_err(|_| "bad chunk size".to_string())?;
                    if size == 0 {
                        loop {
                            let trailer = read_line(up).await?;
                            let blank = trailer == b"\r\n" || trailer == b"\n";
                            client.write_all(&trailer).await.map_err(|e| e.to_string())?;
                            if blank { break; }
                        }
                        break;
                    }
                    copy_exact(up, client, size, t).await?;
                    let crlf = read_line(up).await?;
                    client.write_all(&crlf).await.map_err(|e| e.to_string())?;
                }
            } else {
                let _ = tokio::io::copy(up, client).await;
                return Ok(false);
            }
        } else if let Some(len) = header("content-length:").and_then(|v| v.parse::<usize>().ok()) {
            copy_exact(up, client, len, t).await?;
        } else {
            let _ = tokio::io::copy(up, client).await;
            return Ok(false);
        }
    }

    let close = client_close
        || header("connection:").map(|v| v.to_ascii_lowercase().contains("close")).unwrap_or(false)
        || status.contains("HTTP/1.0");
    Ok(!close)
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
            out.push("Connection: keep-alive".to_string());
            has_connection = true;
        } else if line.to_ascii_lowercase().starts_with("proxy-") {
            // drop
        } else {
            out.push(line.to_string());
        }
    }
    if !has_connection {
        if let Some(pos) = out.iter().rposition(|l| l.is_empty()) {
            out.insert(pos, "Connection: keep-alive".to_string());
        }
    }
    out.join("\r\n").into_bytes()
}

// ---------------------------------------------------------------- Plain tunnel (non-443)

async fn handle_tunnel(mut client: TcpStream, host: &str, port: u16) -> Result<(), String> {
    // Direct/bypass traffic uses the system resolver (Xray's domestic-dns / fakedns path).
    let ip = resolve_system(host).await.ok_or_else(|| format!("resolve failed for {host}"))?;
    let addr = std::net::SocketAddr::from((ip, port));
    let mut upstream = timeout(Duration::from_secs(10), TcpStream::connect(addr))
        .await.map_err(|_| format!("connect timeout {addr}"))?
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = upstream.set_nodelay(true);
    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = upstream.split();
    let _ = tokio::try_join!(tokio::io::copy(&mut cr, &mut uw), tokio::io::copy(&mut ur, &mut cw));
    Ok(())
}

// ---------------------------------------------------------------- Verify

pub async fn verify(port: u16) -> Result<Duration, String> {
    let t = std::time::Instant::now();
    // Simple HTTP check through our SOCKS5 tunnel (port 80, no TLS MITM needed).
    let mut s = timeout(Duration::from_secs(10), TcpStream::connect(("127.0.0.1", port)))
        .await.map_err(|_| "connect timeout".to_string())?
        .map_err(|e| e.to_string())?;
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

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merged_profile_loads_shapes_and_lists() {
        let (up, routing) = load_profile(None);
        assert_eq!(up.shapes.len(), 3);
        assert_eq!(up.shapes[0].id, "oob");
        assert!(up.shapes[0].oob);
        assert_eq!(up.shapes[1].id, "fragA");
        assert_eq!(up.shapes[2].id, "fragB");
        assert_eq!(routing.routes.len(), 8);
        assert!(routing.lists.values().map(|v| v.len()).sum::<usize>() > 300);
        assert!(routing.dns_hosts.contains_key("fastly.redirect"));
    }

    #[test]
    fn routing_picks_sni_dns_and_shape_per_site() {
        let e = Engine::new(None);
        let cases: &[(&str, &str, &str, &str, &str)] = &[
            // host, expected route, SNI, DNS, shape
            ("ads.doubleclick.net", "block", "ads.doubleclick.net", "", ""),
            ("cloudflare-dns.com", "block", "cloudflare-dns.com", "", ""),
            ("example.ir", "direct", "example.ir", "system", ""),
            ("www.speedtest.net", "direct", "www.speedtest.net", "system", ""),
            ("www.youtube.com", "google", "www.google.com", "doh", "fragA"),
            ("old.reddit.com", "fastly", "www.python.org", "fastly.redirect", "oob"),
            ("github.com", "fastly", "www.python.org", "fastly.redirect", "oob"),
            ("www.instagram.com", "meta", "www.microsoft.com", "doh", "fragB"),
            ("x.com", "x", "x.com", "x.redirect", "oob"),
            ("pbs.twimg.com", "cloudflare", "pbs.twimg.com", "cloudflare.redirect", "fragB"),
            ("some-random-site.example", "fronted-default", "example.com", "doh", "fragA"),
        ];
        for (host, id, sni, dns, shape) in cases {
            let r = e.route(host);
            assert_eq!(&r.id, id, "route for {host}");
            assert_eq!(e.sni_for(host, &r), *sni, "sni for {host}");
            assert_eq!(r.dns, *dns, "dns for {host}");
            assert_eq!(r.shape, *shape, "shape for {host}");
        }
    }

    #[test]
    fn domain_matching_rules() {
        let lists = HashMap::from([("x".to_string(), vec!["list:inner".to_string()]),
                                   ("inner".to_string(), vec!["example.org".to_string()])]);
        assert!(domain_matches("sub.example.com", "domain:example.com", &lists));
        assert!(!domain_matches("notexample.com", "domain:example.com", &lists));
        assert!(domain_matches("example.org", "full:example.org", &lists));
        assert!(!domain_matches("www.example.org", "full:example.org", &lists));
        assert!(domain_matches("a.b.example.org", "list:x", &lists));
        assert!(domain_matches("anything.test", "*", &lists));
    }

    #[test]
    fn fragment_plan_splits_first_write() {
        let f = FragCfg { lengths: vec![6, 32, 1], delays_ms: vec![0, 0, 0], max_split: 0 };
        let (q, d) = Fragmented::plan(&f, b"abcdefghij").unwrap();
        let chunks: Vec<&[u8]> = q.iter().map(|c| c.as_slice()).collect();
        assert_eq!(chunks, vec![b"abcdef".as_slice(), b"ghij".as_slice()]);
        assert_eq!(d.len(), 3); // first chunk + one delay per chunk

        let f2 = FragCfg { lengths: vec![0, 38, 1], delays_ms: vec![0, 0, 0], max_split: 0 };
        let (q2, _) = Fragmented::plan(&f2, &[7u8; 39]).unwrap();
        assert_eq!(q2.len(), 2); // 38 + 1 (a 0 entry is skipped)
        assert_eq!(q2[1].len(), 1);
    }

    #[tokio::test]
    async fn headers_and_chunked_body_keep_alive() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            a.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwiki\r\n0\r\n\r\n").await.unwrap();
        });
        let mut r = BufReader::new(&mut b);
        let h = read_http_headers(&mut r).await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&h).starts_with("HTTP/1.1 200 OK"));
        let mut sink = Vec::new();
        let reuse = copy_response(&mut r, &mut sink, &h, false, false, Duration::from_secs(2)).await.unwrap();
        assert!(reuse);
        assert_eq!(sink, b"4\r\nwiki\r\n0\r\n\r\n");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn content_length_and_close() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            a.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi").await.unwrap();
        });
        let mut r = BufReader::new(&mut b);
        let h = read_http_headers(&mut r).await.unwrap().unwrap();
        let mut sink = Vec::new();
        let reuse = copy_response(&mut r, &mut sink, &h, false, false, Duration::from_secs(2)).await.unwrap();
        assert!(!reuse);
        assert_eq!(sink, b"hi");
        server.await.unwrap();
    }
}
