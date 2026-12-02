//! SurfEasy API client (what Opera's built-in VPN talks to): anonymous registration, device registration,
//! server discovery, credential refresh. Port of `seclient/` from the Go engine.
//!
//! The API sits behind HTTP Digest auth with application-level credentials that ship inside every Opera
//! client (they are not per-user). Per-run identity is a random throw-away subscriber.

use super::{proxy::Endpoint, tls};
use md5::{Digest as _, Md5};
use serde_json::Value;
use sha1::Sha1;
use sha2::Sha256;
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    time::Duration,
};
use tokio::time::timeout;

pub const API_HOST: &str = "api2.sec-tunnel.com";
const API_USER: &str = "se0316";
const API_PASS: &str = "SILrMEPBmJuhomxWkfm3JalqHX2Eheg1YhlEZiMh8II";
const CLIENT_TYPE: &str = "se0316";
const CLIENT_VERSION: &str = "Stable 114.0.5282.21";
const OS: &str = "Windows";
const DEVICE_NAME: &str = "Opera-Browser-Client";
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 OPR/114.0.0.0";
pub const PROXY_SUFFIX: &str = "sec-tunnel.com";

// ------------------------------------------------------------------------------------------- helpers

fn rand_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    if getrandom::getrandom(&mut b).is_err() {
        // Extremely unlikely; fall back to time-seeded bytes rather than failing the whole connect.
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(1);
        for (i, x) in b.iter_mut().enumerate() {
            *x = ((t >> ((i % 16) * 8)) as u8) ^ (i as u8).wrapping_mul(31);
        }
    }
    b
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha1_upper(s: &str) -> String {
    hex(&Sha1::digest(s.as_bytes())).to_uppercase()
}

fn b64(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn urlencode(s: &str) -> String {
    let mut o = String::new();
    for c in s.bytes() {
        match c {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => o.push(c as char),
            b' ' => o.push('+'),
            _ => o.push_str(&format!("%{c:02X}")),
        }
    }
    o
}

// ------------------------------------------------------------------------------------------- digest auth

struct Challenge {
    realm: String,
    nonce: String,
    opaque: Option<String>,
    algorithm: String,
    qop_auth: bool,
}

fn parse_params(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut it = s.chars().peekable();
    loop {
        while matches!(it.peek(), Some(c) if *c == ',' || c.is_whitespace()) {
            it.next();
        }
        if it.peek().is_none() {
            break;
        }
        let mut key = String::new();
        while let Some(&c) = it.peek() {
            if c == '=' || c == ',' {
                break;
            }
            key.push(c);
            it.next();
        }
        let mut val = String::new();
        if it.peek() == Some(&'=') {
            it.next();
            if it.peek() == Some(&'"') {
                it.next();
                while let Some(c) = it.next() {
                    match c {
                        '\\' => {
                            if let Some(n) = it.next() {
                                val.push(n);
                            }
                        }
                        '"' => break,
                        _ => val.push(c),
                    }
                }
            } else {
                while let Some(&c) = it.peek() {
                    if c == ',' {
                        break;
                    }
                    val.push(c);
                    it.next();
                }
            }
        }
        out.push((key.trim().to_ascii_lowercase(), val.trim().to_string()));
    }
    out
}

fn parse_challenge(h: &str) -> Option<Challenge> {
    let rest = h.trim().strip_prefix("Digest").or_else(|| h.trim().strip_prefix("digest"))?;
    let p = parse_params(rest);
    let get = |k: &str| p.iter().find(|(a, _)| a == k).map(|(_, v)| v.clone());
    Some(Challenge {
        realm: get("realm").unwrap_or_default(),
        nonce: get("nonce")?,
        opaque: get("opaque"),
        algorithm: get("algorithm").unwrap_or_else(|| "MD5".into()).to_ascii_uppercase(),
        qop_auth: get("qop").map(|q| q.split(',').any(|x| x.trim() == "auth")).unwrap_or(false),
    })
}

fn hash(alg: &str, s: &str) -> String {
    if alg.starts_with("SHA-256") {
        hex(&Sha256::digest(s.as_bytes()))
    } else {
        hex(&Md5::digest(s.as_bytes()))
    }
}

fn digest_header(ch: &Challenge, method: &str, uri: &str) -> String {
    let alg = ch.algorithm.as_str();
    let cnonce = hex(&rand_bytes(8));
    let nc = "00000001";
    let mut ha1 = hash(alg, &format!("{API_USER}:{}:{API_PASS}", ch.realm));
    if alg.ends_with("-SESS") {
        ha1 = hash(alg, &format!("{ha1}:{}:{cnonce}", ch.nonce));
    }
    let ha2 = hash(alg, &format!("{method}:{uri}"));
    let response = if ch.qop_auth {
        hash(alg, &format!("{ha1}:{}:{nc}:{cnonce}:auth:{ha2}", ch.nonce))
    } else {
        hash(alg, &format!("{ha1}:{}:{ha2}", ch.nonce))
    };
    let mut h = format!(
        "Digest username=\"{API_USER}\", realm=\"{}\", nonce=\"{}\", uri=\"{uri}\", algorithm={}, response=\"{response}\"",
        ch.realm, ch.nonce, ch.algorithm
    );
    if ch.qop_auth {
        h.push_str(&format!(", qop=auth, nc={nc}, cnonce=\"{cnonce}\""));
    }
    if let Some(o) = &ch.opaque {
        h.push_str(&format!(", opaque=\"{o}\""));
    }
    h
}

// ------------------------------------------------------------------------------------------- client

pub enum SeErr {
    Net(String),
    Api(i64, String),
}

impl std::fmt::Display for SeErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SeErr::Net(s) => write!(f, "{s}"),
            SeErr::Api(c, m) => write!(f, "API error {c}: {m}"),
        }
    }
}

fn check(v: Value) -> Result<Value, SeErr> {
    let rc = v.get("return_code").and_then(|x| x.as_object()).ok_or_else(|| SeErr::Net("no return_code in the answer".into()))?;
    let (k, m) = rc.iter().next().ok_or_else(|| SeErr::Net("empty return_code".into()))?;
    let code: i64 = k.parse().map_err(|_| SeErr::Net("bad return_code".into()))?;
    if code == 0 {
        Ok(v)
    } else {
        Err(SeErr::Api(code, m.as_str().unwrap_or("").to_string()))
    }
}

/// A registered anonymous device, ready to hand out proxy credentials and the server list.
#[derive(Clone)]
pub struct Session {
    pub api: SocketAddr,
    /// Local SOCKS5 port the API calls go through (a temporary Tor), `None` = direct.
    upstream: Option<u16>,
    cookies: Vec<(String, String)>,
    device_hash: String,
    email: String,
    password: String,
    assigned_id: String,
    assigned_hash: String,
    device_password: String,
}

impl Session {
    /// Anonymous registration + device registration, against one API address.
    pub async fn open(api: SocketAddr, upstream: Option<u16>) -> Result<Session, String> {
        let local = b64(&rand_bytes(32));
        let email = format!("{local}@{CLIENT_TYPE}.best.vpn");
        let mut s = Session {
            api,
            upstream,
            cookies: Vec::new(),
            device_hash: hex(&rand_bytes(20)).to_uppercase(),
            password: sha1_upper(&email),
            email,
            assigned_id: String::new(),
            assigned_hash: String::new(),
            device_password: String::new(),
        };
        s.cookies.clear();
        let (e, p) = (s.email.clone(), s.password.clone());
        s.call("/v4/register_subscriber", &[("email", &e), ("password", &p)]).await.map_err(|e| format!("registration: {e}"))?;
        let dh = s.device_hash.clone();
        let v = s
            .call("/v4/register_device", &[("client_type", CLIENT_TYPE), ("device_hash", &dh), ("device_name", DEVICE_NAME)])
            .await
            .map_err(|e| format!("device registration: {e}"))?;
        let d = &v["data"];
        s.assigned_id = d["device_id"].as_str().ok_or("no device_id in the answer")?.to_string();
        s.device_password = d["device_password"].as_str().ok_or("no device_password in the answer")?.to_string();
        s.assigned_hash = sha1_upper(&s.assigned_id);
        Ok(s)
    }

    /// Later calls (the 4-hourly renewal) go out directly again.
    pub fn set_upstream(&mut self, u: Option<u16>) {
        self.upstream = u;
    }

    /// (login, password) for `Proxy-Authorization: Basic`.
    pub fn proxy_creds(&self) -> (String, String) {
        (self.assigned_hash.clone(), self.device_password.clone())
    }

    /// Every 4 hours the original engine logs in again and asks for a new device password.
    pub async fn refresh(&mut self) -> Result<(), String> {
        self.cookies.clear();
        let (e, p) = (self.email.clone(), self.password.clone());
        self.call("/v4/subscriber_login", &[("login", &e), ("password", &p), ("client_type", CLIENT_TYPE)])
            .await
            .map_err(|e| format!("login: {e}"))?;
        let id = self.assigned_id.clone();
        let v = self.call("/v4/device_generate_password", &[("device_id", &id)]).await.map_err(|e| format!("new password: {e}"))?;
        self.device_password = v["data"]["device_password"].as_str().ok_or("no device_password in the answer")?.to_string();
        Ok(())
    }

    async fn geo_list(&mut self) -> Vec<String> {
        let h = self.assigned_hash.clone();
        match self.call("/v4/geo_list", &[("device_id", &h)]).await {
            Ok(v) => v["data"]["geos"]
                .as_array()
                .map(|a| a.iter().filter_map(|g| g["country_code"].as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    async fn discover(&mut self, geo: &str) -> Result<Vec<Endpoint>, SeErr> {
        let h = self.assigned_hash.clone();
        let req = format!("\"{geo}\",,");
        let v = self.call_raw("/v4/discover", &[("serial_no", &h), ("requested_geo", &req)]).await?;
        let mut out = Vec::new();
        for e in v["data"]["ips"].as_array().cloned().unwrap_or_default() {
            let Some(ip) = e["ip"].as_str().and_then(|s| s.parse::<IpAddr>().ok()) else { continue };
            let port = e["ports"].as_array().and_then(|p| p.first()).and_then(|p| p.as_u64()).unwrap_or(443) as u16;
            let cc = e["geo"]["country_code"].as_str().unwrap_or(geo).to_string();
            // The TLS name comes from the API, so only trust names under sec-tunnel.com.
            let host = e["host"].as_str().unwrap_or("").trim().to_ascii_lowercase();
            let name = if host.ends_with(&format!(".{PROXY_SUFFIX}")) {
                host
            } else {
                format!("{}0.{PROXY_SUFFIX}", cc.to_ascii_lowercase())
            };
            out.push(Endpoint { cc, name, addr: SocketAddr::new(ip, port) });
        }
        Ok(out)
    }

    /// Every region the API offers (EU / AM / AS at the time of writing), asked in parallel. Regions that fail are skipped.
    pub async fn discover_all(&mut self) -> Vec<Endpoint> {
        let mut geos = self.geo_list().await;
        if geos.is_empty() {
            geos = ["EU", "AM", "AS"].iter().map(|s| s.to_string()).collect();
        }
        geos.truncate(8);
        let mut set = tokio::task::JoinSet::new();
        for g in geos {
            let mut s = self.clone();
            set.spawn(async move { s.discover(&g).await.unwrap_or_default() });
        }
        let mut out: Vec<Endpoint> = Vec::new();
        while let Some(r) = set.join_next().await {
            if let Ok(list) = r {
                for e in list {
                    if !out.iter().any(|x| x.addr == e.addr) {
                        out.push(e);
                    }
                }
            }
        }
        out
    }

    // -------------------------------------------------------------------------------- transport

    async fn call(&mut self, path: &str, params: &[(&str, &str)]) -> Result<Value, String> {
        self.call_raw(path, params).await.map_err(|e| e.to_string())
    }

    async fn call_raw(&mut self, path: &str, params: &[(&str, &str)]) -> Result<Value, SeErr> {
        let body = params.iter().map(|(k, v)| format!("{}={}", urlencode(k), urlencode(v))).collect::<Vec<_>>().join("&");
        let mut auth: Option<String> = None;
        for attempt in 0..2 {
            let r = self.once(path, &body, auth.as_deref()).await.map_err(SeErr::Net)?;
            for sc in r.headers_all("set-cookie") {
                if let Some((k, v)) = sc.split(';').next().and_then(|p| p.split_once('=')) {
                    let (k, v) = (k.trim().to_string(), v.trim().to_string());
                    match self.cookies.iter_mut().find(|(n, _)| *n == k) {
                        Some(c) => c.1 = v,
                        None => self.cookies.push((k, v)),
                    }
                }
            }
            if r.status == 401 && attempt == 0 {
                let ch = r
                    .header("www-authenticate")
                    .and_then(parse_challenge)
                    .ok_or_else(|| SeErr::Net("401 without a Digest challenge".into()))?;
                auth = Some(digest_header(&ch, "POST", path));
                continue;
            }
            if r.status != 200 {
                return Err(SeErr::Net(format!("HTTP {}", r.status)));
            }
            let v: Value = serde_json::from_slice(&r.body).map_err(|e| SeErr::Net(format!("bad JSON from the API: {e}")))?;
            return check(v);
        }
        Err(SeErr::Net("API rejected the application credentials".into()))
    }

    async fn once(&self, path: &str, body: &str, auth: Option<&str>) -> Result<tls::Resp, String> {
        let name = rustls::pki_types::ServerName::try_from(API_HOST).map_err(|e| e.to_string())?;
        let slow = self.upstream.is_some();
        let mut s = tls::connect_via(self.upstream, self.api, tls::api_config(), name, if slow { 30 } else { 10 }).await?;
        let mut h: Vec<(&str, String)> = vec![
            ("SE-Client-Version", CLIENT_VERSION.to_string()),
            ("SE-Operating-System", OS.to_string()),
            ("User-Agent", USER_AGENT.to_string()),
            ("Content-Type", "application/x-www-form-urlencoded".to_string()),
            ("Accept", "application/json".to_string()),
        ];
        if !self.cookies.is_empty() {
            h.push(("Cookie", self.cookies.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ")));
        }
        if let Some(a) = auth {
            h.push(("Authorization", a.to_string()));
        }
        timeout(Duration::from_secs(if slow { 40 } else { 15 }), tls::http(&mut s, API_HOST, "POST", path, &h, body.as_bytes()))
            .await
            .map_err(|_| "API request timed out".to_string())?
    }
}

// ------------------------------------------------------------------------------------------- finding the API

/// DNS in censored networks lies about `sec-tunnel.com`, so ask public DNS-over-HTTPS resolvers by IP
/// (cloudflare / google), plus the system resolver and the address that worked last time.
/// Returns as soon as the first answers are in (a blackholed resolver no longer holds the connect up for 8 s).
/// With `upstream` (a temporary Tor) the lookups go through it and the poisoned system resolver is skipped.
pub async fn resolve_api(store_root: &Path, upstream: Option<u16>) -> Vec<IpAddr> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<IpAddr>>();
    let limit = if upstream.is_some() { 30 } else { 8 };
    let resolvers: &[(&str, &str, &str)] = if upstream.is_some() {
        &[("1.1.1.1", "cloudflare-dns.com", "/dns-query"), ("8.8.8.8", "dns.google", "/resolve")]
    } else {
        &[
            ("1.1.1.1", "cloudflare-dns.com", "/dns-query"),
            ("1.0.0.1", "cloudflare-dns.com", "/dns-query"),
            ("8.8.8.8", "dns.google", "/resolve"),
            ("8.8.4.4", "dns.google", "/resolve"),
        ]
    };
    for (ip, host, path) in resolvers.iter().copied() {
        let tx = tx.clone();
        tokio::spawn(async move {
            let r = timeout(Duration::from_secs(limit), doh(ip, host, path, upstream)).await.unwrap_or_default();
            let _ = tx.send(r);
        });
    }
    if upstream.is_none() {
        let tx = tx.clone();
        tokio::spawn(async move {
            let r = timeout(Duration::from_secs(8), tokio::net::lookup_host((API_HOST, 443)))
                .await
                .ok()
                .and_then(|r| r.ok())
                .map(|it| it.map(|a| a.ip()).collect::<Vec<_>>())
                .unwrap_or_default();
            let _ = tx.send(r);
        });
    }
    drop(tx);

    let mut out: Vec<IpAddr> = Vec::new();
    // Last working address first: it's the one most likely to be reachable.
    let cached = std::fs::read_to_string(store_root.join("opera_api.txt")).ok().and_then(|s| s.trim().parse::<IpAddr>().ok());
    if let Some(ip) = cached {
        out.push(ip);
    }
    let t0 = tokio::time::Instant::now();
    let mut fresh = false;
    loop {
        let left = if fresh {
            Duration::from_millis(400) // one good answer is enough; give the others a moment to add fail-over addresses
        } else if cached.is_some() {
            Duration::from_millis(1500).saturating_sub(t0.elapsed()) // we already have an address to try
        } else {
            Duration::from_secs(limit + 2)
        };
        match timeout(left, rx.recv()).await {
            Ok(Some(list)) => {
                for ip in list {
                    if public(&ip) && !out.contains(&ip) {
                        out.push(ip);
                        fresh = true;
                    }
                }
            }
            _ => break,
        }
    }
    out
}

pub fn save_api_ip(store_root: &Path, ip: IpAddr) {
    let _ = std::fs::write(store_root.join("opera_api.txt"), ip.to_string());
}

/// Poisoned answers are usually private / loopback / "0.0.0.0" block-page addresses.
fn public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => !(v.is_private() || v.is_loopback() || v.is_unspecified() || v.is_link_local() || v.is_broadcast() || v.octets()[0] == 0),
        IpAddr::V6(v) => !(v.is_loopback() || v.is_unspecified()),
    }
}

async fn doh(server: &str, host: &str, path: &str, upstream: Option<u16>) -> Vec<IpAddr> {
    let Ok(sip) = server.parse::<IpAddr>() else { return Vec::new() };
    let Ok(mut s) = tls::connect_via(upstream, SocketAddr::new(sip, 443), tls::std_config(), rustls::pki_types::ServerName::from(sip), if upstream.is_some() { 25 } else { 6 }).await else {
        return Vec::new();
    };
    let p = format!("{path}?name={API_HOST}&type=A");
    let h = [("Accept", "application/dns-json".to_string()), ("User-Agent", "x-vpn".to_string())];
    let Ok(r) = tls::http(&mut s, host, "GET", &p, &h, &[]).await else { return Vec::new() };
    if r.status != 200 {
        return Vec::new();
    }
    let Ok(v) = serde_json::from_slice::<Value>(&r.body) else { return Vec::new() };
    v["Answer"]
        .as_array()
        .map(|a| a.iter().filter(|x| x["type"].as_i64() == Some(1)).filter_map(|x| x["data"].as_str()).filter_map(|d| d.parse::<IpAddr>().ok()).collect())
        .unwrap_or_default()
}
