//! VeePN's free-extension API (the one the official Chrome extension talks to), in Rust.
//!
//!   POST /v3/launch/            {udid, appVersion, platform, platformVersion, timeZone, deviceName} -> {"access": token}
//!   GET  /v3/location/extension/                         -> {"locations": [{region, proxyType, ...}]}
//!   GET  /v3/location/optimal/                           -> {"region", "proxyType", ...}
//!   POST /v3/server/list/       {protocol:"https", region, type:0} -> [{username, password, port, addresses}]
//!
//! The API has several domains and any of them may be blocked on a given network, so every request races them
//! (the one that worked last goes first, the others join 0.35 s apart) and the first real answer wins. Host
//! names are resolved with the system resolver first and DNS-over-HTTPS (by IP) when that fails or lies.
//! Everything is plain rustls + the tiny HTTP client from the Opera engine, so it builds on Android too.

use super::{proxy::Endpoint, UA};
use crate::engine::{opera::tls, Say};
use serde_json::{json, Value};
use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{task::JoinSet, time::{sleep, timeout}};

const DEFAULT_DOMAINS: [&str; 7] = [
    "https://antpeak.com",
    "https://hibchr.com",
    "https://hisball.com",
    "https://bitphox.com",
    "https://freloop.com",
    "https://tronlit.com",
    "https://tronyza.com",
];

/// Public JSON files that list extra API domains (used only when none of the defaults answers).
const RESERVE: [(&str, &str); 2] = [
    ("s3-oregon-1.s3-us-west-2.amazonaws.com", "/api.json"),
    ("proigor.com", "/payload.json"),
];

/// The free locations the network served when this was written; only used if the API can't list them.
const FALLBACK_REGIONS: [&str; 7] = ["nl", "fr-prs", "gb-lnd", "ru-spb", "sg", "us-va", "us-or"];

const TOKEN_TTL_SECS: u64 = 7 * 24 * 3600;
/// Servers tested per region (each needs a DNS lookup and a probe).
const PER_REGION: usize = 8;

pub struct Srv {
    pub addresses: Vec<String>,
    pub port: u16,
    pub user: String,
    pub pass: String,
}

struct Inner {
    root: PathBuf,
    udid: String,
    upstream: Mutex<Option<u16>>,
    domains: Mutex<Vec<String>>,
    token: Mutex<String>,
}

#[derive(Clone)]
pub struct Api(Arc<Inner>);

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A stable random device id (UUID v4), like the extension's per-install id.
fn udid(root: &Path) -> String {
    let f = root.join("veepn_udid.txt");
    if let Ok(s) = std::fs::read_to_string(&f) {
        let s = s.trim();
        if s.len() == 36 {
            return s.to_string();
        }
    }
    let mut b = [0u8; 16];
    let _ = getrandom::getrandom(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let id = format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32]);
    let _ = std::fs::write(&f, &id);
    id
}

fn valid_domain(d: &str) -> bool {
    let Some(rest) = d.strip_prefix("https://") else { return false };
    let rest = rest.trim_end_matches('/');
    let (host, port) = match rest.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()),
        None => (rest, Some(443)),
    };
    port.map_or(false, |p| p > 0)
        && host.len() < 100
        && host.contains('.')
        && host.split('.').all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') && !l.starts_with('-') && !l.ends_with('-'))
}

/// `https://host[:port]` -> (host, port).
fn split_domain(d: &str) -> (String, u16) {
    let rest = d.strip_prefix("https://").unwrap_or(d).trim_end_matches('/');
    match rest.split_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().unwrap_or(443)),
        None => (rest.to_string(), 443),
    }
}

// ------------------------------------------------------------------------------------------- DNS

fn public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => !(v.is_private() || v.is_loopback() || v.is_unspecified() || v.is_link_local() || v.is_broadcast() || v.octets()[0] == 0),
        IpAddr::V6(v) => !(v.is_loopback() || v.is_unspecified()),
    }
}

async fn doh_one(name: &str, server: &str, host: &str, path: &str, upstream: Option<u16>) -> Vec<IpAddr> {
    let Ok(sip) = server.parse::<IpAddr>() else { return Vec::new() };
    let secs = if upstream.is_some() { 25 } else { 6 };
    let Ok(mut s) = tls::connect_via(upstream, SocketAddr::new(sip, 443), tls::std_config(), rustls::pki_types::ServerName::from(sip), secs).await else {
        return Vec::new();
    };
    let p = format!("{path}?name={name}&type=A");
    let h = [("Accept", "application/dns-json".to_string()), ("User-Agent", "x-vpn".to_string())];
    let Ok(r) = tls::http(&mut s, host, "GET", &p, &h, &[]).await else { return Vec::new() };
    if r.status != 200 {
        return Vec::new();
    }
    let Ok(v) = serde_json::from_slice::<Value>(&r.body) else { return Vec::new() };
    v["Answer"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|x| x["type"].as_i64() == Some(1))
                .filter_map(|x| x["data"].as_str())
                .filter_map(|d| d.parse::<IpAddr>().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// First DNS-over-HTTPS resolver that answers wins.
async fn doh(name: &str, upstream: Option<u16>) -> Vec<IpAddr> {
    let mut set = JoinSet::new();
    for (ip, host, path) in [("1.1.1.1", "cloudflare-dns.com", "/dns-query"), ("8.8.8.8", "dns.google", "/resolve")] {
        let n = name.to_string();
        set.spawn(async move { doh_one(&n, ip, host, path, upstream).await });
    }
    while let Some(r) = set.join_next().await {
        if let Ok(v) = r {
            let v: Vec<IpAddr> = v.into_iter().filter(public).collect();
            if !v.is_empty() {
                set.abort_all();
                return v;
            }
        }
    }
    Vec::new()
}

/// IPv4 addresses first. IP literals pass through. With `upstream` (a temporary Tor) only DoH is used.
pub async fn resolve(host: &str, upstream: Option<u16>) -> Vec<IpAddr> {
    if let Ok(ip) = host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
        return vec![ip];
    }
    let mut out: Vec<IpAddr> = Vec::new();
    if upstream.is_none() {
        if let Ok(Ok(it)) = timeout(Duration::from_secs(5), tokio::net::lookup_host((host, 443))).await {
            out = it.map(|a| a.ip()).filter(public).collect();
        }
    }
    if out.is_empty() {
        out = doh(host, upstream).await;
    }
    out.sort_by_key(|ip| ip.is_ipv6());
    out.dedup();
    out
}

// ------------------------------------------------------------------------------------------- HTTP

async fn call(domain: &str, method: &str, path: &str, body: Option<&[u8]>, token: Option<&str>, upstream: Option<u16>) -> Result<(u16, Value), String> {
    let (host, port) = split_domain(domain);
    let ips = resolve(&host, upstream).await;
    if ips.is_empty() {
        return Err("can't resolve the name".into());
    }
    let name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(|e| e.to_string())?;
    let host_hdr = if port == 443 { host.clone() } else { format!("{host}:{port}") };
    let mut last = String::from("no address");
    for ip in ips.iter().take(3) {
        match tls::connect_via(upstream, SocketAddr::new(*ip, port), tls::std_config(), name.clone(), 10).await {
            Ok(mut s) => {
                let mut h: Vec<(&str, String)> = vec![
                    ("Accept", "application/json".to_string()),
                    ("Content-Type", "application/json".to_string()),
                    ("User-Agent", UA.to_string()),
                ];
                if let Some(t) = token {
                    h.push(("Authorization", format!("Bearer {t}")));
                }
                let r = tls::http(&mut s, &host_hdr, method, path, &h, body.unwrap_or(&[])).await?;
                let v = serde_json::from_slice::<Value>(&r.body).unwrap_or(Value::Null);
                return Ok((r.status, v));
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

impl Api {
    fn upstream(&self) -> Option<u16> {
        self.0.upstream.lock().map(|g| *g).unwrap_or(None)
    }

    /// After the temporary Tor is gone, the 3-hourly credential renewal goes out directly.
    pub fn set_upstream(&self, u: Option<u16>) {
        if let Ok(mut g) = self.0.upstream.lock() {
            *g = u;
        }
    }

    fn token(&self) -> String {
        self.0.token.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Domains, the one that worked last first.
    fn order(&self) -> Vec<String> {
        self.0.domains.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// One request raced over every API domain: the first real answer (not a 429 / 5xx) wins and its domain
    /// goes to the front of the list for the next request.
    async fn raw(&self, method: &str, path: &str, body: Option<Vec<u8>>, token: Option<String>) -> Result<(u16, Value), String> {
        let up = self.upstream();
        let limit = if up.is_some() { 40 } else { 15 };
        let mut set = JoinSet::new();
        for (i, d) in self.order().into_iter().enumerate() {
            let (m, p, b, t) = (method.to_string(), path.to_string(), body.clone(), token.clone());
            set.spawn(async move {
                if i > 0 {
                    sleep(Duration::from_millis(350 * (i as u64).min(6))).await;
                }
                let r = timeout(Duration::from_secs(limit), call(&d, &m, &p, b.as_deref(), t.as_deref(), up))
                    .await
                    .unwrap_or_else(|_| Err("timed out".to_string()));
                (d, r)
            });
        }
        let mut last = String::from("no API domain answered");
        while let Some(j) = set.join_next().await {
            match j {
                Ok((d, Ok((st, v)))) => {
                    if st == 429 || st >= 500 {
                        last = format!("{d}: HTTP {st}");
                        continue;
                    }
                    if let Ok(mut g) = self.0.domains.lock() {
                        if let Some(k) = g.iter().position(|x| *x == d) {
                            let x = g.remove(k);
                            g.insert(0, x);
                        }
                    }
                    set.abort_all();
                    return Ok((st, v));
                }
                Ok((d, Err(e))) => last = format!("{d}: {e}"),
                Err(e) => last = e.to_string(),
            }
        }
        Err(last)
    }

    /// Anonymous guest token (`/v3/launch/`).
    async fn launch(&self) -> Result<String, String> {
        let body = json!({
            "udid": self.0.udid,
            "appVersion": "5.0.2",
            "platform": "chrome",
            "platformVersion": UA,
            "timeZone": "UTC",
            "deviceName": "Chrome 130",
        });
        let (st, v) = self.raw("POST", "/v3/launch/", Some(body.to_string().into_bytes()), None).await?;
        match (st, v["access"].as_str()) {
            (200, Some(a)) if !a.is_empty() => {
                if let Ok(mut g) = self.0.token.lock() {
                    *g = a.to_string();
                }
                let _ = std::fs::write(self.0.root.join("veepn_token.txt"), format!("{}\t{a}", now_secs()));
                Ok(a.to_string())
            }
            _ => Err(format!("VeePN refused the guest login (HTTP {st})")),
        }
    }

    /// An authenticated request; a rejected token is replaced once and the request repeated.
    async fn request(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
        let bytes = body.map(|b| b.to_string().into_bytes());
        for attempt in 0..2 {
            if self.token().is_empty() {
                self.launch().await?;
            }
            let (st, v) = self.raw(method, path, bytes.clone(), Some(self.token())).await?;
            if (st == 401 || st == 403) && attempt == 0 {
                self.launch().await?;
                continue;
            }
            if (200..300).contains(&st) {
                return Ok(v);
            }
            return Err(format!("HTTP {st}"));
        }
        Err("the token was rejected".into())
    }

    /// Extra API domains from the public reserve lists.
    async fn reserve(&self) {
        let up = self.upstream();
        let mut found: Vec<String> = Vec::new();
        for (host, path) in RESERVE {
            let Ok(Ok((200, v))) = timeout(Duration::from_secs(20), call(&format!("https://{host}"), "GET", path, None, None, up)).await else {
                continue;
            };
            let mut add = |x: &Value| {
                if let Some(s) = x.as_str() {
                    let s = s.trim().trim_end_matches('/').to_string();
                    if valid_domain(&s) {
                        found.push(s);
                    }
                }
            };
            if let Some(a) = v["domains"]["free"].as_array() {
                a.iter().for_each(&mut add);
            }
            match &v["free"] {
                Value::Array(a) => a.iter().for_each(&mut add),
                x => add(x),
            }
        }
        if let Ok(mut g) = self.0.domains.lock() {
            for d in found.into_iter().take(10) {
                if !g.contains(&d) {
                    g.push(d);
                }
            }
        }
    }

    /// Finds a working API domain and a guest token (cached for a week). Uses `upstream` (a temporary Tor) if given.
    pub async fn open(root: &Path, upstream: Option<u16>, say: Say<'_>) -> Result<Api, String> {
        let api = Api(Arc::new(Inner {
            root: root.to_path_buf(),
            udid: udid(root),
            upstream: Mutex::new(upstream),
            domains: Mutex::new(DEFAULT_DOMAINS.iter().map(|s| s.to_string()).collect()),
            token: Mutex::new(String::new()),
        }));
        if let Ok(s) = std::fs::read_to_string(root.join("veepn_token.txt")) {
            if let Some((t, tok)) = s.trim().split_once('\t') {
                if t.parse::<u64>().map_or(false, |t| now_secs().saturating_sub(t) < TOKEN_TTL_SECS) && !tok.is_empty() {
                    if let Ok(mut g) = api.0.token.lock() {
                        *g = tok.to_string();
                    }
                    return Ok(api);
                }
            }
        }
        if api.launch().await.is_ok() {
            return Ok(api);
        }
        say("VeePN's usual addresses didn't answer, trying the reserve list…".into());
        api.reserve().await;
        api.launch().await.map(|_| api.clone())
    }

    /// Regions worth testing: the API's own "optimal" pick first, then every free location.
    pub async fn regions(&self) -> Vec<String> {
        let (opt, locs) = tokio::join!(
            self.request("GET", "/v3/location/optimal/", None),
            self.request("GET", "/v3/location/extension/", None)
        );
        let mut out: Vec<String> = Vec::new();
        if let Ok(v) = opt {
            if v["proxyType"].as_i64() == Some(0) {
                if let Some(r) = v["region"].as_str() {
                    out.push(r.to_string());
                }
            }
        }
        if let Ok(v) = locs {
            for l in v["locations"].as_array().into_iter().flatten() {
                if l["proxyType"].as_i64() == Some(0) {
                    if let Some(r) = l["region"].as_str() {
                        if !r.is_empty() && !out.iter().any(|x| x == r) {
                            out.push(r.to_string());
                        }
                    }
                }
            }
        }
        if out.len() < 2 {
            for r in FALLBACK_REGIONS {
                if !out.iter().any(|x| x == r) {
                    out.push(r.to_string());
                }
            }
        }
        out.truncate(12);
        out
    }

    pub async fn servers(&self, region: &str) -> Result<Vec<Srv>, String> {
        let v = self
            .request("POST", "/v3/server/list/", Some(json!({"protocol": "https", "region": region, "type": 0})))
            .await?;
        let list = v.as_array().ok_or_else(|| format!("no server list for {region}"))?;
        let mut out: Vec<Srv> = Vec::new();
        for s in list {
            let addresses: Vec<String> = s["addresses"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).filter(|x| !x.is_empty()).collect())
                .unwrap_or_default();
            let port = s["port"].as_u64().unwrap_or(0) as u16;
            if addresses.is_empty() || port == 0 {
                continue;
            }
            out.push(Srv {
                addresses,
                port,
                user: s["username"].as_str().unwrap_or("").to_string(),
                pass: s["password"].as_str().unwrap_or("").to_string(),
            });
        }
        if out.is_empty() {
            Err(format!("no usable servers for {region}"))
        } else {
            Ok(out)
        }
    }
}

/// Server entries -> endpoints with a resolved IP (one per server), all regions at once.
pub async fn resolve_endpoints(srvs: Vec<(String, Vec<Srv>)>, upstream: Option<u16>) -> Vec<Endpoint> {
    let per = if upstream.is_some() { 3 } else { PER_REGION };
    let mut set = JoinSet::new();
    for (region, list) in srvs {
        for s in list.into_iter().take(per) {
            let region = region.clone();
            set.spawn(async move {
                for a in s.addresses.iter().take(3) {
                    if let Some(ip) = resolve(a, upstream).await.first() {
                        return Some(Endpoint {
                            region: region.clone(),
                            name: a.clone(),
                            addr: SocketAddr::new(*ip, s.port),
                            user: s.user.clone(),
                            pass: s.pass.clone(),
                        });
                    }
                }
                None
            });
        }
    }
    let mut out: Vec<Endpoint> = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok(Some(e)) = r {
            if !out.iter().any(|x| x.addr == e.addr) {
                out.push(e);
            }
        }
    }
    out
}
