//! Bridge lines: parsing, sanity checks and the plain TCP probe (used for webtunnel / vanilla bridges;
//! obfs4 is verified with a real handshake in ptprobe.rs).

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{net::TcpStream, sync::Semaphore, task::JoinSet, time::timeout};

#[derive(Clone, Debug)]
pub struct Bridge {
    /// "obfs4", "webtunnel", "snowflake", "meek_lite", or "vanilla" (plain `IP:port FINGERPRINT`).
    pub transport: String,
    /// The line exactly as Tor wants it after `Bridge ` (whitespace normalised, obfs4 `iat-mode` forced to 0).
    pub line: String,
}

/// Public resolvers / anycast addresses that answer TCP but are never bridges (collector lists contain them).
const NOT_BRIDGES: [[u8; 4]; 10] = [
    [1, 0, 0, 1],
    [1, 1, 1, 1],
    [1, 1, 1, 2],
    [1, 1, 1, 3],
    [8, 8, 8, 8],
    [8, 8, 4, 4],
    [9, 9, 9, 9],
    [149, 112, 112, 112],
    [208, 67, 222, 222],
    [208, 67, 220, 220],
];

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_multicast()
                || a.is_broadcast()
                || a.is_documentation()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                || NOT_BRIDGES.contains(&o))
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80)
        }
    }
}

impl Bridge {
    pub fn parse(raw: &str) -> Option<Self> {
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            return None;
        }
        let l = l.strip_prefix("Bridge ").map(str::trim).unwrap_or(l);
        let first = l.split_whitespace().next()?;
        // Transport names never contain ':'; an address (v4 or [v6]) always does.
        let transport = if first.contains(':') { "vanilla".to_string() } else { first.to_ascii_lowercase() };
        let mut line = l.split_whitespace().collect::<Vec<&str>>().join(" ");
        if transport == "obfs4" {
            // `iat-mode` 1/2 slows our own upload down on purpose (timing obfuscation). It is a per-side setting,
            // not part of the handshake, so the client can always use 0.
            line = line
                .split(' ')
                .map(|t| if t.starts_with("iat-mode=") { "iat-mode=0" } else { t })
                .collect::<Vec<&str>>()
                .join(" ");
        }
        Some(Self { transport, line })
    }

    /// Where a plain TCP probe makes sense. Snowflake / meek have nothing to probe, and webtunnel
    /// lines carry a placeholder IP, so for those we look at the host in `url=`.
    pub fn probe_target(&self) -> Option<String> {
        match self.transport.as_str() {
            "vanilla" => self.line.split_whitespace().next().map(str::to_string),
            "obfs4" | "scramblesuit" => self.line.split_whitespace().nth(1).map(str::to_string),
            "webtunnel" => {
                let url = self.line.split_whitespace().find_map(|t| t.strip_prefix("url="))?;
                let host = url.split("://").nth(1)?.split('/').next()?;
                Some(if host.contains(':') { host.to_string() } else { format!("{host}:443") })
            }
            _ => None,
        }
    }

    /// Filters junk out of scraped lists: private/reserved addresses, public DNS resolvers, broken obfs4 lines.
    pub fn sane(&self) -> bool {
        match self.transport.as_str() {
            "obfs4" => {
                let Some(t) = self.probe_target() else { return false };
                let Ok(sa) = t.parse::<SocketAddr>() else { return false };
                if sa.port() == 0 || !public_ip(sa.ip()) {
                    return false;
                }
                let cert_ok = self
                    .line
                    .split_whitespace()
                    .any(|x| x.strip_prefix("cert=").map_or(false, |c| c.len() >= 60 && c.len() <= 90));
                let fp_ok = match self.line.split_whitespace().nth(2) {
                    Some(f) if !f.contains('=') => f.len() == 40 && f.chars().all(|c| c.is_ascii_hexdigit()),
                    _ => true,
                };
                cert_ok && fp_ok
            }
            "vanilla" => match self.probe_target().and_then(|t| t.parse::<SocketAddr>().ok()) {
                Some(sa) => sa.port() != 0 && public_ip(sa.ip()),
                None => false,
            },
            _ => true,
        }
    }

    /// The `key=value;key=value` string a pluggable transport expects in the SOCKS username (PT spec).
    pub fn pt_args(&self) -> String {
        let esc = |s: &str| s.replace('\\', "\\\\").replace(';', "\\;").replace('=', "\\=");
        let mut parts: Vec<String> = Vec::new();
        let mut has_iat = false;
        for t in self.line.split_whitespace().skip(1) {
            if let Some((k, v)) = t.split_once('=') {
                if k == "iat-mode" {
                    has_iat = true;
                }
                parts.push(format!("{}={}", esc(k), esc(v)));
            }
        }
        if !has_iat {
            parts.push("iat-mode=0".to_string());
        }
        parts.join(";")
    }
}

/// TCP-connect to every candidate (at most 128 at a time); keep the ones that answered, fastest first.
/// (This does not do any handshake — a bridge that answers TCP can still fail later.)
pub async fn probe(cands: Vec<Bridge>, per: Duration) -> Vec<(Bridge, Duration)> {
    let sem = Arc::new(Semaphore::new(128));
    let mut set = JoinSet::new();
    for b in cands {
        let Some(target) = b.probe_target() else { continue };
        let sem = sem.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await;
            let t = Instant::now();
            let ok = matches!(timeout(per, TcpStream::connect(target)).await, Ok(Ok(_)));
            (b, ok.then(|| t.elapsed()))
        });
    }
    let mut out = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok((b, Some(d))) = r {
            out.push((b, d));
        }
    }
    out.sort_by_key(|(_, d)| *d);
    out
}
