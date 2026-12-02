//! Bridge lists from the internet (the scriptzteam Tor-Bridges-Collector obfs4 list + your own URLs).
//!
//! Every connect starts a short download in the background (it never delays the connect); if that is blocked
//! on your network, a refresh runs through Tor right after a successful connection. The result is cached in
//! `remote_cache.txt` and tested with a real handshake on the next connect (see ptprobe.rs).
//!
//! Add your own sources, one https URL per line, to `<config>/x-vpn/sources.txt`.
//! Scraped lists are full of dead and junk entries (private IPs, 8.8.8.8, ...): `Bridge::sane()` drops those.

use super::{bridges::Bridge, store::Store};
use std::{collections::HashSet, time::Duration};

pub const DEFAULT_SOURCES: &[&str] = &[
    "https://raw.githubusercontent.com/scriptzteam/Tor-Bridges-Collector/refs/heads/main/bridges-obfs4",
    // CDN mirror of the same repo, for networks where raw.githubusercontent.com is blocked
    "https://cdn.jsdelivr.net/gh/scriptzteam/Tor-Bridges-Collector@main/bridges-obfs4",
];

pub fn sources(store: &Store) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_to_string(store.root().join("sources.txt"))
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("https://"))
        .map(str::to_string)
        .collect();
    v.extend(DEFAULT_SOURCES.iter().map(|s| s.to_string()));
    v
}

/// Every download of the app goes through the relay chain when one is on; `socks` (a Tor / engine port) wins.
pub(super) async fn get(url: &str, socks: Option<u16>, limit: Duration) -> Result<String, String> {
    get_raw(url, socks.or_else(super::relay::port), limit).await
}

#[cfg(not(target_os = "android"))]
pub(super) async fn get_raw(url: &str, socks: Option<u16>, limit: Duration) -> Result<String, String> {
    let mut b = reqwest::Client::builder().timeout(limit).user_agent("x-vpn");
    if let Some(p) = socks {
        // socks5h: let Tor resolve the name
        b = b.proxy(reqwest::Proxy::all(format!("socks5h://127.0.0.1:{p}")).map_err(|e| e.to_string())?);
    }
    let client = b.build().map_err(|e| e.to_string())?;
    let r = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("HTTP {}", r.status()));
    }
    r.text().await.map_err(|e| e.to_string())
}

/// Android has no HTTPS stack in the Rust build; the Kotlin side (XVpn.httpGet) does the request.
#[cfg(target_os = "android")]
pub(super) async fn get_raw(url: &str, socks: Option<u16>, limit: Duration) -> Result<String, String> {
    let url = url.to_string();
    let ms = limit.as_millis().min(60_000) as i32;
    match tokio::task::spawn_blocking(move || crate::platform::android::http_get(&url, socks, ms)).await {
        Ok(r) => r,
        Err(e) => Err(e.to_string()),
    }
}

/// Downloads all `urls` in parallel, keeps the lines that look like usable bridges, and replaces the cache
/// if anything came back. Returns how many bridges were kept.
pub async fn refresh(urls: Vec<String>, socks: Option<u16>, limit: Duration) -> usize {
    let mut set = tokio::task::JoinSet::new();
    for u in urls {
        set.spawn(async move { get(&u, socks, limit).await });
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok(Ok(text)) = r {
            for l in text.lines() {
                if out.len() >= 8000 {
                    break;
                }
                if let Some(b) = Bridge::parse(l) {
                    if b.sane() && seen.insert(b.line.clone()) {
                        out.push(b.line);
                    }
                }
            }
        }
    }
    if !out.is_empty() {
        Store::open().save_remote(&out);
    }
    out.len()
}

/// After a successful connection: if the cache is stale (the direct download was blocked), refresh it through Tor.
pub fn spawn_refresh(socks_port: u16) {
    tokio::spawn(async move {
        let st = Store::open();
        if st.remote_age().map_or(false, |a| a < Duration::from_secs(3 * 3600)) {
            return;
        }
        let urls = sources(&st);
        let _ = refresh(urls, Some(socks_port), Duration::from_secs(40)).await;
    });
}
