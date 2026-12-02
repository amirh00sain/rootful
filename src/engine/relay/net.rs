//! Small network helpers for the relay: dial a *name* (directly or through a local SOCKS5 proxy such as the Tor
//! that deploys the relay), resolve the relay's own domain (system DNS first, then DNS-over-HTTPS, because the
//! system resolver is often the first thing a filter poisons), and a tiny HTTPS client for the platform APIs.
//!
//! Nothing here goes through the relay chain itself: this is how the chain finds its own server.

use super::super::opera::tls;
use rustls::pki_types::ServerName;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{client::TlsStream, TlsConnector};

/// SOCKS5 CONNECT by *name* (ATYP 3): the proxy (Tor) resolves it, so nothing is looked up on this machine.
pub async fn socks_named(port: u16, host: &str, dst: u16, secs: u64) -> Result<TcpStream, String> {
    let work = async {
        let e = |x: std::io::Error| x.to_string();
        if host.len() > 255 {
            return Err("host name too long".to_string());
        }
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.map_err(e)?;
        s.write_all(&[5, 1, 0]).await.map_err(e)?;
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await.map_err(e)?;
        if r != [5, 0] {
            return Err("SOCKS handshake failed".to_string());
        }
        let mut req = vec![5u8, 1, 0, 3, host.len() as u8];
        req.extend_from_slice(host.as_bytes());
        req.extend_from_slice(&dst.to_be_bytes());
        s.write_all(&req).await.map_err(e)?;
        let mut h = [0u8; 4];
        s.read_exact(&mut h).await.map_err(e)?;
        if h[1] != 0 {
            return Err(format!("the proxy refused {host} (code {})", h[1]));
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
        let _ = s.set_nodelay(true);
        Ok(s)
    };
    timeout(Duration::from_secs(secs), work).await.map_err(|_| format!("{host}: connect through the proxy timed out"))?
}

/// TLS to `host:port` (normal certificate check, SNI = `host`), through `upstream` when given, else directly.
pub async fn tls_named(upstream: Option<u16>, host: &str, port: u16, secs: u64) -> Result<TlsStream<TcpStream>, String> {
    let tcp = match upstream {
        Some(p) => socks_named(p, host, port, secs).await?,
        None => dial_domain(host, port, secs).await?,
    };
    let name = ServerName::try_from(host.to_string()).map_err(|e| format!("{host}: {e}"))?;
    timeout(Duration::from_secs(secs), TlsConnector::from(tls::std_config()).connect(name, tcp))
        .await
        .map_err(|_| format!("{host}: TLS handshake timed out"))?
        .map_err(|e| format!("{host}: TLS: {e}"))
}

/// One HTTPS request (`Connection: close`, body capped at 1 MiB by `tls::http`).
pub async fn https(
    upstream: Option<u16>,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> Result<tls::Resp, String> {
    let mut s = tls_named(upstream, host, 443, 25).await?;
    timeout(Duration::from_secs(60), tls::http(&mut s, host, method, path, headers, body))
        .await
        .map_err(|_| format!("{host}: no answer"))?
}

// ---------------------------------------------------------------- the relay's own domain

static CACHE: Mutex<Option<HashMap<String, (Instant, Vec<IpAddr>)>>> = Mutex::new(None);

fn cached(domain: &str) -> Option<Vec<IpAddr>> {
    let g = CACHE.lock().ok()?;
    let (t, v) = g.as_ref()?.get(domain)?;
    (t.elapsed() < Duration::from_secs(300) && !v.is_empty()).then(|| v.clone())
}

fn remember(domain: &str, v: &[IpAddr]) {
    if let Ok(mut g) = CACHE.lock() {
        g.get_or_insert_with(HashMap::new).insert(domain.to_string(), (Instant::now(), v.to_vec()));
    }
}

/// Forget what was resolved (the relay was redeployed, or an address stopped answering).
pub fn forget(domain: &str) {
    if let Ok(mut g) = CACHE.lock() {
        if let Some(m) = g.as_mut() {
            m.remove(domain);
        }
    }
}

/// System DNS first, then DNS-over-HTTPS by IP (1.1.1.1 / 8.8.8.8), merged without duplicates.
async fn resolve(domain: &str, port: u16) -> Vec<IpAddr> {
    if let Some(v) = cached(domain) {
        return v;
    }
    let mut out: Vec<IpAddr> = Vec::new();
    if let Ok(Ok(it)) = timeout(Duration::from_secs(5), tokio::net::lookup_host((domain, port))).await {
        for a in it {
            if !out.contains(&a.ip()) {
                out.push(a.ip());
            }
        }
    }
    for ip in doh(domain).await {
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    // IPv4 first: relay platforms all answer on it, and it avoids slow IPv6 timeouts on broken networks.
    out.sort_by_key(|a| a.is_ipv6());
    if !out.is_empty() {
        remember(domain, &out);
    }
    out
}

async fn doh(domain: &str) -> Vec<IpAddr> {
    for resolver in [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)] {
        let ip = IpAddr::V4(resolver);
        let Ok(mut s) = tls::connect_direct(None, SocketAddr::new(ip, 443), tls::std_config(), ServerName::from(ip), 4).await else {
            continue;
        };
        let path = if resolver == Ipv4Addr::new(1, 1, 1, 1) {
            format!("/dns-query?name={domain}&type=A")
        } else {
            format!("/resolve?name={domain}&type=A")
        };
        let h = [("Accept", "application/dns-json".to_string())];
        let Ok(Ok(r)) = timeout(Duration::from_secs(5), tls::http(&mut s, &resolver.to_string(), "GET", &path, &h, &[])).await else {
            continue;
        };
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&r.body) else { continue };
        let found: Vec<IpAddr> = v["Answer"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|a| a["type"].as_u64() == Some(1))
            .filter_map(|a| a["data"].as_str()?.parse::<IpAddr>().ok())
            .collect();
        if !found.is_empty() {
            return found;
        }
    }
    Vec::new()
}

/// TCP to the relay's domain, directly (never through the relay chain).
pub async fn dial_domain(domain: &str, port: u16, secs: u64) -> Result<TcpStream, String> {
    let addrs = resolve(domain, port).await;
    if addrs.is_empty() {
        return Err(format!("can't resolve {domain}"));
    }
    let mut last = String::new();
    for ip in addrs.into_iter().take(5) {
        let a = SocketAddr::new(ip, port);
        match timeout(Duration::from_secs(secs.min(8)), TcpStream::connect(a)).await {
            Ok(Ok(s)) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Ok(Err(e)) => last = format!("{a}: {e}"),
            Err(_) => last = format!("{a}: connect timed out"),
        }
    }
    forget(domain);
    Err(last)
}
