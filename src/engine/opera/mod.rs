//! Opera engine: Opera's built-in free VPN (SurfEasy), written in Rust. Port of the Go `opera-proxy` engine.
//!
//! `Instance::start` does everything on its own, like the Tor side does:
//!   1. finds the API (DNS-over-HTTPS by IP, because system DNS is often poisoned),
//!   2. registers an anonymous device and *discovers* the servers of every region,
//!   3. tests all of them in parallel and keeps the working ones, fastest first (the rest are fail-over),
//!   4. listens on a random 127.0.0.1 SOCKS5 port. System proxy and TUN just point at that port.
//! The login is renewed every 4 hours in the background.

mod proxy;
mod se;
pub(in crate::engine) mod tls;

use super::Say;
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
    time::{sleep, timeout},
};

pub use proxy::Endpoint;

/// Endpoints the discovery returned when this was written. Only used when the discover call itself fails
/// (the proxy credentials still come from the API).
const FALLBACK: &str = include_str!("servers.csv");

const REFRESH: Duration = Duration::from_secs(4 * 3600);

fn fallback_servers() -> Vec<Endpoint> {
    FALLBACK
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.trim().split(',').collect();
            if f.len() < 5 {
                return None;
            }
            let ip: IpAddr = f[3].trim().parse().ok()?;
            let port: u16 = f[4].trim().parse().ok()?;
            Some(Endpoint { cc: f[0].trim().to_string(), name: f[2].trim().to_ascii_lowercase(), addr: SocketAddr::new(ip, port) })
        })
        .collect()
}

pub struct Instance {
    pub socks_port: u16,
    pool: Arc<proxy::Pool>,
    api: IpAddr,
    best: Duration,
    alive: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

/// Everything the API gives us: a registered device (credentials) and the server list.
pub struct Prepared {
    session: se::Session,
    eps: Vec<Endpoint>,
}

/// Step 1: find the API, register an anonymous device, discover the servers. This is the part censors block
/// ("Opera's endpoints can't be found"); with `upstream = Some(tor_socks_port)` it goes through Tor instead.
/// Only this step uses the upstream: the servers themselves are always tested and used directly.
pub async fn prepare(store_root: &Path, upstream: Option<u16>, say: Say<'_>) -> Result<Prepared, String> {
    say("Finding Opera's servers…".into());
    let ips = se::resolve_api(store_root, upstream).await;
    if ips.is_empty() {
        return Err("Can't find Opera's API address (DNS-over-HTTPS and system DNS both failed)".into());
    }

    // Several API addresses at once, first registration that works wins (a blackholed one no longer costs 40 s).
    say("Registering with Opera…".into());
    let per: u64 = if upstream.is_some() { 60 } else { 25 };
    let n = if upstream.is_some() { 2 } else { 4 };
    let mut set = tokio::task::JoinSet::new();
    for ip in ips.iter().take(n) {
        let addr = SocketAddr::new(*ip, 443);
        set.spawn(async move {
            timeout(Duration::from_secs(per), se::Session::open(addr, upstream))
                .await
                .unwrap_or_else(|_| Err("timed out".to_string()))
        });
    }
    let mut last = String::from("no answer");
    let mut session = None;
    while let Some(r) = set.join_next().await {
        match r {
            Ok(Ok(s)) => {
                session = Some(s);
                break;
            }
            Ok(Err(e)) => last = e,
            Err(e) => last = e.to_string(),
        }
    }
    drop(set); // aborts the attempts that are still running
    let Some(mut session) = session else {
        return Err(format!("Opera's API didn't answer ({last})"));
    };
    se::save_api_ip(store_root, session.api.ip());

    say("Discovering servers…".into());
    let mut eps = session.discover_all().await;
    if eps.is_empty() {
        say("Discovery gave nothing, using the built-in server list…".into());
        eps = fallback_servers();
    }
    if eps.is_empty() {
        return Err("Opera returned no servers".into());
    }
    Ok(Prepared { session, eps })
}

impl Instance {
    /// `prepare` + `launch` in one go (direct connection).
    pub async fn start(store_root: &Path, bypass_ir: bool, say: Say<'_>) -> Result<Instance, String> {
        let p = prepare(store_root, None, say).await?;
        Self::launch(p, bypass_ir, say).await
    }

    /// Step 2: test every server (directly), keep the working ones fastest first, open the local SOCKS5 port.
    pub async fn launch(p: Prepared, bypass_ir: bool, say: Say<'_>) -> Result<Instance, String> {
        let Prepared { mut session, eps } = p;
        session.set_upstream(None); // the 4-hourly renewal goes out directly
        let api = session.api.ip();

        let (user, pass) = session.proxy_creds();
        say(format!("Testing {} servers…", eps.len()));
        let ranked = proxy::rank(eps, &user, &pass).await;
        let Some((first, best)) = ranked.first().cloned() else {
            return Err("None of the Opera servers carried traffic".into());
        };
        say(format!("Fastest: {} ({} ms)", first.name, best.as_millis()));
        let pool = Arc::new(proxy::Pool::new(ranked.into_iter().map(|(e, _)| e).collect(), &user, &pass));
        pool.refill(); // warm TLS connections, so the first pages don't each pay the full handshake

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|e| format!("Can't open the local proxy port ({e})"))?;
        let socks_port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let (stop_tx, stop_rx) = watch::channel(false);
        let alive = Arc::new(AtomicBool::new(true));

        let serve = tokio::spawn(proxy::serve(listener, pool.clone(), bypass_ir, stop_rx.clone(), alive.clone()));
        let renew = tokio::spawn(renew_loop(session, pool.clone(), stop_rx));

        Ok(Instance { socks_port, pool, api, best, alive, stop: stop_tx, tasks: vec![serve, renew] })
    }

    pub fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed) && self.tasks.iter().all(|t| !t.is_finished())
    }

    /// Short description for the UI note.
    pub fn label(&self) -> String {
        let e = self.pool.current();
        format!("Opera · {} {} · {} ms", e.cc, e.name, self.best.as_millis())
    }

    /// Everything the app must reach *outside* a TUN tunnel: every Opera server (fail-over may pick any of
    /// them) and the API (credential renewal), as `ip/32` / `ip/128`.
    /// The regions (Europe / Americas / Asia) that have a working server, fastest first.
    pub fn locations(&self) -> Vec<super::Loc> {
        self.pool.regions().into_iter().map(|r| super::Loc { name: super::country_name(&r), id: r }).collect()
    }

    pub fn current_location(&self) -> String {
        self.pool.current().cc.clone()
    }

    pub fn select_location(&self, id: &str) {
        self.pool.select_cc(id);
    }

    pub fn bypass_cidrs(&self) -> Vec<String> {
        let mut v: Vec<IpAddr> = self.pool.ips();
        v.push(self.api);
        let mut out: Vec<String> = Vec::new();
        for ip in v {
            let c = match ip {
                IpAddr::V4(a) => format!("{a}/32"),
                IpAddr::V6(a) => format!("{a}/128"),
            };
            if !out.contains(&c) {
                out.push(c);
            }
        }
        out
    }

    pub async fn stop(self) {
        let _ = self.stop.send(true);
        for t in &self.tasks {
            t.abort();
        }
        // Give the aborted accept loop a moment so the port is really released.
        sleep(Duration::from_millis(50)).await;
    }
}

/// Every 4 hours: log in again and ask for a new device password (the old one expires).
async fn renew_loop(mut s: se::Session, pool: Arc<proxy::Pool>, mut stop: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            _ = sleep(REFRESH) => {}
            _ = stop.changed() => return,
        }
        loop {
            match timeout(Duration::from_secs(60), s.refresh()).await {
                Ok(Ok(())) => {
                    let (u, p) = s.proxy_creds();
                    pool.set_creds(&u, &p);
                    break;
                }
                _ => {
                    tokio::select! {
                        _ = sleep(Duration::from_secs(30)) => {}
                        _ = stop.changed() => return,
                    }
                }
            }
        }
    }
}

/// End-to-end check through our own SOCKS port: a plain HTTP 204 page by *name* (so it also proves the
/// proxy resolves names). Returns the time to the first answer.
pub async fn verify(port: u16) -> Result<Duration, String> {
    let mut last = String::from("no answer");
    for host in ["cp.cloudflare.com", "connectivitycheck.gstatic.com"] {
        match timeout(Duration::from_secs(12), verify_one(port, host)).await {
            Ok(Ok(d)) => return Ok(d),
            Ok(Err(e)) => last = e,
            Err(_) => last = "timed out".into(),
        }
    }
    Err(format!("Opera connected but traffic doesn't flow ({last})"))
}

async fn verify_one(port: u16, host: &str) -> Result<Duration, String> {
    let e = |x: std::io::Error| x.to_string();
    let t = Instant::now();
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.map_err(e)?;
    s.write_all(&[5, 1, 0]).await.map_err(e)?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.map_err(e)?;
    if r != [5, 0] {
        return Err("SOCKS handshake failed".into());
    }
    let mut req = vec![5u8, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&80u16.to_be_bytes());
    s.write_all(&req).await.map_err(e)?;
    let mut h = [0u8; 10];
    s.read_exact(&mut h).await.map_err(e)?;
    if h[1] != 0 {
        return Err(format!("the proxy refused the stream (code {})", h[1]));
    }
    s.write_all(format!("GET /generate_204 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).await.map_err(e)?;
    let mut b = [0u8; 128];
    let n = s.read(&mut b).await.map_err(e)?;
    let head = String::from_utf8_lossy(&b[..n]);
    if head.starts_with("HTTP/") {
        Ok(t.elapsed())
    } else {
        Err("not an HTTP answer".into())
    }
}
