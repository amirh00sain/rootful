//! VeePN engine: the free VeePN network (the one behind the Chrome extension), written in Rust. Port of the
//! Python VPeeN client's protocol. Like the Opera engine it does everything by itself:
//!   1. finds a working API domain (all of them race; DNS-over-HTTPS when the system DNS is poisoned),
//!   2. gets a guest token and asks for EVERY free location's servers (plus the API's own "optimal" pick),
//!   3. tests all servers of all locations in parallel with a real `CONNECT`, fastest first. The fastest one
//!      decides the location, the others stay as fail-over,
//!   4. listens on a random 127.0.0.1 SOCKS5 port. System proxy and TUN just point at that port.
//! The server credentials are renewed every 3 hours, or at once when a server refuses them.

mod api;
mod proxy;

use super::{opera, Say};
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::watch,
    task::JoinHandle,
    time::{sleep, timeout},
};

pub use proxy::Endpoint;

/// The browser the API expects to talk to.
const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";

const REFRESH: Duration = Duration::from_secs(3 * 3600);

pub struct Instance {
    pub socks_port: u16,
    pool: Arc<proxy::Pool>,
    best: Duration,
    alive: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

/// Everything the API gives us: a guest login and the resolved servers of every free location.
pub struct Prepared {
    api: api::Api,
    eps: Vec<Endpoint>,
}

/// Step 1: find the API, log in as a guest, list the servers of every location. This is the part censors
/// block; with `upstream = Some(tor_socks_port)` it goes through Tor instead. The servers themselves are always
/// tested and used directly.
pub async fn prepare(store_root: &Path, upstream: Option<u16>, say: Say<'_>) -> Result<Prepared, String> {
    say("Finding VeePN's servers…".into());
    let limit = if upstream.is_some() { 120 } else { 60 };
    let api = timeout(Duration::from_secs(limit), api::Api::open(store_root, upstream, say))
        .await
        .map_err(|_| "VeePN's API didn't answer in time".to_string())??;

    say("Listing the locations…".into());
    let regions = timeout(Duration::from_secs(limit), api.regions())
        .await
        .map_err(|_| "VeePN's location list timed out".to_string())?;
    let mut set = tokio::task::JoinSet::new();
    for r in regions {
        let api = api.clone();
        set.spawn(async move {
            let s = timeout(Duration::from_secs(limit), api.servers(&r))
                .await
                .unwrap_or_else(|_| Err("timed out".to_string()));
            (r, s)
        });
    }
    let mut srvs: Vec<(String, Vec<api::Srv>)> = Vec::new();
    while let Some(j) = set.join_next().await {
        if let Ok((r, Ok(s))) = j {
            srvs.push((r, s));
        }
    }
    if srvs.is_empty() {
        return Err("VeePN returned no servers".into());
    }
    say(format!("Resolving servers in {} locations…", srvs.len()));
    let eps = api::resolve_endpoints(srvs, upstream).await;
    if eps.is_empty() {
        return Err("Couldn't resolve any VeePN server address".into());
    }
    Ok(Prepared { api, eps })
}

impl Instance {
    /// Step 2: test every server (directly), keep the working ones fastest first, open the local SOCKS5 port.
    pub async fn launch(p: Prepared, bypass_ir: bool, say: Say<'_>) -> Result<Instance, String> {
        let Prepared { api, eps } = p;
        api.set_upstream(None); // the renewal goes out directly
        say(format!("Testing {} servers in all locations…", eps.len()));
        let ranked = proxy::rank(eps).await;
        let Some((first, best)) = ranked.first().cloned() else {
            return Err("None of the VeePN servers carried traffic".into());
        };
        say(format!("Fastest location: {} ({} ms)", first.region.to_uppercase(), best.as_millis()));
        let pool = Arc::new(proxy::Pool::new(ranked.into_iter().map(|(e, _)| e).collect()));
        pool.refill(); // warm TLS connections, so the first pages don't each pay the full handshake

        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| format!("Can't open the local proxy port ({e})"))?;
        let socks_port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let (stop_tx, stop_rx) = watch::channel(false);
        let alive = Arc::new(AtomicBool::new(true));

        let serve = tokio::spawn(proxy::serve(listener, pool.clone(), bypass_ir, stop_rx.clone(), alive.clone()));
        let renew = tokio::spawn(renew_loop(api, pool.clone(), stop_rx));

        Ok(Instance { socks_port, pool, best, alive, stop: stop_tx, tasks: vec![serve, renew] })
    }

    pub fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed) && self.tasks.iter().all(|t| !t.is_finished())
    }

    /// Short description for the UI note.
    pub fn label(&self) -> String {
        match self.pool.current() {
            Some(e) => format!("VeePN · {} · {} ms", e.region.to_uppercase(), self.best.as_millis()),
            None => "VeePN".to_string(),
        }
    }

    /// Every location that has a working server, fastest first.
    pub fn locations(&self) -> Vec<super::Loc> {
        self.pool.regions().into_iter().map(|r| super::Loc { name: super::place_name(&r), id: r }).collect()
    }

    pub fn current_location(&self) -> String {
        self.pool.current().map(|e| e.region).unwrap_or_default()
    }

    /// New connections go to the fastest server of `id` (the fail-over list stays as it is).
    pub fn select_location(&self, id: &str) {
        self.pool.select_region(id);
    }

    /// Every server (fail-over may pick any of them) as `ip/32` / `ip/128`: they must stay outside a TUN tunnel.
    pub fn bypass_cidrs(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for ip in self.pool.ips() {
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
        sleep(Duration::from_millis(50)).await; // let the aborted accept loop release the port
    }
}

/// Every 3 hours (or as soon as a server refuses our login): fetch the server lists again and swap in the new
/// credentials of the servers we already use.
async fn renew_loop(api: api::Api, pool: Arc<proxy::Pool>, mut stop: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            _ = sleep(REFRESH) => {}
            _ = pool.auth_failed.notified() => {}
            _ = stop.changed() => return,
        }
        loop {
            let mut fresh: Vec<Endpoint> = Vec::new();
            for r in pool.regions() {
                if let Ok(Ok(list)) = timeout(Duration::from_secs(60), api.servers(&r)).await {
                    for s in list {
                        for a in &s.addresses {
                            fresh.push(Endpoint {
                                region: r.clone(),
                                name: a.clone(),
                                addr: SocketAddr::from(([0, 0, 0, 0], 0)),
                                user: s.user.clone(),
                                pass: s.pass.clone(),
                            });
                        }
                    }
                }
            }
            if !fresh.is_empty() {
                pool.update_creds(&fresh);
                break;
            }
            tokio::select! {
                _ = sleep(Duration::from_secs(30)) => {}
                _ = stop.changed() => return,
            }
        }
        // don't refresh again right away if several servers complained at once
        tokio::select! {
            _ = sleep(Duration::from_secs(30)) => {}
            _ = stop.changed() => return,
        }
    }
}

/// End-to-end check through our own SOCKS port (same plain-HTTP 204 test as the Opera engine).
pub async fn verify(port: u16) -> Result<Duration, String> {
    opera::verify(port).await.map_err(|e| e.replacen("Opera", "VeePN", 1))
}
