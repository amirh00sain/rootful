//! Relay chain (Settings -> Advanced -> Relay): the app's traffic leaves through a small server of your own on
//! Railway, Vercel or Cloudflare Workers, and the engines (Tor, Opera, VeePN, Firefox, Aether, Psiphon) run
//! *through* it:
//!
//!   app ── engine (Tor / Opera / ...) ── local SOCKS5 (this module) ══ WebSocket ══ relay server ── the engine's servers
//!
//! * `deploy.rs` puts the server there (through Tor) once a token is given; `server/` holds its code.
//! * `local.rs` is the SOCKS5 port every engine dials out through; `ws.rs` is the WebSocket client behind it.
//! * Everything the app does goes through it - connecting, server tests ("ping"), discovery, the engines' data
//!   connections - except the update check/download (see update.rs `routes`).
//! * The server only answers this device's id (`cfg::device_id`, shown in Settings as "id").
//!
//! "My network" (the default) switches all of this off: no relay port exists and every `relay::port()` is `None`.

mod cfg;
mod custom;
pub mod deploy;
mod local;
pub mod net;
mod ws;

use crate::engine::Say;
use std::{
    sync::{
        atomic::{AtomicU16, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{net::TcpListener, task::JoinHandle, time::sleep};

pub use deploy::{Step, StepState, View as DeployView};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Mode {
    /// No relay: the engines connect straight from this network.
    #[default]
    Mine,
    Railway,
    Vercel,
    Worker,
    /// A proxy of the user's own (address + port); its protocol is found by trying them all.
    Custom,
}

impl Mode {
    pub const ALL: [Mode; 5] = [Mode::Mine, Mode::Railway, Mode::Vercel, Mode::Worker, Mode::Custom];

    pub fn name(self) -> &'static str {
        match self {
            Mode::Mine => "My network",
            Mode::Railway => "Railway",
            Mode::Vercel => "Vercel",
            Mode::Worker => "Worker Cloudflare",
            Mode::Custom => "Custom",
        }
    }

    /// One short line for the menu (small phone screens).
    pub fn short(self) -> &'static str {
        match self {
            Mode::Mine => "Your own connection",
            Mode::Railway => "Relay deployed on Railway",
            Mode::Vercel => "Relay on Vercel (WebSocket limited)",
            Mode::Worker => "Relay on a Cloudflare Worker",
            Mode::Custom => "Your proxy: address + port",
        }
    }

    pub fn blurb(self) -> &'static str {
        match self {
            Mode::Mine => "Normal: the engines connect straight from your network",
            Mode::Railway => "A relay on Railway carries all of the app's traffic",
            Mode::Vercel => "A relay on Vercel carries all of the app's traffic (WebSocket on Vercel is limited)",
            Mode::Worker => "A relay on a Cloudflare Worker carries all of the app's traffic",
            Mode::Custom => "Your own proxy (address + port): SOCKS5, SOCKS4, HTTP or HTTPS is found automatically",
        }
    }

    pub fn token_hint(self) -> &'static str {
        match self {
            Mode::Mine | Mode::Custom => "",
            Mode::Railway => "Railway Account token (railway.com/account/tokens, create it with \"No workspace\")",
            Mode::Vercel => "Vercel token (vercel.com/account/settings/tokens)",
            Mode::Worker => "Cloudflare API token from the \"Edit Cloudflare Workers\" template (dash.cloudflare.com/profile/api-tokens)",
        }
    }

    pub fn token_url(self) -> &'static str {
        match self {
            Mode::Mine | Mode::Custom => "",
            Mode::Railway => "https://railway.com/account/tokens",
            Mode::Vercel => "https://vercel.com/account/settings/tokens",
            Mode::Worker => "https://dash.cloudflare.com/profile/api-tokens",
        }
    }

    pub(super) fn key(self) -> &'static str {
        match self {
            Mode::Mine => "mine",
            Mode::Railway => "railway",
            Mode::Vercel => "vercel",
            Mode::Worker => "worker",
            Mode::Custom => "custom",
        }
    }

    pub fn code(self) -> u8 {
        match self {
            Mode::Mine => 0,
            Mode::Railway => 1,
            Mode::Vercel => 2,
            Mode::Worker => 3,
            Mode::Custom => 4,
        }
    }

    pub fn from_code(s: &str) -> Mode {
        match s {
            "1" => Mode::Railway,
            "2" => Mode::Vercel,
            "3" => Mode::Worker,
            "4" => Mode::Custom,
            _ => Mode::Mine,
        }
    }
}

// ---------------------------------------------------------------- state

/// The local relay SOCKS5 port while a relay chain is up (0 = none).
static PORT: AtomicU16 = AtomicU16::new(0);
/// Last measured round trip to the relay, milliseconds.
static RTT: AtomicU64 = AtomicU64::new(0);

/// Set when the relay stopped answering; the UI asks the user whether to switch to My network.
static ALERT: Mutex<Option<String>> = Mutex::new(None);

fn raise(msg: String) {
    crate::applog::warn("relay", &msg);
    if let Ok(mut g) = ALERT.lock() {
        *g = Some(msg);
    }
}

/// The pending "relay isn't answering" question, if any.
pub fn alert() -> Option<String> {
    ALERT.lock().ok().and_then(|g| g.clone())
}

pub fn clear_alert() {
    if let Ok(mut g) = ALERT.lock() {
        *g = None;
    }
}

/// Settings -> Reset: forgets tokens, deployments and the custom proxy. The device id stays: relays that are
/// still deployed answer it, so a new deploy with the same id keeps working.
pub fn reset() {
    cfg::reset();
    deploy::clear_view();
    clear_alert();
}

struct Running {
    mode: Mode,
    domain: String,
    pool: Arc<local::Pool>,
    serve: JoinHandle<()>,
    watch: JoinHandle<()>,
}

static RUN: Mutex<Option<Running>> = Mutex::new(None);

/// The relay's local SOCKS5 port, `None` while no relay is on. Everything that dials out asks this.
pub fn port() -> Option<u16> {
    match PORT.load(Ordering::Relaxed) {
        0 => None,
        p => Some(p),
    }
}

pub fn active() -> bool {
    port().is_some()
}

/// This device's id (Settings shows it as "id"); deployed relays answer only this.
pub fn device_id() -> String {
    cfg::device_id()
}

/// What the Settings page shows about one platform.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Info {
    pub has_token: bool,
    pub domain: String,
}

pub fn info(mode: Mode) -> Info {
    let e = cfg::entry(mode);
    let id_ok = e.idh == cfg::id_hash(&cfg::device_id());
    Info { has_token: !e.token.is_empty(), domain: if id_ok { e.domain } else { String::new() } }
}

/// The saved custom proxy: (host, port, protocol name).
pub fn custom_info() -> Option<(String, u16, &'static str)> {
    let e = cfg::entry(Mode::Custom);
    let host = e.rf["host"].as_str()?.to_string();
    let port = e.rf["port"].as_u64()? as u16;
    let proto = custom::Proto::parse(e.rf["proto"].as_str()?)?;
    Some((host, port, proto.name()))
}

pub fn custom_forget() {
    cfg::update(Mode::Custom, |e| {
        e.domain.clear();
        e.rf = serde_json::Value::Null;
    });
}

/// Settings: tries SOCKS5 / SOCKS4 / HTTP / HTTPS on `host:port`, saves the first that works and returns its name.
pub async fn custom_add(host: String, port: u16) -> Result<String, String> {
    let host = host.trim().trim_start_matches("http://").trim_start_matches("https://").trim_end_matches('/').to_string();
    if host.is_empty() || host.contains(' ') || port == 0 {
        return Err("Enter the proxy's address and port".into());
    }
    let h = host.clone();
    let res = crate::engine::rt().spawn(async move { custom::detect(&h, port).await }).await.map_err(|e| e.to_string())??;
    let (proto, ms) = res;
    let idh = cfg::id_hash(&cfg::device_id());
    cfg::update(Mode::Custom, |e| {
        e.domain = format!("{host}:{port}");
        e.rf = serde_json::json!({ "host": host, "port": port, "proto": proto.key() });
        e.idh = idh;
    });
    Ok(format!("{} · {ms} ms", proto.name()))
}

pub fn set_token(mode: Mode, token: &str) {
    let t = token.trim().to_string();
    cfg::update(mode, |e| e.token = t);
}

pub fn clear_token(mode: Mode) {
    cfg::update(mode, |e| e.token.clear());
}

/// Last round trip to the relay in ms (0 = unknown).
pub fn rtt() -> u64 {
    RTT.load(Ordering::Relaxed)
}

/// `Some(message)` when the relay's local port died on its own (the UI then shows it like an engine failure).
pub fn health() -> Option<String> {
    let g = RUN.lock().ok()?;
    let r = g.as_ref()?;
    if r.serve.is_finished() {
        Some(format!("The {} relay stopped. Tap to reconnect.", r.mode.name()))
    } else {
        None
    }
}

// ---------------------------------------------------------------- start / stop

/// Brings the relay chain up for `mode` (deploying first if there is nothing deployed yet) and returns a short
/// note for the Home screen. `Mode::Mine` just makes sure no relay is running.
pub async fn start(mode: Mode, say: Say<'_>) -> Result<String, String> {
    let r = start_inner(mode, say).await;
    if let Err(e) = &r {
        if mode != Mode::Mine {
            // the user decides: switch to My network, or keep trying
            raise(format!("The {} relay can't be reached ({e}).", mode.name()));
        }
    }
    r
}

async fn start_inner(mode: Mode, say: Say<'_>) -> Result<String, String> {
    stop().await;
    if mode == Mode::Mine {
        return Ok(String::new());
    }
    if mode == Mode::Custom {
        return start_custom(say).await;
    }
    let id = cfg::device_id();
    let name = mode.name();
    let e = cfg::entry(mode);
    let mut domain = e.domain.clone();

    if domain.is_empty() || e.idh != cfg::id_hash(&id) {
        if e.token.is_empty() {
            return Err(format!("There is no {name} relay yet. Open Settings → Advanced → Relay and add a {name} token."));
        }
        say(format!("Deploying the {name} relay…"));
        domain = deploy::run(mode, say).await?;
    }

    say(format!("Checking the {name} relay…"));
    // No automatic redeploy here: if the relay doesn't answer, the user is asked whether to switch to My network.
    let ms = ws::ping(&domain, &id).await.map_err(|x| format!("The {name} relay ({domain}) doesn't answer: {x}"))?;

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|x| format!("Can't open the relay port ({x})"))?;
    let port = listener.local_addr().map_err(|x| x.to_string())?.port();
    let pool = Arc::new(local::Pool::new(domain.clone(), id.clone()));
    let serve = tokio::spawn(local::serve(listener, local::Backend::Ws(pool.clone())));
    let watch = tokio::spawn(watchdog(mode, domain.clone(), id));
    if let Ok(mut g) = RUN.lock() {
        *g = Some(Running { mode, domain: domain.clone(), pool, serve, watch });
    }
    RTT.store(ms, Ordering::Relaxed);
    PORT.store(port, Ordering::Relaxed);
    crate::applog::ok("relay", format!("{name} relay up · {domain} · {ms} ms · local port {port}"));
    Ok(format!("via {name} · {ms} ms"))
}

async fn start_custom(say: Say<'_>) -> Result<String, String> {
    let Some((host, port, _)) = custom_info() else {
        return Err("No custom relay yet. Open Settings → Advanced → Relay → Custom and add an address and port.".into());
    };
    say(format!("Checking the custom relay {host}:{port}…"));
    // the protocol is found again on every connect: proxies change, and it costs a second
    let (proto, ms) = custom::detect(&host, port).await?;
    cfg::update(Mode::Custom, |e| e.rf["proto"] = serde_json::json!(proto.key()));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|x| format!("Can't open the relay port ({x})"))?;
    let lp = listener.local_addr().map_err(|x| x.to_string())?.port();
    let serve = tokio::spawn(local::serve(listener, local::Backend::Proxy { proto, host: host.clone(), port }));
    let watch = tokio::spawn(watchdog_custom(host.clone(), port));
    let pool = Arc::new(local::Pool::new(String::new(), String::new()));
    if let Ok(mut g) = RUN.lock() {
        *g = Some(Running { mode: Mode::Custom, domain: format!("{host}:{port}"), pool, serve, watch });
    }
    RTT.store(ms, Ordering::Relaxed);
    PORT.store(lp, Ordering::Relaxed);
    crate::applog::ok("relay", format!("Custom relay up · {host}:{port} ({}) · {ms} ms · local port {lp}", proto.name()));
    Ok(format!("via custom {} · {ms} ms", proto.name()))
}

pub async fn stop() {
    PORT.store(0, Ordering::Relaxed);
    RTT.store(0, Ordering::Relaxed);
    let r = RUN.lock().ok().and_then(|mut g| g.take());
    if let Some(r) = r {
        r.serve.abort();
        r.watch.abort();
        r.pool.close();
        crate::applog::info("relay", format!("{} relay stopped ({})", r.mode.name(), r.domain));
    }
}

/// Keeps an eye on the link to the relay while it is on: a ping every 20 s (fresh WebSocket each time, so it
/// also proves a *new* connection works). Three misses in a row raise the "switch to My network?" question
/// (`alert`); the app never switches by itself and never redeploys behind your back.
async fn watchdog(mode: Mode, domain: String, id: String) {
    let mut bad = 0u32;
    loop {
        sleep(Duration::from_secs(20)).await;
        match ws::ping(&domain, &id).await {
            Ok(ms) => {
                RTT.store(ms, Ordering::Relaxed);
                if bad >= 2 {
                    crate::applog::ok("relay", format!("{} relay answers again · {ms} ms", mode.name()));
                }
                bad = 0;
            }
            Err(e) => {
                bad += 1;
                if bad == 3 {
                    // 1 minute without an answer: ask the user (once per outage)
                    raise(format!("The {} relay stopped answering ({e}).", mode.name()));
                }
                net::forget(&domain);
            }
        }
    }
}

/// Same watch for a custom proxy.
async fn watchdog_custom(host: String, port: u16) {
    let mut bad = 0u32;
    loop {
        sleep(Duration::from_secs(20)).await;
        let Some((_, _, p)) = custom_info() else { return };
        let proto = custom::Proto::ALL.into_iter().find(|x| x.name() == p).unwrap_or(custom::Proto::Socks5);
        match custom::probe(proto, &host, port).await {
            Ok(ms) => {
                RTT.store(ms, Ordering::Relaxed);
                bad = 0;
            }
            Err(e) => {
                bad += 1;
                if bad == 3 {
                    raise(format!("The custom relay {host}:{port} stopped answering ({e})."));
                }
            }
        }
    }
}
