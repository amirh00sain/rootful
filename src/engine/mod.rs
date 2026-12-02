//! Engines: Tor (with bridges), Opera (Opera's free VPN, see opera/), VeePN (veepn/), Aether (WireGuard / MASQUE /
//! ECH through Cloudflare WARP, aether/), Psiphon (through Aether's driver, aether/) and Auto (auto.rs: tries them
//! all and lets the user pick). The UI only talks to `connect()` / `disconnect()` / `recover()` / `health()`.
//! Every engine ends up as a SOCKS5 listener on 127.0.0.1, so the system proxy works the same for all.
//!
//! Desktop connect: find a route to the engine, verify it, then set the system proxy (sysproxy.rs).
//! Android: the same Tor start-up, then the VpnService's TUN fd goes to tun2proxy (tun_android.rs).
//! The proxy itself only listens on 127.0.0.1; Android never sets a system proxy.

#![allow(dead_code)]

mod aether;
mod auto;
mod bridges;
mod bundle;
mod meter;
mod mitm;
mod opera;
mod firefox;
mod ptprobe;
pub mod relay;
mod remote;
mod session;
mod share;
mod socks;
mod store;
mod tor;
mod update;
mod veepn;

#[cfg(not(target_os = "android"))]
mod moat;
/// No circumvention-API client on Android (it would drag an HTTPS stack into the build): bridges come
/// from bridges.txt, the Tor bundle's pt_config.json and bridges/builtin.txt.
#[cfg(target_os = "android")]
mod moat {
    use std::{path::PathBuf, time::Duration};
    pub async fn fetch(_: Option<u16>, _: Duration) -> Result<Vec<String>, String> {
        Err("not available on Android".into())
    }
    pub fn spawn_refresh(_: u16, _: PathBuf) {}
}

#[cfg(not(target_os = "android"))]
mod sysproxy;
#[cfg(target_os = "android")]
mod tun_android;

pub use session::{ScanBest, ScanSummary};
pub use update::Release;

/// Total bytes `(uploaded, downloaded)` through the tunnel since the connection started (the UI turns the
/// difference between two readings into a speed).
pub fn traffic() -> (u64, u64) {
    meter::totals()
}

/// Public IP address as seen from outside, read through the engine (so it is the exit / server address).
#[cfg(not(feature = "demo"))]
pub async fn public_ip() -> Result<String, String> {
    let Some(port) = socks() else { return Err("Not connected".into()) };
    match rt().spawn(ip_lookup(port)).await {
        Ok(r) => r,
        Err(e) => Err(format!("Internal error: {e}")),
    }
}

#[cfg(feature = "demo")]
pub async fn public_ip() -> Result<String, String> {
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    // No made-up IP: demo mode routes nothing, so there is nothing real to report.
    Err("Demo mode has no network".into())
}

#[cfg(not(feature = "demo"))]
async fn ip_lookup(port: u16) -> Result<String, String> {
    const URLS: [&str; 3] = ["https://api.ipify.org", "https://icanhazip.com", "https://check.torproject.org/api/ip"];
    let mut set = tokio::task::JoinSet::new();
    for u in URLS {
        set.spawn(async move { remote::get(u, Some(port), std::time::Duration::from_secs(20)).await });
    }
    while let Some(r) = set.join_next().await {
        if let Ok(Ok(text)) = r {
            if let Some(ip) = parse_ip(&text) {
                set.abort_all();
                return Ok(ip);
            }
        }
    }
    Err("Couldn't read the public IP".into())
}

/// Plain-text answer (`1.2.3.4`) or the Tor check API's JSON (`{"IsTor":true,"IP":"1.2.3.4"}`).
fn parse_ip(t: &str) -> Option<String> {
    let t = t.trim();
    let cand = match t.find("\"IP\"") {
        Some(i) => t[i + 4..].split('"').nth(1)?.to_string(),
        None => t.lines().next()?.trim().to_string(),
    };
    cand.parse::<std::net::IpAddr>().ok().map(|a| a.to_string())
}

/// Tor's SOCKS5 port while connected (0 = not connected): the updater goes through it when it is up.
pub(crate) static SOCKS: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

pub(crate) fn socks() -> Option<u16> {
    match SOCKS.load(std::sync::atomic::Ordering::Relaxed) {
        0 => None,
        p => Some(p),
    }
}

/// Which engine is connected right now (255 = none). The UI shows that engine's ports, not the saved setting
/// (the setting can be changed while connected).
static LIVE_KIND: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(255);

pub fn live_kind() -> Option<Kind> {
    match LIVE_KIND.load(std::sync::atomic::Ordering::Relaxed) {
        0 => Some(Kind::Tor),
        1 => Some(Kind::Opera),
        2 => Some(Kind::Veepn),
        3 => Some(Kind::Aether),
        4 => Some(Kind::Psiphon),
        6 => Some(Kind::Firefox),
        7 => Some(Kind::Direct),
        _ => None,
    }
}

/// The engine's own SOCKS5 port (Tor's SocksPort / the Opera engine's listener), loopback only. `None` while off.
pub fn engine_port() -> Option<u16> {
    socks()
}

/// Progress callback. `Sync` because the engine runs on its own runtime (see `rt()`).
pub(crate) type Say<'a> = &'a (dyn Fn(String) + Sync);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Off,
    Connecting,
    On,
}

/// Which engine carries the traffic.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Kind {
    #[default]
    Tor,
    Opera,
    Veepn,
    /// Cloudflare WARP through Aether: WireGuard or MASQUE (h3 / h2, ECH ...), decided by what the network allows.
    Aether,
    /// Psiphon, driven by Aether (`--psiphon-only`).
    Psiphon,
    /// Mozilla's free built-in VPN (a Firefox Account's 50 GB/month), over Fastly's CONNECT proxies.
    Firefox,
    /// Local TLS MITM proxy: benign SNI upstream, dynamic certs signed by a local CA.
    Mitm,
    /// Tries every method, shows the ones that connected with ping and speed, the user picks.
    Auto,
    /// Only with a relay (Settings -> Advanced -> Relay): no engine of its own, the relay itself is the way out.
    Direct,
}

impl Kind {
    pub const ALL: [Kind; 9] = [Kind::Tor, Kind::Opera, Kind::Veepn, Kind::Aether, Kind::Psiphon, Kind::Firefox, Kind::Mitm, Kind::Auto, Kind::Direct];

    pub fn name(self) -> &'static str {
        match self {
            Kind::Tor => "Tor",
            Kind::Opera => "Opera",
            Kind::Veepn => "VeePN",
            Kind::Aether => "Aether",
            Kind::Psiphon => "Psiphon",
            Kind::Firefox => "Firefox",
            Kind::Mitm => "MITM",
            Kind::Auto => "Auto",
            Kind::Direct => "Direct",
        }
    }

    pub fn blurb(self) -> &'static str {
        match self {
            Kind::Tor => "Bridges and obfs4: slower, built to beat blocking",
            Kind::Opera => "Opera's free servers: fast, finds a server by itself",
            Kind::Veepn => "VeePN's free network: fully automatic, picks the fastest location",
            Kind::Aether => "WARP: WireGuard or MASQUE, chosen for your network",
            Kind::Psiphon => "Psiphon's network: connects to its locations, domain fronting",
            Kind::Firefox => "Mozilla's free VPN: a Firefox Account, auto-picks the fastest server",
            Kind::Mitm => "Local MITM proxy with benign SNI upstream; installs its CA automatically",
            Kind::Auto => "Tests every method, you pick by ping and speed",
            Kind::Direct => "Straight through your relay, no VPN engine in between",
        }
    }

    /// Command-line / menu name (`tor`, `opera`, `veepn`, `aether`, `psiphon`, `firefox`, `mitm`, `auto`) to a type.
    pub fn parse(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.name().eq_ignore_ascii_case(s.trim()))
    }

    fn code(self) -> u8 {
        match self {
            Kind::Tor => 0,
            Kind::Opera => 1,
            Kind::Veepn => 2,
            Kind::Aether => 3,
            Kind::Psiphon => 4,
            Kind::Firefox => 6,
            Kind::Mitm => 8,
            Kind::Auto => 5,
            Kind::Direct => 7,
        }
    }

    fn from_code(s: &str) -> Kind {
        match s {
            "1" => Kind::Opera,
            "2" => Kind::Veepn,
            "3" => Kind::Aether,
            "4" => Kind::Psiphon,
            "5" => Kind::Auto,
            "6" => Kind::Firefox,
            "7" => Kind::Direct,
            "8" => Kind::Mitm,
            _ => Kind::Tor,
        }
    }
}

/// Which transports the Aether type may use. Chosen explicitly on Home (a three-way selector next to the Connect
/// button); Connect itself never changes it.
///   * `Auto`: WireGuard, MASQUE h3 and MASQUE h2 are tried side by side, then the tuned setups.
///   * `Wg`: WireGuard only (plain, then obfuscated).
///   * `Masque`: MASQUE only; h3 and h2 (plain, fragmenting, other SNI, ECH, through Psiphon) are tried side by side.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum AetherProto {
    #[default]
    Auto,
    Wg,
    Masque,
}

impl AetherProto {
    pub const ALL: [AetherProto; 3] = [AetherProto::Auto, AetherProto::Wg, AetherProto::Masque];

    pub fn name(self) -> &'static str {
        match self {
            AetherProto::Auto => "Auto",
            AetherProto::Wg => "WireGuard",
            AetherProto::Masque => "MASQUE",
        }
    }

    pub fn blurb(self) -> &'static str {
        match self {
            AetherProto::Auto => "WireGuard, MASQUE h3 and h2 are tested together; the first that works wins",
            AetherProto::Wg => "WireGuard only (plain, then obfuscated)",
            AetherProto::Masque => "MASQUE only: h3 and h2 are tested together",
        }
    }

    fn code(self) -> &'static str {
        match self {
            AetherProto::Auto => "a",
            AetherProto::Wg => "w",
            AetherProto::Masque => "m",
        }
    }

    /// Old versions saved 0 / 1 (the last Connect-tap flip, not a deliberate choice): those become Auto.
    fn from_code(s: &str) -> AetherProto {
        match s {
            "w" => AetherProto::Wg,
            "m" => AetherProto::Masque,
            _ => AetherProto::Auto,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Prefs {
    pub tun: bool,
    pub bypass_ir: bool,
    pub auto_connect: bool,
    pub kind: Kind,
    /// TUN only: block everything that isn't going through the tunnel (or to the engine's own servers).
    pub kill_switch: bool,
    /// Gateway ports listen on all interfaces, so other devices on the LAN can use the proxy.
    pub share_lan: bool,
    /// Scan tab on: Tor connects through the bridge the last scan saved instead of searching by itself.
    pub scanner: bool,
    /// Aether transports allowed (Auto / WireGuard / MASQUE), set by the selector on Home.
    pub aether_proto: AetherProto,
    /// Settings → Log: adds the Log tab (left of Home).
    pub log: bool,
    /// Opera / VeePN / Firefox / Psiphon: when they can't connect directly, start Tor to fetch their servers
    /// (Psiphon runs through it). On by default.
    pub tor_fallback: bool,
    /// Settings -> Advanced -> Relay: carry all of the app's traffic through a relay on Railway / Vercel / Cloudflare.
    pub relay: relay::Mode,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            tun: cfg!(target_os = "android"), // Android can only do TUN (VpnService)
            bypass_ir: true,
            auto_connect: false,
            kind: Kind::Tor,
            kill_switch: !cfg!(target_os = "android"),
            share_lan: false,
            scanner: false,
            aether_proto: AetherProto::default(),
            log: false,
            tor_fallback: true,
            relay: relay::Mode::Mine,
        }
    }
}

impl Prefs {
    pub fn encode(&self) -> String {
        format!(
            "{},{},{},{},{},{},{},{},{},{},{}",
            self.tun as u8,
            self.bypass_ir as u8,
            self.auto_connect as u8,
            self.kind.code(),
            self.kill_switch as u8,
            self.share_lan as u8,
            self.scanner as u8,
            self.aether_proto.code(),
            self.log as u8,
            self.tor_fallback as u8,
            self.relay.code()
        )
    }

    /// Accepts the old 3/5/6/7/8/9-field formats too (saved by earlier versions).
    pub fn decode(s: &str) -> Option<Self> {
        let v: Vec<&str> = s.trim().split(',').collect();
        if !matches!(v.len(), 3 | 5 | 6 | 7 | 8 | 9 | 10 | 11) {
            return None;
        }
        let b = |x: &str| x == "1";
        let mut p = Self { tun: b(v[0]), bypass_ir: b(v[1]), auto_connect: b(v[2]), ..Self::default() };
        if v.len() >= 5 {
            p.kind = Kind::from_code(v[3]);
            p.kill_switch = b(v[4]);
        }
        if v.len() >= 6 {
            p.share_lan = b(v[5]);
        }
        if v.len() >= 7 {
            p.scanner = b(v[6]);
        }
        if v.len() >= 8 {
            p.aether_proto = AetherProto::from_code(v[7]);
        }
        if v.len() >= 9 {
            p.log = b(v[8]);
        }
        if v.len() >= 10 {
            p.tor_fallback = b(v[9]);
        }
        if v.len() >= 11 {
            p.relay = relay::Mode::from_code(v[10]);
        }
        // Android is always VpnService; on desktop the TUN mode is gone, so an old saved "on" is ignored.
        p.tun = cfg!(target_os = "android");
        Some(p)
    }
}

/// The running engine.
pub(crate) enum Active {
    Tor(tor::Instance),
    Opera(opera::Instance),
    Veepn(veepn::Instance),
    Aether(aether::Instance),
    Psiphon(aether::Instance),
    Firefox(firefox::Instance),
    Mitm(mitm::Instance),
    /// Kind::Direct: the relay's own port is the engine port; there is nothing to run.
    Direct,
}

impl Active {
    fn name(&self) -> &'static str {
        match self {
            Active::Tor(_) => "Tor",
            Active::Opera(_) => "The Opera engine",
            Active::Veepn(_) => "The VeePN engine",
            Active::Aether(_) => "Aether",
            Active::Psiphon(_) => "Psiphon",
            Active::Firefox(_) => "The Firefox engine",
            Active::Mitm(_) => "The MITM engine",
            Active::Direct => "The relay",
        }
    }

    fn alive(&mut self) -> bool {
        match self {
            Active::Tor(i) => i.alive(),
            Active::Opera(i) => i.alive(),
            Active::Veepn(i) => i.alive(),
            Active::Aether(i) | Active::Psiphon(i) => i.alive(),
            Active::Firefox(i) => i.alive(),
            Active::Mitm(i) => i.alive(),
            Active::Direct => relay::active(),
        }
    }

    /// The locations the user can switch between while connected (empty for engines without a choice).
    fn locations(&self) -> Vec<Loc> {
        match self {
            Active::Opera(i) => i.locations(),
            Active::Veepn(i) => i.locations(),
            Active::Firefox(i) => i.locations(),
            _ => Vec::new(),
        }
    }

    fn current_location(&self) -> String {
        match self {
            Active::Opera(i) => i.current_location(),
            Active::Veepn(i) => i.current_location(),
            Active::Firefox(i) => i.current_location(),
            _ => String::new(),
        }
    }

    fn select_location(&self, id: &str) {
        match self {
            Active::Opera(i) => i.select_location(id),
            Active::Veepn(i) => i.select_location(id),
            Active::Firefox(i) => i.select_location(id),
            _ => {}
        }
    }

    /// `graceful`: Tor saves its state on a normal exit (guards, circuit timeouts); a failed attempt just kills it.
    async fn stop(self, graceful: bool) {
        match self {
            Active::Tor(i) => {
                if graceful {
                    i.stop_graceful().await
                } else {
                    i.stop().await
                }
            }
            Active::Opera(i) => i.stop().await,
            Active::Veepn(i) => i.stop().await,
            Active::Aether(i) | Active::Psiphon(i) => i.stop().await,
            Active::Firefox(i) => i.stop().await,
            Active::Mitm(i) => i.stop().await,
            Active::Direct => {}
        }
    }
}

/// The engine has its own multi-thread runtime: it needs timers, sockets and child processes, and must
/// not depend on which executor the UI happens to poll its futures on.
fn rt() -> &'static tokio::runtime::Runtime {
    static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            // tun2proxy forwards ALL the device's traffic on this runtime (Android), next to Tor's control
            // connections and the bridge tests: two threads were a throughput bottleneck.
            .worker_threads(std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(4, 8))
            .thread_name("x-vpn-engine")
            .enable_all()
            .build()
            .expect("tokio runtime")
    })
}

/// What `connect()` returns when `cancel()` stopped it; the UI must not show that as an error.
pub const CANCELLED: &str = "Cancelled";

static JOB: std::sync::Mutex<Option<tokio::task::AbortHandle>> = std::sync::Mutex::new(None);
static CANCELLING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub async fn connect(prefs: Prefs, say: &dyn Fn(String)) -> Result<String, String> {
    crate::applog::info("connect", format!("Connecting · {}", prefs.kind.name()));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mut job = rt().spawn(async move {
        let say = move |s: String| {
            let _ = tx.send(s);
        };
        // The relay chain comes first: every engine below dials out through it (My network = no relay).
        let note = match relay::start(prefs.relay, &say).await {
            Ok(n) => n,
            Err(e) => return Err(e),
        };
        match imp::connect(prefs, &say).await {
            Ok(m) if note.is_empty() => Ok(m),
            Ok(m) => Ok(format!("{m} · {note}")),
            Err(e) => {
                relay::stop().await;
                Err(e)
            }
        }
    });
    if let Ok(mut g) = JOB.lock() {
        *g = Some(job.abort_handle());
    }
    let mut open = true;
    loop {
        tokio::select! {
            m = rx.recv(), if open => match m {
                Some(m) => {
                    crate::applog::progress("connect", &m);
                    say(m)
                },
                None => open = false,
            },
            r = &mut job => {
                if let Ok(mut g) = JOB.lock() {
                    g.take();
                }
                let out = match r {
                    Ok(res) => res,
                    Err(e) if e.is_cancelled() => Err(CANCELLED.to_string()),
                    Err(e) => Err(format!("Internal error: {e}")),
                };
                match &out {
                    Ok(note) => crate::applog::ok("connect", format!("Connected · {note}")),
                    Err(e) if e == CANCELLED => crate::applog::info("connect", "Cancelled"),
                    Err(e) => crate::applog::error("connect", e),
                }
                if out.is_ok() {
                    aether_after_connect();
                }
                return out;
            }
        }
    }
}

/// Stops a connect that is still running (the user tapped the button again): aborts the job, which drops
/// every Tor / lyrebird child it started (they are `kill_on_drop`), then undoes anything half-applied.
pub async fn cancel() {
    use std::sync::atomic::Ordering;
    if CANCELLING.swap(true, Ordering::SeqCst) {
        return;
    }
    if let Ok(mut g) = JOB.lock() {
        if let Some(h) = g.take() {
            h.abort();
        }
    }
    let _ = rt()
        .spawn(async {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            imp::disconnect().await;
            relay::stop().await;
        })
        .await;
    CANCELLING.store(false, Ordering::SeqCst);
}

pub async fn disconnect() {
    crate::applog::info("connect", "Disconnecting");
    let _ = rt()
        .spawn(async {
            imp::disconnect().await;
            relay::stop().await;
        })
        .await;
    crate::applog::info("connect", "Disconnected");
}

/// The app's own data folder (%APPDATA%/x-vpn, ~/.config/x-vpn, ...): the single-instance control file lives here.
pub fn app_dir() -> std::path::PathBuf {
    store::Store::open().root().to_path_buf()
}

/// Settings -> Reset: disconnects and forgets every saved setting: relay tokens / deployments / custom proxy
/// (the device id stays), the Firefox sign-in, Psiphon's fronting lists, the saved scan results and last route.
/// The UI resets its own preferences (stored in the webview) at the same time.
pub async fn reset_all() {
    disconnect().await;
    let st = store::Store::open();
    for f in ["last_route.txt", "scan_best.txt", "good.txt", "psiphon_front.txt", "aether/endpoints.txt"] {
        let _ = std::fs::remove_file(st.root().join(f));
    }
    firefox::sign_out(st.root());
    firefox::cancel_signin();
    firefox::clear_signin();
    relay::reset();
}

pub fn recover() {
    update::cleanup();
    imp::recover()
}

pub use share::Info as Proxies;

/// Local proxy ports while connected (`None` otherwise): HTTP, SOCKS5, and whether they are shared on the LAN.
pub fn proxies() -> Option<Proxies> {
    share::info()
}

/// One location the connected engine can use (VeePN: a country / state, Opera: a region, Firefox: a city).
#[derive(Clone, PartialEq, Debug)]
pub struct Loc {
    /// What `select_location` takes.
    pub id: String,
    /// What the chip shows.
    pub name: String,
}

/// Country name for the two-letter codes the engines use; unknown codes are shown upper-cased.
pub(crate) fn country_name(cc: &str) -> String {
    let n = match cc.to_ascii_lowercase().as_str() {
        "ae" => "UAE", "ar" => "Argentina", "at" => "Austria", "au" => "Australia", "be" => "Belgium", "bg" => "Bulgaria",
        "br" => "Brazil", "ca" => "Canada", "ch" => "Switzerland", "cl" => "Chile", "co" => "Colombia", "cz" => "Czechia",
        "de" => "Germany", "dk" => "Denmark", "ee" => "Estonia", "es" => "Spain", "fi" => "Finland", "fr" => "France",
        "gb" | "uk" => "United Kingdom", "gr" => "Greece", "hk" => "Hong Kong", "hr" => "Croatia", "hu" => "Hungary",
        "id" => "Indonesia", "ie" => "Ireland", "il" => "Israel", "in" => "India", "is" => "Iceland", "it" => "Italy",
        "jp" => "Japan", "kr" => "South Korea", "lt" => "Lithuania", "lu" => "Luxembourg", "lv" => "Latvia", "md" => "Moldova",
        "mx" => "Mexico", "my" => "Malaysia", "nl" => "Netherlands", "no" => "Norway", "nz" => "New Zealand", "pe" => "Peru",
        "ph" => "Philippines", "pl" => "Poland", "pt" => "Portugal", "ro" => "Romania", "rs" => "Serbia", "se" => "Sweden",
        "sg" => "Singapore", "sk" => "Slovakia", "th" => "Thailand", "tr" => "Turkey", "tw" => "Taiwan", "ua" => "Ukraine",
        "us" => "United States", "vn" => "Vietnam", "za" => "South Africa",
        "eu" => "Europe", "am" => "Americas", "as" => "Asia",
        _ => return cc.to_ascii_uppercase(),
    };
    n.to_string()
}

/// `us-va` -> "United States · VA", `nl` -> "Netherlands", `nl/ams` -> "Netherlands · AMS".
pub(crate) fn place_name(id: &str) -> String {
    let mut it = id.splitn(2, |c| c == '-' || c == '/');
    let cc = it.next().unwrap_or(id);
    match it.next() {
        Some(rest) if !rest.is_empty() => format!("{} · {}", country_name(cc), rest.to_ascii_uppercase()),
        _ => country_name(cc),
    }
}

/// The locations of the connected engine and the one in use. Empty list = this engine has no choice.
pub fn locations() -> (Vec<Loc>, String) {
    imp::locations()
}

/// Switches the connected engine to another location (new connections go there at once).
pub async fn select_location(id: String) {
    let _ = rt().spawn(async move { imp::select_location(&id) }).await;
}

/// Switches "Share on LAN" while connected (same ports, other bind address).
pub async fn set_share_lan(on: bool) -> Result<Proxies, String> {
    match rt().spawn(share::set_lan(on)).await {
        Ok(r) => r,
        Err(e) => Err(format!("Internal error: {e}")),
    }
}

/// Polled by the UI while connected. `Some(message)` = the engine or the TUN helper died on its own.
/// (With the kill switch on, traffic stays blocked until the user reconnects or disconnects.)
pub fn health(prefs: Prefs) -> Option<String> {
    if let Some(m) = relay::health() {
        return Some(m);
    }
    imp::health(prefs)
}

pub fn current_version() -> &'static str {
    update::current()
}

/// `Ok(None)`: already on the latest release.
pub async fn update_check() -> Result<Option<Release>, String> {
    match rt().spawn(update::check(socks())).await {
        Ok(r) => r,
        Err(e) => Err(format!("Internal error: {e}")),
    }
}

/// Downloads and installs `rel`. On desktop it restarts the app (and never returns) once the new files are in
/// place; on Android it returns after handing the APK to the system installer.
pub async fn update_install(rel: Release, say: &dyn Fn(String)) -> Result<String, String> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mut job = rt().spawn(async move {
        update::install(rel, &move |s: String| {
            let _ = tx.send(s);
        })
        .await
    });
    let mut open = true;
    loop {
        tokio::select! {
            m = rx.recv(), if open => match m {
                Some(m) => {
                    crate::applog::progress("update", &m);
                    say(m)
                },
                None => open = false,
            },
            r = &mut job => {
                return match r {
                    Ok(res) => res,
                    Err(e) => Err(format!("Internal error: {e}")),
                };
            }
        }
    }
}


// ---------------------------------------------------------------- Bridge scanner (Scan tab)

static SCAN_JOB: std::sync::Mutex<Option<tokio::task::AbortHandle>> = std::sync::Mutex::new(None);

/// The bridge the last scan saved (`None` = never scanned).
pub fn scan_saved() -> Option<ScanBest> {
    session::saved_best(&store::Store::open())
}

#[cfg(not(feature = "demo"))]
async fn scan_impl(say: Say<'_>) -> Result<ScanSummary, String> {
    let store = store::Store::open();
    say("Preparing…".into());
    let (paths, bundle_dir) = tor_paths(&store).await?;
    session::scan(&paths, &store, bundle_dir.as_deref(), say).await
}

#[cfg(feature = "demo")]
async fn scan_impl(say: Say<'_>) -> Result<ScanSummary, String> {
    for s in ["Updating bridge lists…", "Testing bridges… 96/240 · 7 answered", "Testing bridges… 240/240 · 19 answered"] {
        say(s.into());
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    }
    Ok(ScanSummary { best: ScanBest { transport: "obfs4".into(), addr: "203.0.113.7:443".into(), ms: 142 }, tested: 240, alive: 19 })
}

/// Tests every bridge and saves the fastest. Runs on the engine runtime; `scan_cancel()` stops it.
pub async fn scan(say: &dyn Fn(String)) -> Result<ScanSummary, String> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mut job = rt().spawn(async move {
        scan_impl(&move |s: String| {
            let _ = tx.send(s);
        })
        .await
    });
    if let Ok(mut g) = SCAN_JOB.lock() {
        *g = Some(job.abort_handle());
    }
    let mut open = true;
    loop {
        tokio::select! {
            m = rx.recv(), if open => match m {
                Some(m) => {
                    crate::applog::progress("scan", &m);
                    say(m)
                },
                None => open = false,
            },
            r = &mut job => {
                if let Ok(mut g) = SCAN_JOB.lock() {
                    g.take();
                }
                let out = match r {
                    Ok(res) => res,
                    Err(e) if e.is_cancelled() => Err(CANCELLED.to_string()),
                    Err(e) => Err(format!("Internal error: {e}")),
                };
                match &out {
                    Err(e) if e == CANCELLED => crate::applog::info("scan", "Scan cancelled"),
                    Err(e) => crate::applog::error("scan", e),
                    Ok(_) => crate::applog::ok("scan", "Scan finished"),
                }
                return out;
            }
        }
    }
}

/// Aborts a running scan (its lyrebird child is `kill_on_drop`).
pub async fn scan_cancel() {
    if let Ok(mut g) = SCAN_JOB.lock() {
        if let Some(h) = g.take() {
            h.abort();
        }
    }
}

// ---------------------------------------------------------------- Opera with the "try with Tor" fallback

#[cfg(not(target_os = "android"))]
async fn tor_paths(store: &store::Store) -> Result<(tor::Paths, Option<std::path::PathBuf>), String> {
    let bundle_dir = bundle::prepare(store.root()).await;
    let paths = tor::find_paths(bundle_dir.as_deref())?;
    Ok((paths, bundle_dir))
}

#[cfg(target_os = "android")]
async fn tor_paths(_store: &store::Store) -> Result<(tor::Paths, Option<std::path::PathBuf>), String> {
    Ok((tor::find_paths(None)?, None))
}

/// Starts the Opera engine. Opera is tried directly first: API discovery, server test AND an end-to-end check.
/// If ANY of those fails (the API is blocked, DNS is poisoned, or - when a saved API address makes discovery
/// succeed on later runs - the servers themselves don't carry traffic), the page says so ("try with Tor"),
/// Tor is started, and the API / server discovery is repeated through it. This happens on every failed
/// attempt, not only the first one. As soon as the servers and credentials are in hand Tor is stopped again
/// and Opera connects to them directly: only Opera is left running. Returns the engine and whether Tor helped.
async fn start_opera(store: &store::Store, bypass_ir: bool, tor_fallback: bool, say: Say<'_>) -> Result<(opera::Instance, bool), String> {
    say("Preparing Opera…".into());
    let direct: Result<opera::Instance, String> = async {
        let p = opera::prepare(store.root(), None, say).await?;
        let inst = opera::Instance::launch(p, bypass_ir, say).await?;
        say("Checking the connection…".into());
        match opera::verify(inst.socks_port).await {
            Ok(_) => Ok(inst),
            Err(e) => {
                inst.stop().await;
                Err(e)
            }
        }
    }
    .await;
    let first = match direct {
        Ok(inst) => return Ok((inst, false)),
        Err(e) => e,
    };
    if !tor_fallback {
        return Err(format!("{first} (Connect via Tor is off in Settings)"));
    }

    say(format!("Can't connect to Opera directly ({first}) — try with Tor…"));
    tokio::time::sleep(std::time::Duration::from_millis(1800)).await; // long enough to read
    let via = |s: String| say(format!("Opera via Tor · {s}"));
    let (paths, bundle_dir) = tor_paths(store).await.map_err(|e| format!("{first}. Tor isn't available either ({e})"))?;
    let (inst, _bridge) = session::bootstrap(&paths, store, bundle_dir.as_deref(), false, &via)
        .await
        .map_err(|e| format!("{first}. Tor couldn't connect either ({e})"))?;
    via("Tor is up, asking Opera for its servers…".into());
    let res = opera::prepare(store.root(), Some(inst.socks_port), &via).await;
    inst.stop_graceful().await; // Tor's only job was to fetch the server list: it is shut down here
    let prepared = res.map_err(|e| format!("Opera's servers couldn't be fetched even through Tor ({e})"))?;
    say("Got Opera's servers through Tor. Tor is off, connecting to Opera…".into());
    let inst = opera::Instance::launch(prepared, bypass_ir, say)
        .await
        .map_err(|e| format!("{e} (the servers were found through Tor, but they can't be reached directly)"))?;
    Ok((inst, true))
}

/// Starts the Firefox engine (Mozilla's free built-in VPN). Mozilla's Remote Settings (server list),
/// Firefox Accounts, and Guardian are tried directly first. If any of those is blocked, Tor is started
/// just long enough to fetch them, then the app connects to the (fastest) Mozilla server directly —
/// the data path never goes through Tor, only this one-time discovery.
async fn start_firefox(store: &store::Store, bypass_ir: bool, tor_fallback: bool, say: Say<'_>) -> Result<(firefox::Instance, bool), String> {
    say("Preparing Firefox…".into());
    let (prepared, via_tor) = match firefox::prepare(store.root(), None, say).await {
        Ok(p) => (p, false),
        Err(first) => {
            if !tor_fallback {
                return Err(format!("{first} (Connect via Tor is off in Settings)"));
            }
            say(format!("Can't reach Mozilla's servers directly ({first}) — try with Tor…"));
            tokio::time::sleep(std::time::Duration::from_millis(1800)).await; // long enough to read
            let via = |s: String| say(format!("Firefox via Tor · {s}"));
            let (paths, bundle_dir) = tor_paths(store).await.map_err(|e| format!("{first}. Tor isn't available either ({e})"))?;
            let (inst, _bridge) = session::bootstrap(&paths, store, bundle_dir.as_deref(), false, &via)
                .await
                .map_err(|e| format!("{first}. Tor couldn't connect either ({e})"))?;
            via("Tor is up, asking Mozilla for the server list…".into());
            let res = firefox::prepare(store.root(), Some(inst.socks_port), &via).await;
            inst.stop_graceful().await; // Tor's only job was discovery: it is shut down here
            match res {
                Ok(p) => (p, true),
                Err(e) => return Err(format!("Mozilla's servers couldn't be reached even through Tor ({e})")),
            }
        }
    };
    if via_tor {
        say("Got Mozilla's servers through Tor. Tor is off, connecting to Firefox's servers…".into());
    }
    let inst = firefox::Instance::launch(store.root().to_path_buf(), prepared, bypass_ir, say).await.map_err(|e| {
        if via_tor {
            format!("{e} (the servers were found through Tor, but they can't be reached directly)")
        } else {
            e
        }
    })?;
    Ok((inst, via_tor))
}

/// Starts the VeePN engine, fully automatic: the API, the guest login and the location are all chosen from what
/// the network allows. If VeePN's API can't be reached directly (blocked domains, poisoned DNS) Tor is started
/// just long enough to fetch the server lists, then VeePN connects to the (fastest) servers directly.
async fn start_veepn(store: &store::Store, bypass_ir: bool, tor_fallback: bool, say: Say<'_>) -> Result<(veepn::Instance, bool), String> {
    say("Preparing VeePN…".into());
    let (prepared, via_tor) = match veepn::prepare(store.root(), None, say).await {
        Ok(p) => (p, false),
        Err(first) => {
            if !tor_fallback {
                return Err(format!("{first} (Connect via Tor is off in Settings)"));
            }
            say(format!("Can't get VeePN's servers ({first}) — try with Tor…"));
            tokio::time::sleep(std::time::Duration::from_millis(1800)).await; // long enough to read
            let via = |s: String| say(format!("VeePN via Tor · {s}"));
            let (paths, bundle_dir) = tor_paths(store).await.map_err(|e| format!("{first}. Tor isn't available either ({e})"))?;
            let (inst, _bridge) = session::bootstrap(&paths, store, bundle_dir.as_deref(), false, &via)
                .await
                .map_err(|e| format!("{first}. Tor couldn't connect either ({e})"))?;
            via("Tor is up, asking VeePN for its servers…".into());
            let res = veepn::prepare(store.root(), Some(inst.socks_port), &via).await;
            inst.stop_graceful().await; // Tor's only job was to fetch the server lists
            match res {
                Ok(p) => (p, true),
                Err(e) => return Err(format!("VeePN's servers couldn't be fetched even through Tor ({e})")),
            }
        }
    };
    if via_tor {
        say("Got VeePN's servers through Tor. Tor is off, connecting to VeePN…".into());
    }
    let inst = veepn::Instance::launch(prepared, bypass_ir, say).await.map_err(|e| {
        if via_tor {
            format!("{e} (the servers were found through Tor, but they can't be reached directly)")
        } else {
            e
        }
    })?;
    Ok((inst, via_tor))
}

/// Starts Psiphon. Direct first (all shapes raced). If none comes up and `tor_fallback` is on, Tor is started and
/// Psiphon is run *through* it (`AETHER_UPSTREAM`): unlike the other engines, Psiphon can't fetch its servers
/// once and let go, so Tor stays up for as long as Psiphon runs. Returns the engine and whether Tor carries it.
async fn start_psiphon(store: &store::Store, tor_fallback: bool, say: Say<'_>) -> Result<(aether::Instance, bool), String> {
    let first = match aether::Instance::start_psiphon(store, say).await {
        Ok(inst) => return Ok((inst, false)),
        Err(e) => e,
    };
    if !tor_fallback {
        return Err(format!("{first} (Connect via Tor is off in Settings)"));
    }
    say("Can't connect to Psiphon directly — try with Tor…".into());
    tokio::time::sleep(std::time::Duration::from_millis(1800)).await; // long enough to read
    let via = |s: String| say(format!("Psiphon via Tor · {s}"));
    let (paths, bundle_dir) = tor_paths(store).await.map_err(|e| format!("{first}. Tor isn't available either ({e})"))?;
    let (tor_inst, _bridge) = session::bootstrap(&paths, store, bundle_dir.as_deref(), false, &via)
        .await
        .map_err(|e| format!("{first}. Tor couldn't connect either ({e})"))?;
    via("Tor is up, starting Psiphon through it…".into());
    let inst = aether::Instance::start_psiphon_via_tor(store, tor_inst, &via)
        .await
        .map_err(|e| format!("{first}. Psiphon through Tor didn't connect either ({e})"))?;
    Ok((inst, true))
}

// ---------------------------------------------------------------- Aether / Psiphon / Auto: API for the UI

/// Which Aether scanner a Scan sub-tab runs (WireGuard or MASQUE; the Tor sub-tab uses `scan()`).
pub use aether::scan::Which as AScan;
/// What the Settings pills show: MASQUE registered, Psiphon ready, a registration running.
pub use aether::Reg;
/// Psiphon's domain-fronting lists (Settings -> Psiphon).
pub use aether::Front as PsiphonFront;
/// One line of the Auto list.
pub use auto::{Row as AutoRow, State as AutoState};

pub fn aether_status() -> Reg {
    aether::status()
}

/// Registers what is missing, in the background: MASQUE + WireGuard identities and Psiphon's first bootstrap.
/// `via` = a SOCKS5 port of a working connection to go through (after a connect), `None` = direct (first launch).
pub fn aether_prepare(via: Option<u16>) {
    let st = aether::status();
    if aether::busy() || (st.masque && st.psiphon && via.is_none()) {
        return;
    }
    let h = rt().spawn(aether::prepare(via));
    aether::set_prep(h.abort_handle());
}

/// After any successful connect: whatever Aether still lacks is registered through the live connection.
fn aether_after_connect() {
    let st = aether::status();
    if st.masque && st.psiphon {
        return;
    }
    if let Some(p) = socks() {
        aether_prepare(Some(p));
    }
}

/// The account's own Firefox Account email, if they signed in (Settings -> Firefox); `None` while the
/// app's built-in default account is in use.
pub fn firefox_signed_in_email() -> Option<String> {
    firefox::signed_in_email(store::Store::open().root())
}

pub use firefox::{SignInStep, SignInView};

/// Starts Arman-style Firefox Account sign-in: email + password, then the dialog follows FxA's prompts (email
/// code, authenticator code, unblock code, confirmation link or an image CAPTCHA). The whole flow runs on the
/// engine runtime; the UI polls `firefox_signin_state()` and answers with `firefox_signin_answer()`.
pub fn firefox_signin_start(email: String, password: String) -> Result<SignInView, String> {
    firefox::start_login(store::Store::open().root(), &email, &password)
}

/// Arman's browser sign-in: the codes and CAPTCHAs are handled on accounts.firefox.com itself. Use this when
/// Mozilla's bot check blocks the direct sign-in from this network.
pub fn firefox_signin_browser() -> Result<SignInView, String> {
    firefox::start_browser_login(store::Store::open().root())
}

/// The current sign-in step (including the CAPTCHA image when FxA asks for one).
pub fn firefox_signin_state() -> Option<SignInView> {
    firefox::signin_state()
}

/// Delivers the person's answer to the current prompt.
pub fn firefox_signin_answer(value: String) -> Result<(), String> {
    firefox::answer(value)
}

/// Cancels an in-progress sign-in (also called when starting a new one).
pub fn firefox_signin_cancel() {
    firefox::cancel_signin()
}

/// Clears a finished sign-in from the dialog.
pub fn firefox_signin_clear() {
    firefox::clear_signin()
}

/// Forgets the account signed in here; the app's built-in default account is used again.
pub fn firefox_sign_out() {
    firefox::sign_out(store::Store::open().root());
}

/// Opens the system CA installer again on Android (the user confirms in the system dialog).
pub fn mitm_install_ca() -> Result<(), String> {
    mitm::install_request(&store::Store::open())
}

pub fn psiphon_front() -> PsiphonFront {
    aether::Front::load(&store::Store::open())
}

pub fn set_psiphon_front(f: &PsiphonFront) {
    f.save(&store::Store::open());
}

pub fn valid_front_ip(s: &str) -> bool {
    aether::valid_ip(s)
}

pub fn valid_front_sni(s: &str) -> bool {
    aether::valid_sni(s)
}

/// The fastest endpoint the last WireGuard / MASQUE scan saved.
pub fn scan_saved_aether(which: AScan) -> Option<ScanBest> {
    aether::scan::saved_best(&store::Store::open(), which)
}

#[cfg(not(feature = "demo"))]
async fn scan_aether_impl(which: AScan, say: Say<'_>) -> Result<(ScanBest, String), String> {
    aether::scan::scan(which, say).await
}

#[cfg(feature = "demo")]
async fn scan_aether_impl(which: AScan, say: Say<'_>) -> Result<(ScanBest, String), String> {
    for s in ["Registering Aether…", "Scanning…", "3 answered"] {
        say(s.into());
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    let (t, a) = if which == AScan::Wg { ("WireGuard", "162.159.192.1:2408") } else { ("MASQUE h3", "162.159.198.1:443") };
    Ok((ScanBest { transport: t.into(), addr: a.into(), ms: 0 }, "demo — no real scan".into()))
}

/// WireGuard / MASQUE scan: finds the fastest gateways, saves the best three of each kind. `scan_cancel()` stops it.
pub async fn scan_aether(which: AScan, say: &dyn Fn(String)) -> Result<(ScanBest, String), String> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mut job = rt().spawn(async move {
        scan_aether_impl(which, &move |s: String| {
            let _ = tx.send(s);
        })
        .await
    });
    if let Ok(mut g) = SCAN_JOB.lock() {
        *g = Some(job.abort_handle());
    }
    let mut open = true;
    loop {
        tokio::select! {
            m = rx.recv(), if open => match m {
                Some(m) => {
                    crate::applog::progress("scan", &m);
                    say(m)
                },
                None => open = false,
            },
            r = &mut job => {
                if let Ok(mut g) = SCAN_JOB.lock() {
                    g.take();
                }
                let out = match r {
                    Ok(res) => res,
                    Err(e) if e.is_cancelled() => Err(CANCELLED.to_string()),
                    Err(e) => Err(format!("Internal error: {e}")),
                };
                match &out {
                    Err(e) if e == CANCELLED => crate::applog::info("scan", "Scan cancelled"),
                    Err(e) => crate::applog::error("scan", e),
                    Ok(_) => crate::applog::ok("scan", "Scan finished"),
                }
                return out;
            }
        }
    }
}

/// The Auto list while a connect in Auto mode is running.
pub fn auto_rows() -> Vec<AutoRow> {
    auto::rows()
}

/// The user tapped a method in the Auto list.
pub fn auto_choose(kind: Kind) {
    auto::choose(kind)
}

// ---------------------------------------------------------------- starting one engine (shared by every platform)

/// Which self-test the TUN start-up runs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Check {
    Tor,
    Generic,
}

/// An engine that is up and verified, before system proxy / TUN is set up for it.
pub(crate) struct Launched {
    pub kind: Kind,
    pub active: Active,
    pub port: u16,
    pub note: String,
    pub check: Check,
    /// Tor only: the bridge in use (the TUN bypass list needs it).
    pub bridge: Option<bridges::Bridge>,
}

/// Starts one engine and proves traffic flows through it. Used by every connect and by Auto's parallel tests.
async fn launch_engine(kind: Kind, prefs: Prefs, store: &store::Store, say: Say<'_>) -> Result<Launched, String> {
    let tun_flag = prefs.tun && cfg!(not(target_os = "android"));
    match kind {
        Kind::Tor => {
            say("Preparing Tor…".into());
            let (paths, bundle_dir) = tor_paths(store).await?;
            // TUN mode can only keep Tor's own traffic out of the tunnel by destination IP (no Snowflake).
            // Scanner on: use the bridge the Scan tab saved. Off: the usual automatic search.
            let (inst, bridge) = if prefs.scanner {
                session::bootstrap_pinned(&paths, store, say).await?
            } else {
                session::bootstrap(&paths, store, bundle_dir.as_deref(), tun_flag, say).await?
            };
            let route = session::label(&bridge);
            let port = inst.socks_port;
            let note = match session::verify(&inst, &route, say).await {
                Ok(n) => n,
                Err(e) => {
                    inst.stop().await;
                    return Err(e);
                }
            };
            Ok(Launched { kind, active: Active::Tor(inst), port, note, check: Check::Tor, bridge })
        }
        Kind::Opera => {
            // `.ir` direct connections would loop back into the tunnel, so that bypass is system-proxy only.
            let (inst, via_tor) = start_opera(store, prefs.bypass_ir && !prefs.tun, prefs.tor_fallback, say).await?;
            let port = inst.socks_port;
            say("Checking the connection…".into());
            let ms = match opera::verify(port).await {
                Ok(d) => d,
                Err(e) => {
                    inst.stop().await;
                    return Err(e);
                }
            };
            let note = format!("{} · check {} ms{}", inst.label(), ms.as_millis(), if via_tor { " · servers found via Tor" } else { "" });
            Ok(Launched { kind, active: Active::Opera(inst), port, note, check: Check::Generic, bridge: None })
        }
        Kind::Veepn => {
            let (inst, via_tor) = start_veepn(store, prefs.bypass_ir && !prefs.tun, prefs.tor_fallback, say).await?;
            let port = inst.socks_port;
            say("Checking the connection…".into());
            let ms = match veepn::verify(port).await {
                Ok(d) => d,
                Err(e) => {
                    inst.stop().await;
                    return Err(e);
                }
            };
            let note = format!("{} · check {} ms{}", inst.label(), ms.as_millis(), if via_tor { " · servers found via Tor" } else { "" });
            Ok(Launched { kind, active: Active::Veepn(inst), port, note, check: Check::Generic, bridge: None })
        }
        Kind::Firefox => {
            let (inst, via_tor) = start_firefox(store, prefs.bypass_ir && !prefs.tun, prefs.tor_fallback, say).await?;
            let port = inst.socks_port;
            say("Checking the connection…".into());
            let ms = match firefox::verify(port).await {
                Ok(d) => d,
                Err(e) => {
                    inst.stop().await;
                    return Err(e);
                }
            };
            let note = format!("{} · check {} ms{}", inst.label(), ms.as_millis(), if via_tor { " · servers found via Tor" } else { "" });
            Ok(Launched { kind, active: Active::Firefox(inst), port, note, check: Check::Generic, bridge: None })
        }
        Kind::Mitm => {
            let inst = mitm::Instance::start(store, say).await?;
            let port = inst.socks_port;
            say("Checking the connection…".into());
            let ms = match mitm::verify(port).await {
                Ok(d) => d,
                Err(e) => {
                    inst.stop().await;
                    return Err(e);
                }
            };
            let note = format!("{} · check {} ms", inst.label(), ms.as_millis());
            Ok(Launched { kind, active: Active::Mitm(inst), port, note, check: Check::Generic, bridge: None })
        }
        Kind::Aether => {
            // already verified: the engine only counts as up once an HTTP request went through it.
            // The Connect button picked the transport; Aether's own automatic tuning stays in place.
            let inst = aether::Instance::start(store, prefs.scanner, prefs.aether_proto, say).await?;
            let (port, note) = (inst.socks_port, inst.label());
            Ok(Launched { kind, active: Active::Aether(inst), port, note, check: Check::Generic, bridge: None })
        }
        Kind::Psiphon => {
            let (inst, via_tor) = start_psiphon(store, prefs.tor_fallback, say).await?;
            let (port, note) = (inst.socks_port, format!("{}{}", inst.label(), if via_tor { " · through Tor" } else { "" }));
            Ok(Launched { kind, active: Active::Psiphon(inst), port, note, check: Check::Generic, bridge: None })
        }
        Kind::Direct => {
            let Some(port) = relay::port() else {
                return Err("Direct needs a relay: pick Railway, Vercel, Worker Cloudflare or Custom in Settings → Advanced → Relay".to_string());
            };
            say("Checking the relay…".into());
            let ms = opera::verify(port).await.map_err(|e| format!("The relay is up but traffic doesn't flow ({e})"))?;
            let note = format!("Direct · check {} ms", ms.as_millis());
            Ok(Launched { kind, active: Active::Direct, port, note, check: Check::Generic, bridge: None })
        }
        // not an engine of its own: `imp::connect` runs `auto::run`, which launches the others through here
        Kind::Auto => Err("Auto picks one of the other methods".to_string()),
    }
}

// ---------------------------------------------------------------- demo (UI preview)
#[cfg(feature = "demo")]
mod imp {
    use super::{Kind, Prefs, Say};
    use std::time::Duration;

    pub async fn connect(p: Prefs, say: Say<'_>) -> Result<String, String> {
        let steps: [&str; 3] = if p.kind == Kind::Aether {
            ["Registering Aether…", "Testing the chosen transport…", "Connected through the fastest working setup"]
        } else if p.kind == Kind::Psiphon {
            ["Starting Psiphon…", "Psiphon · 12 s", "Psiphon · 84 ms"]
        } else if p.kind == Kind::Auto {
            ["Testing 5 methods…", "2 ready, 3 still testing…", "5 ready — demo has no list"]
        } else if p.kind == Kind::Opera {
            ["Discovering servers…", "Testing 9 servers…", "Fastest: eu5.sec-tunnel.com"]
        } else if p.kind == Kind::Veepn {
            ["Listing the locations…", "Testing 56 servers in all locations…", "Fastest location: NL (48 ms)"]
        } else if p.kind == Kind::Firefox {
            ["Signing in to the Firefox account…", "Testing Mozilla's servers…", "Fastest: nl/ams (52 ms)"]
        } else if p.kind == Kind::Mitm {
            ["Preparing MITM certificate authority…", "Installing CA certificate…", "MITM proxy ready"]
        } else {
            ["Testing bridges…", "Racing transports…", "Bootstrapping… 70%"]
        };
        for s in steps {
            say(s.into());
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
        Ok("Demo mode — nothing is routed".into())
    }
    pub async fn disconnect() {}
    pub fn recover() {}
    pub fn health(_: Prefs) -> Option<String> {
        None
    }
    pub fn locations() -> (Vec<super::Loc>, String) {
        let l = |id: &str| super::Loc { id: id.into(), name: super::place_name(id) };
        (vec![l("nl"), l("de"), l("us-va"), l("jp"), l("gb"), l("fr"), l("ca")], "nl".into())
    }
    pub fn select_location(_: &str) {}
}

// ---------------------------------------------------------------- Android
#[cfg(all(not(feature = "demo"), target_os = "android"))]
mod imp {
    use super::{store::Store, tun_android, Active, Kind, Prefs, Say};
    use crate::platform::android as jni_bridge;
    use std::{sync::Mutex, time::Duration};
    use tokio::time::sleep;

    static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);
    static TUN: Mutex<Option<tun_android::Handle>> = Mutex::new(None);

    pub async fn connect(prefs: Prefs, say: Say<'_>) -> Result<String, String> {
        disconnect().await;

        // Ask for the VPN consent first: nothing else works without it, and the dialog needs the user.
        say("Waiting for VPN permission…".into());
        vpn_permission().await?;

        let store = Store::open();
        // The whole app is excluded from the VPN (addDisallowedApplication), so every engine and its transports
        // keep their own network path and need no bypass list.
        let l = if prefs.kind == Kind::Auto {
            super::auto::run(prefs, say).await?
        } else {
            super::launch_engine(prefs.kind, prefs, &store, say).await?
        };
        let (active, port, note, kind) = (l.active, l.port, l.note, l.kind);

        // Everything (TUN, gateway) goes through the traffic meter in front of the engine's port.
        let port = match super::meter::start(port).await {
            Ok(p) => p,
            Err(e) => {
                active.stop(false).await;
                return Err(e);
            }
        };

        // The engine is up and listening; only now create the TUN. The whole app is excluded from the VPN
        // (addDisallowedApplication), so Tor / Opera and their transports keep their own network path.
        say("Starting the VPN…".into());
        let fd = match start_vpn().await {
            Ok(fd) => fd,
            Err(e) => {
                let _ = jni_bridge::vpn_stop();
                active.stop(false).await;
                return Err(e);
            }
        };
        match tun_android::start(fd, port) {
            Ok(h) => {
                if let Err(e) = super::share::start(port, prefs.share_lan).await {
                    h.stop().await;
                    let _ = jni_bridge::vpn_stop();
                    active.stop(false).await;
                    return Err(e);
                }
                *TUN.lock().unwrap() = Some(h);
                if matches!(active, Active::Tor(_)) {
                    super::remote::spawn_refresh(port);
                }
                *ACTIVE.lock().unwrap() = Some(active);
                super::SOCKS.store(port, std::sync::atomic::Ordering::Relaxed);
                super::LIVE_KIND.store(kind.code(), std::sync::atomic::Ordering::Relaxed);
                Ok(format!("{note} · VPN is on"))
            }
            Err(e) => {
                let _ = jni_bridge::vpn_stop();
                active.stop(false).await;
                Err(e)
            }
        }
    }

    async fn vpn_permission() -> Result<(), String> {
        if !jni_bridge::vpn_needs_permission()? {
            return Ok(());
        }
        jni_bridge::vpn_request_permission()?;
        for _ in 0..600 {
            match jni_bridge::vpn_permission_state()? {
                1 => return Ok(()),
                -1 => return Err("VPN permission was denied".into()),
                _ => {}
            }
            sleep(Duration::from_millis(200)).await;
        }
        Err("Timed out waiting for VPN permission".into())
    }

    async fn start_vpn() -> Result<i32, String> {
        jni_bridge::vpn_start()?;
        for _ in 0..100 {
            let fd = jni_bridge::vpn_fd()?;
            if fd >= 0 {
                return Ok(fd);
            }
            let e = jni_bridge::vpn_error()?;
            if !e.is_empty() {
                return Err(format!("VpnService: {e}"));
            }
            sleep(Duration::from_millis(100)).await;
        }
        Err("The VPN interface didn't come up".into())
    }

    pub async fn disconnect() {
        super::SOCKS.store(0, std::sync::atomic::Ordering::Relaxed);
        super::LIVE_KIND.store(255, std::sync::atomic::Ordering::Relaxed);
        super::auto::stop_all().await;
        super::share::stop().await;
        super::meter::stop();
        let t = TUN.lock().unwrap().take();
        if let Some(t) = t {
            t.stop().await; // stop forwarding before the interface goes away
        }
        let _ = jni_bridge::vpn_stop();
        let a = ACTIVE.lock().unwrap().take();
        if let Some(a) = a {
            a.stop(true).await;
        }
    }

    pub fn recover() {}

    /// The VpnService interface stays up when the engine dies, so nothing can leak (the system blocks the
    /// app's traffic into a dead proxy) — the user only needs to know.
    pub fn health(_: Prefs) -> Option<String> {
        let mut g = ACTIVE.lock().ok()?;
        let a = g.as_mut()?;
        if a.alive() {
            None
        } else {
            Some(format!("{} stopped. Tap to reconnect.", a.name()))
        }
    }

    pub fn locations() -> (Vec<super::Loc>, String) {
        let g = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        match g.as_ref() {
            Some(a) => (a.locations(), a.current_location()),
            None => (Vec::new(), String::new()),
        }
    }

    pub fn select_location(id: &str) {
        let g = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(a) = g.as_ref() {
            a.select_location(id);
        }
    }
}

// ---------------------------------------------------------------- Linux / Windows
#[cfg(all(not(feature = "demo"), not(target_os = "android")))]
mod imp {
    use super::{moat, share, store::Store, sysproxy, Active, Kind, Launched, Loc, Prefs, Say};
    use std::sync::Mutex;

    static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);

    pub async fn connect(prefs: Prefs, say: Say<'_>) -> Result<String, String> {
        disconnect().await;
        let store = Store::open();

        let l = if prefs.kind == Kind::Auto {
            super::auto::run(prefs, say).await?
        } else {
            super::launch_engine(prefs.kind, prefs, &store, say).await?
        };
        let Launched { kind, active, port, note, .. } = l;
        finish(Prefs { kind, ..prefs }, active, port, note, &store).await
    }

    /// Same last step for all engines: the system proxy, pointed at the engine's SOCKS port.
    async fn finish(prefs: Prefs, active: Active, port: u16, note: String, store: &Store) -> Result<String, String> {
        let tor_extras = matches!(active, Active::Tor(_));
        // Everything (system proxy gateway) goes through the traffic meter in front of the engine's port.
        let port = match super::meter::start(port).await {
            Ok(p) => p,
            Err(e) => {
                active.stop(false).await;
                return Err(e);
            }
        };
        // HTTP + SOCKS5 ports (optionally shared on the LAN) in front of the engine: the system proxy uses them.
        let gw = match share::start(port, prefs.share_lan).await {
            Ok(i) => i,
            Err(e) => {
                active.stop(false).await;
                return Err(e);
            }
        };
        match sysproxy::enable(gw.http, gw.socks, prefs.bypass_ir, store).map(|r| format!("{note} · {r}")) {
            Ok(msg) => {
                *ACTIVE.lock().unwrap() = Some(active);
                if tor_extras {
                    moat::spawn_refresh(port, store.moat_cache());
                    super::remote::spawn_refresh(port);
                }
                super::SOCKS.store(port, std::sync::atomic::Ordering::Relaxed);
                super::LIVE_KIND.store(prefs.kind.code(), std::sync::atomic::Ordering::Relaxed);
                Ok(msg)
            }
            Err(e) => {
                share::stop().await;
                super::meter::stop();
                active.stop(false).await;
                Err(e)
            }
        }
    }

    pub async fn disconnect() {
        super::SOCKS.store(0, std::sync::atomic::Ordering::Relaxed);
        super::LIVE_KIND.store(255, std::sync::atomic::Ordering::Relaxed);
        super::auto::stop_all().await;
        share::stop().await;
        super::meter::stop();
        sysproxy::disable(&Store::open());
        let a = ACTIVE.lock().unwrap().take();
        if let Some(a) = a {
            a.stop(true).await;
        }
    }

    /// Call once at startup: if a previous run died with the system proxy still set, undo it.
    pub fn recover() {
        sysproxy::disable(&Store::open());
    }

    pub fn health(_: Prefs) -> Option<String> {
        let mut g = ACTIVE.lock().ok()?;
        let a = g.as_mut()?;
        if a.alive() {
            None
        } else {
            Some(format!("{} stopped. Tap to reconnect.", a.name()))
        }
    }

    pub fn locations() -> (Vec<Loc>, String) {
        let g = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        match g.as_ref() {
            Some(a) => (a.locations(), a.current_location()),
            None => (Vec::new(), String::new()),
        }
    }

    pub fn select_location(id: &str) {
        let g = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(a) = g.as_ref() {
            a.select_location(id);
        }
    }
}
