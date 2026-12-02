//! Scan tab, WireGuard and MASQUE: one button. Aether's own scanner is run (`AETHER_SCAN=balanced`, never a
//! prompt) and its log is read as it goes: every `candidate ok <ip:port> rtt=…` is a gateway that answered a
//! real handshake. When Aether picks its best one (or the time is up) the process is killed and the fastest
//! three of each kind are saved. MASQUE is scanned twice, over HTTP/3 (QUIC) and over HTTP/2 (TCP 443), because
//! which of the two a network lets through is exactly what differs.
//!
//! Saved in `aether/endpoints.txt` as `<kind>\t<ms>\t<ip:port>` (kind = h3 | h2 | wg). Type "Aether" pins them
//! when the scanner is on.

use super::{bins, cancel_prepare, command, dir, e, free_port, has_masque, has_wg, register, CfgDir, NOT_REGISTERED};
use crate::engine::{session::ScanBest, store::Store, Say};
use std::time::{Duration, Instant};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, BufReader},
    time::timeout,
};

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Found {
    pub addr: String,
    pub ms: u64,
}

#[derive(Clone, Default, Debug)]
pub struct Saved {
    pub h3: Vec<Found>,
    pub h2: Vec<Found>,
    pub wg: Vec<Found>,
}

impl Saved {
    pub fn is_empty(&self) -> bool {
        self.h3.is_empty() && self.h2.is_empty() && self.wg.is_empty()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Which {
    Masque,
    Wg,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    H3,
    H2,
    Wg,
}

impl Kind {
    fn key(self) -> &'static str {
        match self {
            Kind::H3 => "h3",
            Kind::H2 => "h2",
            Kind::Wg => "wg",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Kind::H3 => "MASQUE h3",
            Kind::H2 => "MASQUE h2",
            Kind::Wg => "WireGuard",
        }
    }
}

fn file(store: &Store) -> std::path::PathBuf {
    dir(store).join("endpoints.txt")
}

pub fn load(store: &Store) -> Saved {
    let mut s = Saved::default();
    for l in std::fs::read_to_string(file(store)).unwrap_or_default().lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() != 3 {
            continue;
        }
        let (Ok(ms), true) = (f[1].trim().parse::<u64>(), f[2].trim().parse::<std::net::SocketAddr>().is_ok()) else { continue };
        let item = Found { addr: f[2].trim().to_string(), ms };
        match f[0] {
            "h3" => s.h3.push(item),
            "h2" => s.h2.push(item),
            "wg" => s.wg.push(item),
            _ => {}
        }
    }
    s
}

fn save(store: &Store, s: &Saved) {
    let mut out: Vec<String> = Vec::new();
    for (k, l) in [("h3", &s.h3), ("h2", &s.h2), ("wg", &s.wg)] {
        out.extend(l.iter().map(|f| format!("{k}\t{}\t{}", f.ms, f.addr)));
    }
    let _ = std::fs::write(file(store), out.join("\n"));
}

/// The fastest saved endpoint of this scan tab, for the tab to show.
pub fn saved_best(store: &Store, which: Which) -> Option<ScanBest> {
    let s = load(store);
    let mut all: Vec<(Kind, &Found)> = Vec::new();
    match which {
        Which::Masque => {
            all.extend(s.h3.iter().map(|f| (Kind::H3, f)));
            all.extend(s.h2.iter().map(|f| (Kind::H2, f)));
        }
        Which::Wg => all.extend(s.wg.iter().map(|f| (Kind::Wg, f))),
    }
    all.into_iter().min_by_key(|(_, f)| f.ms).map(|(k, f)| ScanBest { transport: k.label().into(), addr: f.addr.clone(), ms: f.ms })
}

/// "42.3ms" / "1.2s" / "812µs" (Rust's `Duration` Debug) -> whole milliseconds.
pub(super) fn parse_ms(s: &str) -> Option<u64> {
    let s = s.trim().trim_end_matches(|c| c == ',' || c == ')' || c == ';');
    let i = s.find(|c: char| !(c.is_ascii_digit() || c == '.'))?;
    let v: f64 = s[..i].parse().ok()?;
    let ms = match &s[i..] {
        "ms" => v,
        "s" => v * 1000.0,
        "µs" | "us" => v / 1000.0,
        "ns" => v / 1_000_000.0,
        _ => return None,
    };
    Some(ms.round().max(1.0) as u64)
}

/// `[+] candidate ok 162.159.198.1:443 rtt=42.3ms` -> (addr, ms). Also reads `best gateway …` / `wg endpoint …`.
fn parse_hit(line: &str) -> Option<(String, u64)> {
    for m in ["candidate ok ", "best gateway ", "wg endpoint "] {
        if let Some(i) = line.find(m) {
            let rest = &line[i + m.len()..];
            let addr = rest.split_whitespace().next()?;
            addr.parse::<std::net::SocketAddr>().ok()?;
            let ms = rest.split("rtt=").nth(1).and_then(|r| r.split_whitespace().next()).and_then(parse_ms)?;
            return Some((addr.to_string(), ms));
        }
    }
    None
}

fn is_final(line: &str) -> bool {
    line.contains("best gateway ") || line.contains("wg endpoint ")
}

fn forward<R: AsyncRead + Unpin + Send + 'static>(r: R, tx: tokio::sync::mpsc::UnboundedSender<String>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            if tx.send(l).is_err() {
                break;
            }
        }
    })
}

async fn scan_one(store: &Store, kind: Kind, limit: Duration, say: Say<'_>) -> Result<Vec<Found>, String> {
    let bins = bins(store).await?;
    let port = free_port()?;
    // own copy of the config: the h3 and h2 scans run at the same time
    let cfgd = CfgDir::new(store)?;
    let mut env = vec![
        e("AETHER_CONFIG", cfgd.config()),
        e("AETHER_SOCKS", format!("127.0.0.1:{port}")),
        e("AETHER_IP", "4"),
        e("AETHER_SCAN", "balanced"),
        e("AETHER_QUICK_RECONNECT", "0"),
        e("AETHER_LOG_LEVEL", "info"),
    ];
    match kind {
        Kind::Wg => env.push(e("AETHER_PROTOCOL", "wg")),
        Kind::H3 | Kind::H2 => {
            env.push(e("AETHER_PROTOCOL", "masque"));
            env.push(e("AETHER_MASQUE_HTTP2", if kind == Kind::H2 { "1" } else { "0" }));
        }
    }
    let mut child = command(&bins.aether, &env, &dir(store)).spawn().map_err(|x| format!("Can't start aether ({x})"))?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mut tasks = Vec::new();
    if let Some(o) = child.stdout.take() {
        tasks.push(forward(o, tx.clone()));
    }
    if let Some(o) = child.stderr.take() {
        tasks.push(forward(o, tx.clone()));
    }
    drop(tx);

    say(format!("{} · scanning…", kind.label()));
    let mut end = Instant::now() + limit;
    let mut capped = false;
    let mut found: Vec<Found> = Vec::new();
    let mut last_line = String::new();
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match timeout(left, rx.recv()).await {
            Ok(Some(l)) => {
                if let Some((addr, ms)) = parse_hit(&l) {
                    match found.iter_mut().find(|f| f.addr == addr) {
                        Some(f) => f.ms = f.ms.min(ms),
                        None => found.push(Found { addr, ms }),
                    }
                    say(format!("{} · {} answered", kind.label(), found.len()));
                    // three are saved: once three answered, a short grace for faster ones, then stop (not 55 s)
                    if found.len() >= 3 && !capped {
                        capped = true;
                        end = end.min(Instant::now() + Duration::from_secs(4));
                    }
                    if is_final(&l) {
                        break;
                    }
                } else if l.contains("[-]") || l.contains("Error") {
                    last_line = l;
                }
            }
            _ => break,
        }
    }
    let _ = child.kill().await;
    for t in tasks {
        t.abort();
    }
    found.sort_by_key(|f| f.ms);
    found.truncate(3);
    if found.is_empty() {
        let why = last_line.split(']').last().unwrap_or("").trim().to_string();
        return Err(if why.is_empty() { format!("No {} gateway answered", kind.label()) } else { format!("No {} gateway answered ({why})", kind.label()) });
    }
    Ok(found)
}

/// The Scan tab button. Needs the matching identity (registered here if it isn't yet) and a normal network.
pub async fn scan(which: Which, say: Say<'_>) -> Result<(ScanBest, String), String> {
    cancel_prepare();
    let store = Store::open();
    bins(&store).await?;
    let ready = |s: &Store| if which == Which::Masque { has_masque(s) } else { has_wg(s) };
    if !ready(&store) {
        say("Registering Aether…".into());
        let _ = register(&store, None, say).await;
        if !ready(&store) {
            return Err(NOT_REGISTERED.into());
        }
    }
    let kinds: &[Kind] = if which == Which::Masque { &[Kind::H3, Kind::H2] } else { &[Kind::Wg] };
    let mut saved = load(&store);
    let mut best: Option<(Kind, Found)> = None;
    let mut notes: Vec<String> = Vec::new();
    let mut last_err = String::from("nothing answered");
    // MASQUE's h3 (QUIC) and h2 (TCP) scans run side by side: which of the two a network lets through is what
    // differs, and both are needed, so they no longer wait for each other.
    let results: Vec<(Kind, Result<Vec<Found>, String>)> = if kinds.len() == 2 {
        let (a, b) = tokio::join!(
            scan_one(&store, kinds[0], Duration::from_secs(55), say),
            scan_one(&store, kinds[1], Duration::from_secs(55), say)
        );
        vec![(kinds[0], a), (kinds[1], b)]
    } else {
        vec![(kinds[0], scan_one(&store, kinds[0], Duration::from_secs(55), say).await)]
    };
    for (k, r) in results {
        match r {
            Ok(list) => {
                notes.push(format!("{} {}", k.key(), list.len()));
                if best.as_ref().map_or(true, |(_, b)| list[0].ms < b.ms) {
                    best = Some((k, list[0].clone()));
                }
                match k {
                    Kind::H3 => saved.h3 = list,
                    Kind::H2 => saved.h2 = list,
                    Kind::Wg => saved.wg = list,
                }
            }
            Err(x) => last_err = x,
        }
    }
    let Some((k, f)) = best else { return Err(last_err) };
    save(&store, &saved);
    Ok((ScanBest { transport: k.label().into(), addr: f.addr, ms: f.ms }, format!("{} gateways answered", notes.join(" · "))))
}
