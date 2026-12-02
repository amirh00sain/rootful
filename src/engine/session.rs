//! Connect state machine shared by desktop and Android: find the fastest working route to Tor, verify it.
//!
//! Every connect:
//!   0. (only if the last connect needed no bridge) try a direct connection for a few seconds
//!   1. load every bridge source: your bridges.txt, bridges that worked before, the downloaded list
//!      (remote.rs, refreshed in the background on each connect), the Expert Bundle's built-ins
//!   2. test a sample of the obfs4 bridges with a REAL obfs4 handshake, all in parallel (ptprobe.rs),
//!      known-good ones first; the fastest answers win
//!   3. start one Tor per top bridge (3 at a time) and keep the first that reaches 100 %
//!   4. fallback: TCP-probe + race per transport (webtunnel, plain bridges), then snowflake / meek
//!
//! `restrict` is set for desktop TUN mode: there Tor's own traffic can only be kept out of the tunnel by
//! destination IP, which is impossible for Snowflake (random WebRTC peers), so it is never tried.

use super::{
    bridges::{self, Bridge},
    moat, ptprobe, remote, socks,
    store::Store,
    tor::{self, Instance, Paths},
    Say,
};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    time::{Duration, Instant},
};
use tokio::time::{sleep, timeout};

/// obfs4 bridges tested per connect (known-good ones first, the rest random, max 4 per /24).
const SAMPLE: usize = 160;
const PER_SUBNET: usize = 4;

/// The fastest bridge found by the last scan, as the Scan tab shows it.
#[derive(Clone, PartialEq, Debug)]
pub struct ScanBest {
    pub transport: String,
    pub addr: String,
    pub ms: u64,
}

#[derive(Clone, PartialEq, Debug)]
pub struct ScanSummary {
    pub best: ScanBest,
    pub tested: usize,
    pub alive: usize,
}

fn describe(line: &str, ms: u64) -> Option<ScanBest> {
    let b = Bridge::parse(line)?;
    Some(ScanBest { transport: b.transport.clone(), addr: b.probe_target().unwrap_or_default(), ms })
}

pub fn saved_best(store: &Store) -> Option<ScanBest> {
    let (ms, line) = store.load_scan().into_iter().next()?;
    describe(&line, ms)
}

/// At most this many obfs4 bridges are handshake-tested in one scan.
const SCAN_MAX: usize = 2000;

/// Scan tab: refresh the bridge lists, test every bridge (obfs4 with a REAL handshake, webtunnel / plain bridges
/// with a TCP connect), and save the fastest three (the fastest becomes the one Connect uses while the scanner is on).
pub async fn scan(paths: &Paths, store: &Store, bundle_dir: Option<&Path>, say: Say<'_>) -> Result<ScanSummary, String> {
    say("Updating bridge lists…".into());
    let urls = remote::sources(store);
    let _ = tokio::join!(remote::refresh(urls, None, Duration::from_secs(6)), async {
        if let Ok(lines) = moat::fetch(None, Duration::from_secs(6)).await {
            Store::open().save_moat(&lines);
        }
    });

    let all = store.load_bridges(bundle_dir);
    if all.is_empty() {
        return Err("No bridges to scan. Add some to bridges.txt (see README)".into());
    }
    let (obfs, others): (Vec<Bridge>, Vec<Bridge>) = all.into_iter().partition(|b| b.transport == "obfs4");
    let obfs: Vec<Bridge> = obfs.into_iter().take(SCAN_MAX).collect();
    let others: Vec<Bridge> = others.into_iter().filter(|b| b.probe_target().is_some()).take(300).collect();
    let tested = obfs.len() + others.len();
    if tested == 0 {
        return Err("No testable bridges (snowflake / meek can't be scanned)".into());
    }
    say(format!("Testing {tested} bridges…"));

    let handshake = async {
        match paths.lyrebird.as_ref() {
            Some(l) if !obfs.is_empty() => {
                ptprobe::scan(l, &store.root().join("ptprobe"), obfs, Duration::from_secs(55), Duration::from_secs(4), say).await
            }
            _ => Vec::new(),
        }
    };
    let tcp = bridges::probe(others, Duration::from_secs(3));
    let (verified, plain) = tokio::join!(handshake, tcp);

    let alive = verified.len() + plain.len();
    if !verified.is_empty() {
        let lines: Vec<String> = verified.iter().take(30).map(|(b, _)| b.line.clone()).collect();
        store.save_good(&lines); // the normal connect tests these first, too
    }
    // A finished obfs4 handshake is stronger proof than a TCP connect, so verified bridges win.
    let pool = if verified.is_empty() { plain } else { verified };
    if pool.is_empty() {
        return Err(format!("None of the {tested} bridges answered. Check your internet or add fresh bridges."));
    }
    let top: Vec<(u64, String)> = pool.iter().take(3).map(|(b, d)| (d.as_millis() as u64, b.line.clone())).collect();
    store.save_scan(&top);
    let best = describe(&top[0].1, top[0].0).ok_or_else(|| "Internal error: bad bridge line".to_string())?;
    Ok(ScanSummary { best, tested, alive })
}

/// Scanner ON: Tor goes through the bridge the last scan saved (the next two are fail-over), nothing else is searched.
pub async fn bootstrap_pinned(paths: &Paths, store: &Store, say: Say<'_>) -> Result<(Instance, Option<Bridge>), String> {
    let saved = store.load_scan();
    let Some((_, first)) = saved.first() else {
        return Err("Scanner is on, but no bridge is saved yet. Open the Scan tab and tap Scan.".into());
    };
    let b = Bridge::parse(first)
        .filter(|b| b.sane())
        .ok_or_else(|| "The saved bridge is invalid. Scan again.".to_string())?;
    let backups: Vec<Bridge> = saved
        .iter()
        .skip(1)
        .filter_map(|(_, l)| Bridge::parse(l))
        .filter(|x| x.sane() && x.transport == b.transport && x.line != b.line)
        .take(2)
        .collect();
    tor::probe_extras(paths).await;
    say(format!("Connecting through the saved {} bridge…", b.transport));
    match race(paths, store, "pin-", vec![(Some(b), backups)], Duration::from_secs(40), say).await {
        Some((inst, br)) => {
            save(store, &br);
            Ok((inst, br))
        }
        None => Err("The saved bridge didn't connect. Open the Scan tab and scan again.".into()),
    }
}

pub fn label(b: &Option<Bridge>) -> String {
    b.as_ref().map(|b| b.transport.clone()).unwrap_or_else(|| "direct".into())
}

fn save(store: &Store, b: &Option<Bridge>) {
    store.save_last_route(&b.as_ref().map(|b| b.line.clone()).unwrap_or_else(|| "direct".into()));
}

/// Small xorshift shuffle (no `rand` dependency); the seed is the clock.
fn shuffle<T>(v: &mut Vec<T>) {
    let mut x: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(88_172_645_463_325_252)
        | 1;
    for i in (1..v.len()).rev() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let j = (x % (i as u64 + 1)) as usize;
        v.swap(i, j);
    }
}

fn subnet(b: &Bridge) -> String {
    b.probe_target()
        .map(|t| t.split('.').take(3).collect::<Vec<&str>>().join("."))
        .unwrap_or_default()
}

/// Which obfs4 bridges to test this time.
fn pick(all: &[Bridge], good_lines: &[String]) -> Vec<Bridge> {
    let good: HashSet<&str> = good_lines.iter().map(|s| s.as_str()).collect();
    let (mut known, mut rest): (Vec<Bridge>, Vec<Bridge>) = all
        .iter()
        .filter(|b| b.transport == "obfs4")
        .cloned()
        .partition(|b| good.contains(b.line.as_str()));
    shuffle(&mut rest);
    known.truncate(64);
    let mut out: Vec<Bridge> = Vec::new();
    let mut per: HashMap<String, usize> = HashMap::new();
    for b in known.into_iter().chain(rest.into_iter()) {
        if out.len() >= SAMPLE {
            break;
        }
        let n = per.entry(subnet(&b)).or_insert(0);
        if *n >= PER_SUBNET {
            continue;
        }
        *n += 1;
        out.push(b);
    }
    out
}

/// One Tor to start: the bridge it is built around (`None` = direct) plus backup bridges of the same
/// transport. Tor treats them as fail-over: it bootstraps through whichever answers first and moves to
/// another one by itself if the first dies later.
type Cand = (Option<Bridge>, Vec<Bridge>);

/// Groups of three ranked bridges: the fastest is the primary, the next two are backups.
fn groups(ranked: &[(Bridge, Duration)]) -> Vec<Cand> {
    ranked
        .chunks(3)
        .map(|c| (Some(c[0].0.clone()), c[1..].iter().map(|(b, _)| b.clone()).collect()))
        .collect()
}

/// The route that worked last time (and two known-good backups), tried at once at the start of every connect.
fn fast_candidate(store: &Store, restrict: bool) -> Option<Cand> {
    let last = store.last_route()?;
    if last == "direct" {
        return Some((None, Vec::new()));
    }
    let b = Bridge::parse(&last)?;
    if !b.sane() || b.probe_target().is_none() || (restrict && b.transport == "snowflake") {
        return None;
    }
    let backups: Vec<Bridge> = if b.transport == "obfs4" {
        store
            .load_good()
            .iter()
            .filter_map(|l| Bridge::parse(l))
            .filter(|x| x.transport == "obfs4" && x.sane() && x.line != b.line)
            .take(2)
            .collect()
    } else {
        Vec::new()
    };
    Some((Some(b), backups))
}

enum Done {
    Fast(Option<(Instance, Option<Bridge>)>),
    Full(Result<(Instance, Option<Bridge>), String>),
}

/// Returns the running Tor and the bridge it uses (`None` = direct).
///
/// Two searches run at the same time and the first Tor that reaches 100 % wins (the other is dropped, which
/// kills its processes): the route of the last successful connect, and the full search below. A repeat connect
/// therefore takes a few seconds instead of waiting for the bridge tests.
pub async fn bootstrap(
    paths: &Paths,
    store: &Store,
    bundle_dir: Option<&Path>,
    restrict: bool,
    say: Say<'_>,
) -> Result<(Instance, Option<Bridge>), String> {
    tor::probe_extras(paths).await;

    let fast_cand = fast_candidate(store, restrict);
    let fast = async {
        match fast_cand {
            Some(c) => {
                let limit = if c.0.is_none() { 20 } else { 25 };
                race(paths, store, "fast-", vec![c], Duration::from_secs(limit), say).await
            }
            None => None,
        }
    };
    let full = full_search(paths, store, bundle_dir, restrict, say);
    tokio::pin!(fast);
    tokio::pin!(full);

    let first = tokio::select! {
        w = &mut fast => Done::Fast(w),
        r = &mut full => Done::Full(r),
    };
    match first {
        Done::Fast(Some(w)) => {
            save(store, &w.1);
            Ok(w)
        }
        Done::Fast(None) => full.await,
        Done::Full(Ok(v)) => Ok(v),
        Done::Full(Err(e)) => match fast.await {
            Some(w) => {
                save(store, &w.1);
                Ok(w)
            }
            None => Err(e),
        },
    }
}

async fn full_search(
    paths: &Paths,
    store: &Store,
    bundle_dir: Option<&Path>,
    restrict: bool,
    say: Say<'_>,
) -> Result<(Instance, Option<Bridge>), String> {
    // Stage 1: bridge sources. Downloads run in the background and never hold the connect up, except on a
    // first run with (almost) no bridges, where there is nothing to test yet.
    let urls = remote::sources(store);
    let mut fetch = Some(tokio::spawn(remote::refresh(urls, None, Duration::from_secs(5))));
    tokio::spawn(async {
        if let Ok(lines) = moat::fetch(None, Duration::from_secs(6)).await {
            Store::open().save_moat(&lines);
        }
    });
    let mut all = store.load_bridges(bundle_dir);
    if all.iter().filter(|b| b.transport == "obfs4").count() < 20 {
        say("Downloading bridge lists…".into());
        if let Some(f) = fetch.take() {
            let _ = timeout(Duration::from_secs(6), f).await;
        }
        all = store.load_bridges(bundle_dir);
    }
    if all.is_empty() {
        say("No bridges configured — trying Tor directly…".into());
        return match race(paths, store, "", vec![(None, Vec::new())], Duration::from_secs(30), say).await {
            Some((i, b)) => {
                save(store, &b);
                Ok((i, b))
            }
            None => Err("Tor can't connect directly and no bridges are available. Add some to bridges.txt (see README)".into()),
        };
    }

    // Stage 2 + 3: real obfs4 handshake against a sample, then Tor over the fastest ones: two Tors at once,
    // each with three bridges (fastest first, two as fail-over).
    if let Some(lyre) = paths.lyrebird.as_ref() {
        let cands = pick(&all, &store.load_good());
        if !cands.is_empty() {
            say(format!("Testing {} bridges…", cands.len()));
            let ranked = ptprobe::rank(
                lyre,
                &store.root().join("ptprobe"),
                cands,
                3,
                Duration::from_secs(10),
                Duration::from_secs(5),
            )
            .await;
            if !ranked.is_empty() {
                let lines: Vec<String> = ranked.iter().map(|(b, _)| b.line.clone()).collect();
                store.save_good(&lines);
                say(format!("{} bridge(s) answered, fastest {} ms", ranked.len(), ranked[0].1.as_millis()));
                let gs = groups(&ranked);
                for round in 0..3 {
                    let batch: Vec<Cand> = gs.iter().skip(round * 2).take(2).cloned().collect();
                    if batch.is_empty() {
                        break;
                    }
                    say(format!("Connecting through the {} fastest bridge group(s)…", batch.len()));
                    if let Some((inst, b)) = race(paths, store, "", batch, Duration::from_secs(30), say).await {
                        save(store, &b);
                        return Ok((inst, b));
                    }
                }
            }
        }
    }

    // Stage 4: everything else (webtunnel, plain bridges, obfs4 without a working tester): TCP probe, then
    // one Tor per transport, fastest first inside each transport.
    let (probeable, blind): (Vec<Bridge>, Vec<Bridge>) = all.into_iter().partition(|b| b.probe_target().is_some());
    let probeable: Vec<Bridge> = probeable.into_iter().take(120).collect();
    say(format!("Testing {} more bridges…", probeable.len()));
    let alive = bridges::probe(probeable, Duration::from_secs(3)).await;

    let mut by: Vec<(String, Vec<Bridge>)> = Vec::new();
    for (b, _) in alive {
        match by.iter_mut().find(|(t, _)| *t == b.transport) {
            Some((_, v)) => v.push(b),
            None => by.push((b.transport.clone(), vec![b])),
        }
    }
    for round in 0..3 {
        let batch: Vec<Cand> = by.iter().filter_map(|(_, v)| v.get(round).cloned()).map(|b| (Some(b), Vec::new())).collect();
        if batch.is_empty() {
            break;
        }
        say(format!("Racing {} transport(s), round {}…", batch.len(), round + 1));
        if let Some((i, b)) = race(paths, store, "", batch, Duration::from_secs(30), say).await {
            save(store, &b);
            return Ok((i, b));
        }
    }

    // Stage 5: snowflake / meek — slower, but harder to block.
    let mut seen: Vec<String> = Vec::new();
    let batch: Vec<Cand> = blind
        .into_iter()
        .filter(|b| !(restrict && b.transport == "snowflake"))
        .filter(|b| {
            if seen.contains(&b.transport) {
                false
            } else {
                seen.push(b.transport.clone());
                true
            }
        })
        .map(|b| (Some(b), Vec::new()))
        .collect();
    if !batch.is_empty() {
        say("Trying Snowflake / Meek (slower)…".into());
        if let Some((i, b)) = race(paths, store, "", batch, Duration::from_secs(60), say).await {
            save(store, &b);
            return Ok((i, b));
        }
    }

    let hint = if paths.lyrebird.is_none() { " (lyrebird/obfs4proxy not found)" } else { "" };
    let why = if restrict { " TUN mode can't use Snowflake — add obfs4/webtunnel bridges or use the system proxy." } else { "" };
    Err(format!("No route worked{hint}. Try adding fresh bridges to bridges.txt.{why}"))
}

/// Starts one Tor per candidate (each its own data dir + SOCKS port) and returns the first that reaches
/// 100%. Every loser is killed and awaited before this returns. Data dirs are per candidate slot
/// (`<tag>obfs4-0`, ...) and are seeded with the newest cached consensus, so they start warm. `tag` keeps the
/// two searches that run at the same time out of each other's data dirs.
async fn race(
    paths: &Paths,
    store: &Store,
    tag: &str,
    cands: Vec<Cand>,
    limit: Duration,
    say: Say<'_>,
) -> Option<(Instance, Option<Bridge>)> {
    let mut live: Vec<(Instance, Option<Bridge>)> = Vec::new();
    for (n, (c, backups)) in cands.into_iter().enumerate() {
        let dir = store.data_dir(&format!("{tag}{}-{}", label(&c), n));
        store.seed_cache(&dir);
        if let Ok(i) = tor::start(paths, &dir, c.as_ref(), &backups) {
            live.push((i, c));
        }
    }

    let deadline = Instant::now() + limit;
    let mut winner = None;
    while !live.is_empty() && Instant::now() < deadline {
        if let Some(k) = live.iter().position(|(i, _)| i.pct() >= 100) {
            winner = Some(live.swap_remove(k));
            break;
        }
        let mut k = 0;
        while k < live.len() {
            if live[k].0.alive() {
                k += 1;
            } else {
                live.swap_remove(k);
            }
        }
        let best = live.iter().map(|(i, _)| i.pct()).max().unwrap_or(0);
        say(format!("Bootstrapping… {best}%"));
        sleep(Duration::from_millis(250)).await;
    }
    for (i, _) in live {
        i.stop().await;
    }
    winner
}

/// Opens a stream through Tor's SOCKS port (no HTTP request, so it is quick); a slow first circuit gets one
/// NEWNYM. Never fails the connect: Tor reached 100%, so a failed check only drops the latency from the note.
pub async fn verify(inst: &Instance, route: &str, say: Say<'_>) -> Result<String, String> {
    let port = inst.socks_port;
    say("Checking the connection…".into());
    let mut best = socks::open(port).await;
    let slow = matches!(&best, Ok(l) if *l > Duration::from_secs(6));
    if slow || best.is_err() {
        say("Slow circuit — asking Tor for a new one…".into());
        if inst.newnym().await.is_ok() {
            sleep(Duration::from_millis(1500)).await;
            if let Ok(l2) = socks::open(port).await {
                let better = match &best {
                    Ok(l1) => l2 < *l1,
                    Err(_) => true,
                };
                if better {
                    best = Ok(l2);
                }
            }
        }
    }
    match best {
        Ok(lat) => Ok(format!("Tor via {route} · {} ms", lat.as_millis())),
        Err(_) => Ok(format!("Tor via {route}")),
    }
}
