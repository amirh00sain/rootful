//! Verifies obfs4 bridges with a REAL handshake, not just a TCP connect.
//!
//! One lyrebird process is started the way Tor starts it (managed pluggable-transport protocol). We then open
//! a SOCKS5 connection to it per bridge, passing `cert=...;iat-mode=0` as SOCKS credentials and the bridge
//! address as the destination. lyrebird only answers "succeeded" after the obfs4 handshake with the bridge
//! has completed, so the time to that answer is the bridge's real handshake latency, and bridges that are
//! dead, blocked, or have a wrong cert fail here instead of costing a 30 s Tor bootstrap timeout.
//! Hundreds of bridges are tested in parallel in a few seconds.

use super::bridges::Bridge;
use std::{
    net::IpAddr,
    path::Path,
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    process::{Child, ChildStdin, Command},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};

struct Pt {
    child: Child,
    _stdin: ChildStdin, // lyrebird exits when this closes (TOR_PT_EXIT_ON_STDIN_CLOSE)
    port: u16,
}

async fn start(lyrebird: &Path, state: &Path) -> Result<Pt, String> {
    std::fs::create_dir_all(state).map_err(|e| e.to_string())?;
    let mut cmd = Command::new(lyrebird);
    cmd.env("TOR_PT_MANAGED_TRANSPORT_VER", "1")
        .env("TOR_PT_STATE_LOCATION", state)
        .env("TOR_PT_CLIENT_TRANSPORTS", "obfs4")
        .env("TOR_PT_EXIT_ON_STDIN_CLOSE", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    // A relay chain is on: the bridge handshakes (the "ping" of every bridge) go through it as well.
    if let Some(p) = super::relay::port() {
        cmd.env("TOR_PT_PROXY", format!("socks5://127.0.0.1:{p}"));
    }
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW

    let mut child = cmd.spawn().map_err(|e| format!("Can't start the bridge tester ({e})"))?;
    let stdin = child.stdin.take().ok_or_else(|| "bridge tester has no stdin".to_string())?;
    let stdout = child.stdout.take().ok_or_else(|| "bridge tester has no stdout".to_string())?;
    let mut lines = BufReader::new(stdout).lines();

    let port: Option<u16> = timeout(Duration::from_secs(5), async {
        let mut port: Option<u16> = None;
        while let Ok(Some(l)) = lines.next_line().await {
            if let Some(rest) = l.strip_prefix("CMETHOD obfs4 socks5 ") {
                port = rest.trim().rsplit(':').next().and_then(|p| p.parse::<u16>().ok());
            } else if l.starts_with("CMETHODS DONE") {
                break;
            } else if l.contains("ERROR") {
                return None;
            }
        }
        port
    })
    .await
    .ok()
    .flatten();
    let port = port.ok_or_else(|| "the bridge tester didn't start".to_string())?;

    // keep reading so lyrebird never blocks on a full pipe
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    Ok(Pt { child, _stdin: stdin, port })
}

/// SOCKS5 (user/pass = PT args) CONNECT to the bridge through lyrebird. `Some(time)` = handshake done.
async fn handshake(port: u16, b: &Bridge) -> Option<Duration> {
    let target: std::net::SocketAddr = b.probe_target()?.parse().ok()?;
    let args = b.pt_args();
    let ab = args.as_bytes();
    if ab.len() > 255 {
        return None;
    }
    let t = Instant::now();
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.ok()?;

    s.write_all(&[5, 1, 2]).await.ok()?; // offer username/password
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.ok()?;
    if r != [5, 2] {
        return None;
    }
    let mut m: Vec<u8> = vec![1, ab.len() as u8];
    m.extend_from_slice(ab);
    m.push(1);
    m.push(0);
    s.write_all(&m).await.ok()?;
    s.read_exact(&mut r).await.ok()?;
    if r[1] != 0 {
        return None;
    }

    let mut req: Vec<u8> = vec![5, 1, 0];
    match target.ip() {
        IpAddr::V4(a) => {
            req.push(1);
            req.extend_from_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            req.push(4);
            req.extend_from_slice(&a.octets());
        }
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    s.write_all(&req).await.ok()?;
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await.ok()?;
    if h[1] == 0 {
        Some(t.elapsed())
    } else {
        None
    }
}

/// Tests `cands` in parallel and returns the ones that completed the handshake, fastest first.
/// Stops early: once `want` bridges answered and a short grace period passed (the fastest answer first, so
/// the first ones are the best), or 2.5 s after the first answer, or after `hard`.
pub async fn rank(
    lyrebird: &Path,
    state: &Path,
    cands: Vec<Bridge>,
    want: usize,
    hard: Duration,
    per: Duration,
) -> Vec<(Bridge, Duration)> {
    let mut pt = match start(lyrebird, state).await {
        Ok(p) => p,
        Err(_) => return Vec::new(),
    };
    let port = pt.port;
    let sem = Arc::new(Semaphore::new(96));
    let mut set: JoinSet<(Bridge, Option<Duration>)> = JoinSet::new();
    for b in cands {
        let sem = sem.clone();
        set.spawn(async move {
            let permit = sem.acquire_owned().await;
            let d = match permit {
                Ok(_p) => timeout(per, handshake(port, &b)).await.ok().flatten(),
                Err(_) => None,
            };
            (b, d)
        });
    }

    let start_t = Instant::now();
    let mut ok: Vec<(Bridge, Duration)> = Vec::new();
    let mut first: Option<Instant> = None;
    loop {
        if start_t.elapsed() >= hard {
            break;
        }
        if let Some(f) = first {
            let e = f.elapsed();
            if (ok.len() >= want && e >= Duration::from_millis(400)) || e >= Duration::from_millis(2500) || ok.len() >= want * 3 {
                break;
            }
        }
        match timeout(Duration::from_millis(100), set.join_next()).await {
            Ok(None) => break, // every candidate has finished
            Ok(Some(Ok((b, Some(d))))) => {
                ok.push((b, d));
                if first.is_none() {
                    first = Some(Instant::now());
                }
            }
            _ => {}
        }
    }
    set.abort_all();
    drop(set);
    let _ = pt.child.kill().await;
    ok.sort_by_key(|(_, d)| *d);
    ok
}

/// Full scan for the Scan tab: tests candidates in parallel, reports progress through `say`, and returns the bridges
/// that completed the handshake, fastest first. The fastest answers arrive first, so the scan ends early: once
/// `ENOUGH` bridges answered and `QUIET` passed since the first answer, or at `PLENTY` answers. Otherwise it runs
/// until every candidate is done or `hard` is reached (whatever has answered by then counts).
const ENOUGH: usize = 12;
const PLENTY: usize = 80;
const QUIET: Duration = Duration::from_secs(6);

pub async fn scan(
    lyrebird: &Path,
    state: &Path,
    cands: Vec<Bridge>,
    hard: Duration,
    per: Duration,
    say: super::Say<'_>,
) -> Vec<(Bridge, Duration)> {
    let total = cands.len();
    let mut pt = match start(lyrebird, state).await {
        Ok(p) => p,
        Err(_) => return Vec::new(),
    };
    let port = pt.port;
    let sem = Arc::new(Semaphore::new(160));
    let mut set: JoinSet<(Bridge, Option<Duration>)> = JoinSet::new();
    for b in cands {
        let sem = sem.clone();
        set.spawn(async move {
            let permit = sem.acquire_owned().await;
            let d = match permit {
                Ok(_p) => timeout(per, handshake(port, &b)).await.ok().flatten(),
                Err(_) => None,
            };
            (b, d)
        });
    }
    let deadline = Instant::now() + hard;
    let mut done = 0usize;
    let mut ok: Vec<(Bridge, Duration)> = Vec::new();
    let mut first: Option<Instant> = None;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        if ok.len() >= PLENTY || (ok.len() >= ENOUGH && first.is_some_and(|f| f.elapsed() >= QUIET)) {
            break;
        }
        // wake up every 500 ms so the early-stop rule above is checked even while nothing finishes
        match timeout(left.min(Duration::from_millis(500)), set.join_next()).await {
            Ok(Some(Ok((b, d)))) => {
                done += 1;
                if let Some(d) = d {
                    ok.push((b, d));
                    first.get_or_insert_with(Instant::now);
                }
            }
            Ok(Some(Err(_))) => done += 1,
            Ok(None) => break,
            Err(_) => continue,
        }
        if done % 8 == 0 || done == total {
            say(format!("Testing bridges… {done}/{total} · {} answered", ok.len()));
        }
    }
    set.abort_all();
    drop(set);
    let _ = pt.child.kill().await;
    ok.sort_by_key(|(_, d)| *d);
    ok
}
