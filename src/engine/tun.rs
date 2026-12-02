//! TUN mode on desktop. Creating a TUN device and changing routes needs administrator rights, so that part
//! runs in a small elevated helper (`helper/`, tun2proxy inside). This module
//!   * works out which addresses must bypass the tunnel (Tor's own connections to its bridge / guards),
//!   * launches the helper and talks to it over a loopback control socket,
//!   * tears it down (no self-test: the tunnel is used as soon as the helper is ready).
//! Closing the control socket (also when this app crashes) makes the helper restore routes and exit.

use super::{bridges::Bridge, helper, store::Store, tor::Instance, Say};
use std::time::{Duration, Instant};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{
        tcp::{OwnedReadHalf, OwnedWriteHalf},
        TcpListener, TcpStream,
    },
    process::Child,
    time::{sleep, timeout},
};

pub struct Session {
    r: BufReader<OwnedReadHalf>,
    w: OwnedWriteHalf,
    _child: Child,
    kill_switch: bool,
    dead: bool,
}

impl Session {
    /// False once the helper said `DEAD` (tun2proxy ended) or closed the control socket. Never blocks.
    pub fn healthy(&mut self) -> bool {
        if self.dead {
            return false;
        }
        let mut buf = [0u8; 64];
        match self.r.get_ref().try_read(&mut buf) {
            Ok(0) => self.dead = true,
            Ok(n) => {
                if String::from_utf8_lossy(&buf[..n]).contains("DEAD") {
                    self.dead = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => self.dead = true,
        }
        !self.dead
    }
}

/// Which engine the tunnel carries.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verify {
    /// Tor: also ask check.torproject.org (it must not say `IsTor:false`).
    Tor,
    /// Any other engine: just prove that traffic and name resolution go through the tunnel.
    Generic,
}

fn cidr(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v) => format!("{v}/32"),
        std::net::IpAddr::V6(v) => format!("{v}/128"),
    }
}

/// `host[:port]` of a `key=https://host[:port]/path` token in a bridge line.
fn url_host(line: &str, key: &str) -> Option<String> {
    let v = line.split_whitespace().find_map(|t| t.strip_prefix(key))?;
    let h = v.split("://").nth(1).unwrap_or(v).split('/').next()?;
    Some(h.to_string())
}

async fn resolve(hosts: Vec<String>) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for h in hosts {
        let target = if h.contains(':') { h.clone() } else { format!("{h}:443") };
        let addrs = tokio::net::lookup_host(target.clone())
            .await
            .map_err(|e| format!("Can't resolve {h} ({e})"))?;
        for a in addrs {
            let c = cidr(a.ip());
            if !out.contains(&c) {
                out.push(c);
            }
        }
    }
    if out.is_empty() {
        Err("no addresses to keep outside the tunnel".into())
    } else {
        Ok(out)
    }
}

/// Addresses Tor itself talks to. They must keep using the normal route, otherwise Tor's traffic would
/// enter the tunnel, reach our SOCKS port and loop. Computed while Tor is up and the tunnel is not.
pub async fn bypass_list(bridge: &Option<Bridge>, inst: &Instance) -> Result<Vec<String>, String> {
    let Some(b) = bridge else {
        return inst
            .guard_ips()
            .await
            .map_err(|e| format!("Can't tell which relays Tor uses, so TUN can't keep them outside the tunnel ({e})"));
    };
    match b.transport.as_str() {
        "vanilla" | "obfs4" | "scramblesuit" => {
            // The primary plus the fail-over bridges in this Tor's torrc: Tor may switch to any of them.
            let list: Vec<&Bridge> = if inst.bridges.is_empty() { vec![b] } else { inst.bridges.iter().collect() };
            let mut out: Vec<String> = Vec::new();
            for x in list {
                let t = x.probe_target().ok_or("the bridge line has no address")?;
                let sa: std::net::SocketAddr = t.parse().map_err(|_| format!("bad bridge address {t}"))?;
                let c = cidr(sa.ip());
                if !out.contains(&c) {
                    out.push(c);
                }
            }
            Ok(out)
        }
        "webtunnel" => resolve(url_host(&b.line, "url=").into_iter().collect()).await,
        "meek_lite" => {
            let hosts: Vec<String> = [url_host(&b.line, "url="), url_host(&b.line, "front=")].into_iter().flatten().collect();
            resolve(hosts).await
        }
        t => Err(format!("{t} can't be kept outside a TUN tunnel on desktop — use the system proxy mode")),
    }
}

fn token() -> String {
    use std::{
        collections::hash_map::RandomState,
        hash::{BuildHasher, Hasher},
    };
    let mut s = String::new();
    for i in 0..4u64 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(i ^ u64::from(std::process::id()));
        s.push_str(&format!("{:016x}", h.finish()));
    }
    s
}

/// A helper that was killed (SIGKILL, crash, power loss) leaves its kill-switch rules behind; they block
/// everything, including the next connection attempt.
pub fn stale_killswitch() -> bool {
    helper::stale_killswitch()
}

pub async fn cleanup_stale(store: &Store) -> Result<(), String> {
    let path = helper::locate(store.root())?;
    helper::cleanup(&path).await
}

/// Returns the session and a (possibly empty) warning to append to the status note.
pub async fn start(
    socks_port: u16,
    bypass: &[String],
    kill_switch: bool,
    verify: Verify,
    store: &Store,
    say: Say<'_>,
) -> Result<(Session, String), String> {
    let helper_path = helper::locate(store.root())?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let token = token();

    let mut args: Vec<String> = vec![
        "--control".into(),
        addr.to_string(),
        "--token".into(),
        token.clone(),
        "--socks".into(),
        socks_port.to_string(),
    ];
    for b in bypass {
        args.push("--bypass".into());
        args.push(b.clone());
    }
    if kill_switch {
        args.push("--killswitch".into());
    }

    say("Waiting for administrator permission…".into());
    let mut child = helper::spawn_elevated(&helper_path, &args)?;

    // Wait for the helper to call back (the user may take a while to answer the prompt).
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut child_done = false;
    let (mut r, w) = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        tokio::select! {
            a = timeout(left, listener.accept()) => {
                let s = match a {
                    Ok(Ok((s, _))) => s,
                    Ok(Err(e)) => return Err(e.to_string()),
                    Err(_) => return Err("Timed out waiting for the administrator prompt".into()),
                };
                let (rd, wr) = s.into_split();
                let mut rd = BufReader::new(rd);
                let mut line = String::new();
                let got = timeout(Duration::from_secs(5), rd.read_line(&mut line)).await;
                if matches!(got, Ok(Ok(n)) if n > 0) && line.trim() == format!("HELLO {token}") {
                    break (rd, wr);
                }
            }
            st = child.wait(), if !child_done => {
                child_done = true;
                let ok = matches!(&st, Ok(s) if s.success());
                // pkexec only exits when the helper does; PowerShell exits right after launching it
                if !ok || cfg!(unix) {
                    return Err("Administrator permission was denied, or the TUN helper couldn't start".into());
                }
            }
        }
    };

    say("Setting up the tunnel…".into());
    let mut line = String::new();
    match timeout(Duration::from_secs(60), r.read_line(&mut line)).await {
        Ok(Ok(n)) if n > 0 => {}
        _ => return Err("The TUN helper didn't answer".into()),
    }
    let line = line.trim().to_string();
    if let Some(m) = line.strip_prefix("ERR ") {
        return Err(format!("TUN setup failed: {m}"));
    }
    if line != "READY" {
        return Err(format!("Unexpected answer from the TUN helper: {line}"));
    }

    let session = Session { r, w, _child: child, kill_switch, dead: false };
    // No self-test: the tunnel is handed back as soon as the helper says READY.
    let _ = (&store, &say, verify, socks_port);
    Ok((session, String::new()))
}

/// Asks the helper to restore routes/DNS and waits (bounded) for its goodbye. If the helper is already
/// gone (it died, or was killed) its kill-switch rules may still be in place: remove them.
pub async fn stop(mut s: Session) {
    let _ = s.w.write_all(b"STOP\n").await;
    let _ = s.w.flush().await;
    let mut bye = false;
    {
        let wait = async {
            let mut line = String::new();
            loop {
                line.clear();
                match s.r.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if line.trim() == "BYE" {
                            bye = true;
                            break;
                        }
                    }
                }
            }
        };
        let _ = timeout(Duration::from_secs(15), wait).await;
    }
    if !bye && (s.kill_switch || helper::stale_killswitch()) {
        let store = Store::open();
        if let Ok(p) = helper::locate(store.root()) {
            let _ = helper::cleanup(&p).await;
        }
    }
}
