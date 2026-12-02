//! Runs as root / administrator. Started by the app with
//!   x-vpn-helper --control 127.0.0.1:PORT --token HEX --socks PORT [--killswitch] [--bypass CIDR]...
//!   x-vpn-helper --cleanup      (removes leftovers of a killed helper)
//!
//! Protocol over the loopback control socket (one line each):
//!   helper -> app: `HELLO <token>`, then `READY` | `ERR <msg>`, later `DEAD` if tun2proxy ends by itself,
//!                  and `BYE` once routes/DNS are restored
//!   app -> helper: `STOP`
//! EOF on the socket (app closed it or crashed) or SIGTERM/SIGINT/Ctrl-C also tear everything down.
//!
//! tun2proxy (`--setup`) creates the TUN device, adds the routes, replaces the DNS server and removes all of it
//! again on shutdown. Every `--bypass` address keeps using the normal route: those are Tor's own bridge/guard
//! addresses. DNS is answered by tun2proxy's virtual DNS, so names are resolved by the Tor exit.

mod guard;

use clap::Parser;
use std::time::Duration;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};
use tun2proxy::{Args, CancellationToken};

struct Opts {
    control: String,
    token: String,
    socks: u16,
    bypass: Vec<String>,
    killswitch: bool,
}

fn parse() -> Result<Opts, String> {
    let mut it = std::env::args().skip(1);
    let (mut control, mut token, mut socks, mut bypass) = (None, None, None, Vec::new());
    let mut killswitch = false;
    while let Some(a) = it.next() {
        match a.as_str() {
            "--control" => control = it.next(),
            "--token" => token = it.next(),
            "--killswitch" => killswitch = true,
            "--socks" => socks = it.next().and_then(|s| s.parse::<u16>().ok()),
            "--bypass" => {
                let b = it.next().ok_or("--bypass needs a value")?;
                // only IP / CIDR characters: this ends up in routing commands
                if b.is_empty() || !b.chars().all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '/')) {
                    return Err(format!("bad --bypass value {b}"));
                }
                bypass.push(b);
            }
            _ => {}
        }
    }
    let control = control.ok_or("missing --control")?;
    if !control.starts_with("127.0.0.1:") {
        return Err("--control must be a 127.0.0.1 address".into());
    }
    Ok(Opts { control, token: token.ok_or("missing --token")?, socks: socks.ok_or("missing --socks")?, bypass, killswitch })
}

fn main() {
    // `--cleanup`: remove kill-switch / IPv6 rules that a killed helper left behind, then exit.
    if std::env::args().any(|a| a == "--cleanup") {
        guard::cleanup();
        std::process::exit(0);
    }
    let o = match parse() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime");
    let code = rt.block_on(run(o));
    std::process::exit(code);
}

#[cfg(unix)]
fn is_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").map(|m| m.uid() == 0).unwrap_or(false)
}

#[cfg(unix)]
async fn wait_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut t = signal(SignalKind::terminate()).ok();
    let mut i = signal(SignalKind::interrupt()).ok();
    let mut h = signal(SignalKind::hangup()).ok();
    async fn on(s: &mut Option<tokio::signal::unix::Signal>) {
        match s.as_mut() {
            Some(s) => {
                s.recv().await;
            }
            None => std::future::pending::<()>().await,
        }
    }
    tokio::select! { _ = on(&mut t) => {}, _ = on(&mut i) => {}, _ = on(&mut h) => {} }
}

#[cfg(windows)]
async fn wait_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

async fn run(o: Opts) -> i32 {
    let Ok(stream) = TcpStream::connect(&o.control).await else { return 3 };
    let (r, mut w) = stream.into_split();
    let mut r = BufReader::new(r);
    if w.write_all(format!("HELLO {}\n", o.token).as_bytes()).await.is_err() {
        return 3;
    }

    #[cfg(unix)]
    if !is_root() {
        let _ = w.write_all(b"ERR the helper isn't running as root\n").await;
        return 4;
    }

    let mut argv: Vec<String> = vec![
        "x-vpn-helper".into(),
        "--proxy".into(),
        format!("socks5://127.0.0.1:{}", o.socks),
        "--dns".into(),
        "virtual".into(),
        "--setup".into(),
        "--tun".into(),
        "xvpn0".into(),
        "--verbosity".into(),
        "warn".into(),
    ];
    for b in &o.bypass {
        argv.push("--bypass".into());
        argv.push(b.clone());
    }
    let args = match Args::try_parse_from(argv) {
        Ok(a) => a,
        Err(e) => {
            let _ = w.write_all(format!("ERR {}\n", e.to_string().replace('\n', " ")).as_bytes()).await;
            return 5;
        }
    };

    // IPv6 block first (Linux routes / Windows firewall); undone by Drop on a normal end.
    let mut guard = guard::Guard::new(&o.bypass);
    let stop = CancellationToken::new();
    {
        let s = stop.clone();
        tokio::spawn(async move {
            wait_signal().await;
            s.cancel();
        });
    }
    let mut job = {
        let s = stop.clone();
        tokio::spawn(async move { tun2proxy::general_run_async(args, tun2proxy::DEFAULT_MTU, false, s).await })
    };

    // tun2proxy has no "ready" callback: if it hasn't failed within this window, the tunnel is up.
    match timeout(Duration::from_millis(3000), &mut job).await {
        Ok(res) => {
            let why = match res {
                Ok(Ok(_)) => "tun2proxy exited".to_string(),
                Ok(Err(e)) => e.to_string(),
                Err(e) => e.to_string(),
            };
            let _ = w.write_all(format!("ERR {}\n", why.replace('\n', " ")).as_bytes()).await;
            return 6;
        }
        Err(_) => {
            // Tunnel and routes exist: now close the door behind it, then report READY.
            if o.killswitch {
                if let Err(e) = guard.arm_kill_switch("xvpn0", &o.bypass) {
                    stop.cancel();
                    let _ = timeout(Duration::from_secs(10), &mut job).await;
                    let _ = w.write_all(format!("ERR kill switch: {}\n", e.replace('\n', " ")).as_bytes()).await;
                    return 8;
                }
            }
            let _ = w.write_all(b"READY\n").await;
        }
    }

    // A dead tun2proxy keeps the helper (and the kill switch) alive until the app says STOP, so traffic
    // can't fall back to the plain route behind the user's back.
    let mut dead = false;
    let mut line = String::new();
    loop {
        line.clear();
        tokio::select! {
            n = r.read_line(&mut line) => match n {
                Ok(0) | Err(_) => break,
                Ok(_) => if line.trim() == "STOP" { break },
            },
            _ = &mut job, if !dead => {
                dead = true;
                let _ = w.write_all(b"DEAD\n").await;
            }
            _ = stop.cancelled() => break,
        }
    }
    stop.cancel();
    if !dead {
        let _ = timeout(Duration::from_secs(10), &mut job).await;
    }
    drop(guard); // routes/DNS are back: now lift the firewall rules and the IPv6 block
    let _ = w.write_all(b"BYE\n").await;
    0
}
