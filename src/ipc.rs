//! Desktop only: one running copy of the app, and commands for it.
//!
//! Starting `x-vpn` again (from the tray, a Start-menu / launcher action, a shortcut) does not open a second app:
//! the new process hands its command to the running one over a loopback socket and exits. Commands:
//! `show`, `connect`, `disconnect`, `quit`, `type:<tor|opera|veepn|aether|psiphon|firefox|auto>`.
//! A random token in the control file keeps other programs (and web pages) from driving the app.

use std::{
    collections::VecDeque,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::PathBuf,
    sync::Mutex,
    time::Duration,
};

/// Commands waiting for the UI (polled by `App`).
static QUEUE: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

pub fn push(cmd: impl Into<String>) {
    if let Ok(mut q) = QUEUE.lock() {
        q.push_back(cmd.into());
    }
}

pub fn pop() -> Option<String> {
    QUEUE.lock().ok().and_then(|mut q| q.pop_front())
}

/// Commands given on the command line of the very first start (everything but `show`).
pub fn push_list(cmds: &str) {
    for c in cmds.split(';').map(str::trim).filter(|c| *c != "show" && known(c)) {
        push(c);
    }
}

fn file() -> PathBuf {
    crate::engine::app_dir().join("control")
}

fn known(cmd: &str) -> bool {
    matches!(cmd, "show" | "connect" | "disconnect" | "quit" | "toggle")
        || cmd.strip_prefix("type:").is_some_and(|k| crate::engine::Kind::parse(k).is_some())
}

/// Turns the process arguments into one command (`--connect`, `--disconnect`, `--type tor` / `--type=tor`, `--quit`).
/// No recognised argument = `show`.
pub fn command_from_args() -> String {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cmds: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--connect" | "connect" => cmds.push("connect".into()),
            "--disconnect" | "disconnect" => cmds.push("disconnect".into()),
            "--toggle" => cmds.push("toggle".into()),
            "--quit" | "quit" => cmds.push("quit".into()),
            "--type" | "-t" | "type" => {
                if let Some(v) = args.get(i + 1) {
                    cmds.push(format!("type:{}", v.to_ascii_lowercase()));
                    i += 1;
                }
            }
            _ => {
                if let Some(v) = a.strip_prefix("--type=") {
                    cmds.push(format!("type:{}", v.to_ascii_lowercase()));
                }
            }
        }
        i += 1;
    }
    // "--type tor --connect": the type is set first, then connect. One process argument list = a command list.
    if cmds.is_empty() {
        "show".into()
    } else {
        cmds.join(";")
    }
}

/// If another copy is already running, gives it `cmds` (`;`-separated) and returns true: the caller should exit.
pub fn forward(cmds: &str) -> bool {
    let Ok(text) = std::fs::read_to_string(file()) else { return false };
    let Some((port, token)) = text.trim().split_once(':') else { return false };
    let Ok(port) = port.parse::<u16>() else { return false };
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(500)) else { return false };
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
    if s.write_all(format!("{token} {cmds}\n").as_bytes()).is_err() {
        return false;
    }
    let mut ok = [0u8; 2];
    s.read_exact(&mut ok).is_ok() && &ok == b"ok"
}

/// Starts listening; the first copy of the app calls this once, from inside the Tokio runtime.
pub async fn serve() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let Ok(l) = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await else { return };
    let Ok(addr) = l.local_addr() else { return };
    let token = {
        let mut b = [0u8; 12];
        let _ = getrandom::getrandom(&mut b);
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    };
    let path = file();
    let _ = std::fs::create_dir_all(path.parent().unwrap_or(std::path::Path::new(".")));
    if std::fs::write(&path, format!("{}:{token}", addr.port())).is_err() {
        return;
    }
    loop {
        let Ok((c, peer)) = l.accept().await else { continue };
        if !peer.ip().is_loopback() {
            continue;
        }
        let token = token.clone();
        tokio::spawn(async move {
            let mut c = BufReader::new(c);
            let mut line = String::new();
            let read = tokio::time::timeout(Duration::from_secs(2), c.read_line(&mut line)).await;
            if !matches!(read, Ok(Ok(n)) if n > 0) {
                return;
            }
            let Some((t, cmds)) = line.trim().split_once(' ') else { return };
            if t != token {
                return;
            }
            for cmd in cmds.split(';').map(str::trim).filter(|c| known(c)) {
                push(cmd);
            }
            let _ = c.get_mut().write_all(b"ok").await;
        });
    }
}

/// Removes the control file (on exit), so the next start does not try a dead port.
pub fn cleanup() {
    let _ = std::fs::remove_file(file());
}
