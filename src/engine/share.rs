//! Local proxy gateway: an HTTP proxy and a SOCKS5 relay in front of the engine's SOCKS5 port.
//!
//! * The system proxy points at the HTTP port (Windows/GNOME/KDE all handle `127.0.0.1:port` best).
//! * "Share on LAN" re-binds both listeners on 0.0.0.0, so other devices can use them (Tor's own SocksPort only
//!   ever listens on loopback, and the Opera engine's port is private too).
//! * Everything is forwarded to 127.0.0.1:<engine port>, so it works the same for Tor and Opera.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Mutex,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::{sleep, timeout},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Info {
    pub http: u16,
    pub socks: u16,
    pub lan: bool,
    pub lan_ip: Option<String>,
}

struct Gateway {
    engine: u16,
    http: u16,
    socks: u16,
    lan: bool,
    tasks: Vec<JoinHandle<()>>,
}

static GW: tokio::sync::Mutex<Option<Gateway>> = tokio::sync::Mutex::const_new(None);
static INFO: Mutex<Option<Info>> = Mutex::new(None);

const PREF_HTTP: u16 = 10809;
const PREF_SOCKS: u16 = 10808;

/// Sync snapshot for the UI (`None` while not connected).
pub fn info() -> Option<Info> {
    INFO.lock().ok().and_then(|g| g.clone())
}

fn publish(g: Option<&Gateway>) {
    if let Ok(mut i) = INFO.lock() {
        *i = g.map(|g| Info { http: g.http, socks: g.socks, lan: g.lan, lan_ip: if g.lan { lan_ip() } else { None } });
    }
}

async fn bind(lan: bool, preferred: u16, retries: u32) -> Result<TcpListener, String> {
    let ip = if lan { Ipv4Addr::UNSPECIFIED } else { Ipv4Addr::LOCALHOST };
    if preferred != 0 {
        for _ in 0..retries.max(1) {
            if let Ok(l) = TcpListener::bind((ip, preferred)).await {
                return Ok(l);
            }
            sleep(Duration::from_millis(100)).await;
        }
    }
    TcpListener::bind((ip, 0)).await.map_err(|e| format!("Can't open a local proxy port ({e})"))
}

async fn listeners(engine: u16, lan: bool, http: u16, socks: u16, retries: u32) -> Result<(u16, u16, Vec<JoinHandle<()>>), String> {
    let hl = bind(lan, http, retries).await?;
    let sl = bind(lan, socks, retries).await?;
    let hp = hl.local_addr().map_err(|e| e.to_string())?.port();
    let sp = sl.local_addr().map_err(|e| e.to_string())?.port();
    let t1 = tokio::spawn(async move {
        loop {
            match hl.accept().await {
                Ok((c, _)) => {
                    tokio::spawn(async move {
                        let _ = http_conn(c, engine).await;
                    });
                }
                Err(_) => sleep(Duration::from_millis(100)).await,
            }
        }
    });
    let t2 = tokio::spawn(async move {
        loop {
            match sl.accept().await {
                Ok((mut c, _)) => {
                    tokio::spawn(async move {
                        let _ = c.set_nodelay(true);
                        if let Ok(Ok(mut up)) = timeout(Duration::from_secs(10), TcpStream::connect(("127.0.0.1", engine))).await {
                            let _ = tokio::io::copy_bidirectional_with_sizes(&mut c, &mut up, 64 * 1024, 64 * 1024).await;
                        }
                    });
                }
                Err(_) => sleep(Duration::from_millis(100)).await,
            }
        }
    });
    Ok((hp, sp, vec![t1, t2]))
}

/// Starts (or restarts) the gateway in front of the engine's SOCKS port.
pub async fn start(engine: u16, lan: bool) -> Result<Info, String> {
    stop().await;
    let (http, socks, tasks) = listeners(engine, lan, PREF_HTTP, PREF_SOCKS, 1).await?;
    let g = Gateway { engine, http, socks, lan, tasks };
    publish(Some(&g));
    *GW.lock().await = Some(g);
    info().ok_or_else(|| "gateway state lost".to_string())
}

pub async fn stop() {
    let g = GW.lock().await.take();
    if let Some(g) = g {
        for t in &g.tasks {
            t.abort();
        }
    }
    publish(None);
}

/// Switches between loopback-only and all-interfaces, keeping the same ports.
pub async fn set_lan(lan: bool) -> Result<Info, String> {
    let mut slot = GW.lock().await;
    let Some(g) = slot.as_mut() else { return Err("Not connected".into()) };
    if g.lan == lan {
        publish(Some(g));
        return info().ok_or_else(|| "gateway state lost".to_string());
    }
    for t in &g.tasks {
        t.abort();
    }
    g.tasks.clear();
    sleep(Duration::from_millis(150)).await; // let the aborted accept loops drop their sockets
    let (http, socks, tasks) = listeners(g.engine, lan, g.http, g.socks, 20).await?;
    g.http = http;
    g.socks = socks;
    g.lan = lan;
    g.tasks = tasks;
    publish(Some(g));
    info().ok_or_else(|| "gateway state lost".to_string())
}

/// Address other devices on the LAN should use. Skips loopback, virtual / tunnel adapters.
pub fn lan_ip() -> Option<String> {
    #[cfg(not(target_os = "android"))]
    {
        let mut c: Vec<Ipv4Addr> = if_addrs::get_if_addrs()
            .ok()?
            .into_iter()
            .filter(|i| !i.is_loopback())
            .filter(|i| {
                let n = i.name.to_lowercase();
                !["xvpn", "wintun", "tun", "tap", "vethernet", "vmware", "virtualbox", "vbox", "docker", "br-", "veth", "wsl", "loopback"].iter().any(|b| n.contains(b))
            })
            .filter_map(|i| match i.ip() {
                IpAddr::V4(v) if v.is_private() && v != Ipv4Addr::new(10, 0, 0, 33) => Some(v),
                _ => None,
            })
            .collect();
        c.sort_by_key(|v| if v.octets()[0] == 192 { 0 } else { 1 });
        return c.first().map(|v| v.to_string());
    }
    #[cfg(target_os = "android")]
    {
        // The app is excluded from its own VPN, so this picks the real Wi-Fi address.
        let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
        s.connect("192.168.255.254:9").ok()?;
        match s.local_addr().ok()?.ip() {
            IpAddr::V4(v) if !v.is_loopback() && !v.is_unspecified() => Some(v.to_string()),
            _ => None,
        }
    }
}

// ------------------------------------------------------------------------------------------- HTTP proxy

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

fn split_host_port(s: &str, default: u16) -> Option<(String, u16)> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (h, tail) = rest.split_once(']')?;
        let p = tail.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(default);
        return Some((h.to_string(), p));
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Some((h.to_string(), p.parse().ok()?)),
        _ => Some((s.to_string(), default)),
    }
}

/// SOCKS5 CONNECT to the engine, by name (the exit / Opera server resolves it) or by IP.
async fn engine_connect(engine: u16, host: &str, port: u16) -> Result<TcpStream, String> {
    let work = async {
        let e = |x: std::io::Error| x.to_string();
        let mut s = TcpStream::connect(("127.0.0.1", engine)).await.map_err(e)?;
        let _ = s.set_nodelay(true);
        s.write_all(&[5, 1, 0]).await.map_err(e)?;
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await.map_err(e)?;
        if r != [5, 0] {
            return Err("SOCKS handshake failed".to_string());
        }
        let mut req = vec![5u8, 1, 0];
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(v)) => {
                req.push(1);
                req.extend_from_slice(&v.octets());
            }
            Ok(IpAddr::V6(v)) => {
                req.push(4);
                req.extend_from_slice(&v.octets());
            }
            Err(_) => {
                if host.len() > 255 {
                    return Err("host name too long".into());
                }
                req.push(3);
                req.push(host.len() as u8);
                req.extend_from_slice(host.as_bytes());
            }
        }
        req.extend_from_slice(&port.to_be_bytes());
        s.write_all(&req).await.map_err(e)?;
        let mut h = [0u8; 4];
        s.read_exact(&mut h).await.map_err(e)?;
        if h[1] != 0 {
            return Err(format!("refused (code {})", h[1]));
        }
        let skip = match h[3] {
            1 => 6,
            4 => 18,
            3 => {
                let mut l = [0u8; 1];
                s.read_exact(&mut l).await.map_err(e)?;
                l[0] as usize + 2
            }
            _ => return Err("bad SOCKS reply".into()),
        };
        let mut junk = vec![0u8; skip];
        s.read_exact(&mut junk).await.map_err(e)?;
        Ok(s)
    };
    timeout(Duration::from_secs(40), work).await.map_err(|_| "timed out".to_string())?
}

const BAD_GATEWAY: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

async fn http_conn(mut c: TcpStream, engine: u16) -> std::io::Result<()> {
    let _ = c.set_nodelay(true);
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let end = loop {
        if let Some(p) = find(&buf, b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 64 * 1024 {
            return Ok(());
        }
        let n = match timeout(Duration::from_secs(30), c.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            _ => return Ok(()),
        };
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_string();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut p = first.split_whitespace();
    let (Some(method), Some(target), Some(ver)) = (p.next(), p.next(), p.next()) else {
        return c.write_all(BAD_REQUEST).await;
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((h, port)) = split_host_port(target, 443) else { return c.write_all(BAD_REQUEST).await };
        match engine_connect(engine, &h, port).await {
            Ok(mut up) => {
                c.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
                if buf.len() > end {
                    up.write_all(&buf[end..]).await?; // bytes the client sent right behind the CONNECT
                }
                let _ = tokio::io::copy_bidirectional_with_sizes(&mut c, &mut up, 64 * 1024, 64 * 1024).await;
                Ok(())
            }
            Err(_) => c.write_all(BAD_GATEWAY).await,
        }
    } else {
        // Plain HTTP: `GET http://host/path HTTP/1.1` -> origin-form request, one request per connection.
        let Some(rest) = target.strip_prefix("http://").or_else(|| target.strip_prefix("HTTP://")) else {
            return c.write_all(BAD_REQUEST).await;
        };
        let (auth, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let Some((h, port)) = split_host_port(auth, 80) else { return c.write_all(BAD_REQUEST).await };
        let mut up = match engine_connect(engine, &h, port).await {
            Ok(u) => u,
            Err(_) => return c.write_all(BAD_GATEWAY).await,
        };
        let mut out = format!("{method} {path} {ver}\r\n");
        for l in lines.filter(|l| !l.is_empty()) {
            let name = l.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
            if matches!(name.as_str(), "proxy-connection" | "proxy-authorization" | "connection" | "keep-alive") {
                continue;
            }
            out.push_str(l);
            out.push_str("\r\n");
        }
        out.push_str("Connection: close\r\n\r\n");
        up.write_all(out.as_bytes()).await?;
        if buf.len() > end {
            up.write_all(&buf[end..]).await?;
        }
        let _ = tokio::io::copy_bidirectional_with_sizes(&mut c, &mut up, 64 * 1024, 64 * 1024).await;
        Ok(())
    }
}
