//! The local end of the relay chain: a SOCKS5 listener on 127.0.0.1. Every engine (Tor's `Socks5Proxy`, Opera,
//! VeePN, Firefox, Aether, Psiphon, the update-free parts of the app itself) dials out through it; each
//! connection becomes one WebSocket to the deployed relay, which opens the TCP connection from its own network.
//!
//! A couple of WebSockets are kept open and idle ("warm"), so a new connection doesn't pay for DNS + TCP + TLS +
//! upgrade (several round trips) before its first byte.

use super::{
    custom::{self, Proto},
    ws::{self, Msg, Stream},
};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

const WARM: usize = 2;
const WARM_MAX_AGE: Duration = Duration::from_secs(40);

pub struct Pool {
    pub domain: String,
    pub id: String,
    ready: Mutex<Vec<(Instant, Stream)>>,
    filling: AtomicBool,
    closed: AtomicBool,
}

impl Pool {
    pub fn new(domain: String, id: String) -> Pool {
        Pool { domain, id, ready: Mutex::new(Vec::new()), filling: AtomicBool::new(false), closed: AtomicBool::new(false) }
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        if let Ok(mut g) = self.ready.lock() {
            g.clear();
        }
    }

    /// Tops the idle connections up in the background.
    pub fn refill(self: &Arc<Self>) {
        if self.closed.load(Ordering::Relaxed) || self.filling.swap(true, Ordering::SeqCst) {
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                if me.closed.load(Ordering::Relaxed) {
                    break;
                }
                let have = me.ready.lock().map(|g| g.len()).unwrap_or(WARM);
                if have >= WARM {
                    break;
                }
                match ws::open(&me.domain, &me.id).await {
                    Ok(s) => {
                        if let Ok(mut g) = me.ready.lock() {
                            g.push((Instant::now(), s));
                        }
                    }
                    Err(_) => break,
                }
            }
            me.filling.store(false, Ordering::SeqCst);
        });
    }

    /// A ready WebSocket: an idle one if it is young enough (`fresh = false`), else a new one.
    pub async fn take(self: &Arc<Self>, fresh: bool) -> Result<Stream, String> {
        let mut got: Option<Stream> = None;
        if !fresh {
            if let Ok(mut g) = self.ready.lock() {
                while let Some((t, s)) = g.pop() {
                    if t.elapsed() < WARM_MAX_AGE {
                        got = Some(s);
                        break;
                    }
                }
            }
        }
        self.refill();
        match got {
            Some(s) => Ok(s),
            None => ws::open(&self.domain, &self.id).await,
        }
    }
}

/// Where the connections go: the deployed relay (WebSocket) or a custom proxy of the user's.
#[derive(Clone)]
pub enum Backend {
    Ws(Arc<Pool>),
    Proxy { proto: Proto, host: String, port: u16 },
}

pub async fn serve(l: TcpListener, backend: Backend) {
    if let Backend::Ws(p) = &backend {
        p.refill();
    }
    loop {
        match l.accept().await {
            Ok((c, _)) => {
                let b = backend.clone();
                tokio::spawn(async move {
                    let _ = match b {
                        Backend::Ws(p) => handle(c, p).await,
                        Backend::Proxy { proto, host, port } => handle_proxy(c, proto, host, port).await,
                    };
                });
            }
            Err(_) => sleep(Duration::from_millis(100)).await,
        }
    }
}

/// SOCKS5 reply with a zero address.
fn reply(code: u8) -> [u8; 10] {
    [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

/// Greeting + request. Only CONNECT, no authentication (the port is loopback only).
async fn negotiate(c: &mut TcpStream) -> Result<(String, u16), String> {
    let io = |e: std::io::Error| e.to_string();
    let mut h = [0u8; 2];
    c.read_exact(&mut h).await.map_err(io)?;
    if h[0] != 5 {
        return Err("not SOCKS5".into());
    }
    let mut methods = vec![0u8; h[1] as usize];
    c.read_exact(&mut methods).await.map_err(io)?;
    c.write_all(&[5, 0]).await.map_err(io)?;

    let mut r = [0u8; 4];
    c.read_exact(&mut r).await.map_err(io)?;
    if r[0] != 5 {
        return Err("bad request".into());
    }
    let host = match r[3] {
        1 => {
            let mut a = [0u8; 4];
            c.read_exact(&mut a).await.map_err(io)?;
            Ipv4Addr::from(a).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            c.read_exact(&mut a).await.map_err(io)?;
            Ipv6Addr::from(a).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            c.read_exact(&mut l).await.map_err(io)?;
            let mut d = vec![0u8; l[0] as usize];
            c.read_exact(&mut d).await.map_err(io)?;
            String::from_utf8_lossy(&d).to_string()
        }
        _ => {
            let _ = c.write_all(&reply(8)).await;
            return Err("unsupported address type".into());
        }
    };
    let mut p = [0u8; 2];
    c.read_exact(&mut p).await.map_err(io)?;
    if r[1] != 1 {
        let _ = c.write_all(&reply(7)).await; // command not supported (BIND / UDP ASSOCIATE)
        return Err("only CONNECT is supported".into());
    }
    Ok((host, u16::from_be_bytes(p)))
}

async fn handle(mut c: TcpStream, pool: Arc<Pool>) -> Result<(), String> {
    let _ = c.set_nodelay(true);
    let (host, port) = timeout(Duration::from_secs(15), negotiate(&mut c)).await.map_err(|_| "SOCKS handshake timed out".to_string())??;
    let payload = ws::open_payload(&host, port)?;

    let mut stream: Option<Stream> = None;
    let mut refused = false;
    for attempt in 0..2 {
        // a warm connection may have gone stale: the second try always opens a new one
        let mut s = match pool.take(attempt > 0).await {
            Ok(s) => s,
            Err(_) => continue,
        };
        if s.write_all(&ws::encode(2, &payload)).await.is_err() {
            continue;
        }
        match timeout(Duration::from_secs(15), ws::read_msg(&mut s)).await {
            Ok(Ok(Msg::Data(d))) if d.as_slice() == [0u8] => {
                stream = Some(s);
                break;
            }
            Ok(Ok(Msg::Data(_))) => {
                refused = true; // the relay answered: the *target* didn't connect, retrying won't help
                break;
            }
            _ => {}
        }
    }
    let Some(s) = stream else {
        let _ = c.write_all(&reply(if refused { 5 } else { 4 })).await;
        return Err("relay connect failed".into());
    };
    c.write_all(&reply(0)).await.map_err(|e| e.to_string())?;
    ws::bridge(c, s).await;
    Ok(())
}

/// Custom proxy: open the tunnel through it, then copy bytes both ways.
async fn handle_proxy(mut c: TcpStream, proto: Proto, host: String, port: u16) -> Result<(), String> {
    let _ = c.set_nodelay(true);
    let (dst, dport) = timeout(Duration::from_secs(15), negotiate(&mut c)).await.map_err(|_| "SOCKS handshake timed out".to_string())??;
    let mut up = match custom::dial(proto, &host, port, &dst, dport).await {
        Ok(u) => u,
        Err(e) => {
            let _ = c.write_all(&reply(5)).await;
            return Err(e);
        }
    };
    c.write_all(&reply(0)).await.map_err(|e| e.to_string())?;
    let _ = tokio::io::copy_bidirectional(&mut c, &mut *up).await;
    Ok(())
}
