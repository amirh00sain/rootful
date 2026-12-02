//! VeePN upstream: TLS to a VeePN "HTTPS proxy" (normal certificate check, SNI = the server's name) and
//! `CONNECT host:port` with that server's own Basic credentials, plus the local SOCKS5 listener the rest of
//! the app (system proxy, tun2proxy) talks to. Same shape as the Opera engine's proxy.rs.

use super::UA;
use crate::engine::opera::tls;
use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Mutex, RwLock,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{watch, Notify},
    time::timeout,
};
use tokio_rustls::client::TlsStream;

use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct Endpoint {
    /// VeePN region id (`nl`, `us-va`, ...)
    pub region: String,
    /// Name the certificate is verified against (the host name the API gave, or the IP literal)
    pub name: String,
    pub addr: SocketAddr,
    pub user: String,
    pub pass: String,
}

fn basic(user: &str, pass: &str) -> String {
    use base64::Engine as _;
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}")))
}

/// Only transport / credential problems make us try the next server; a proxy that answers "bad gateway" for
/// one destination says nothing about the server itself.
enum DialErr {
    Server(String),
    /// 401 / 403 / 407 / 429: the credentials are stale, ask the renew task for new ones.
    Auth(String),
    Target(String),
}

impl DialErr {
    fn msg(self) -> String {
        match self {
            DialErr::Server(m) | DialErr::Auth(m) | DialErr::Target(m) => m,
        }
    }
}

async fn open_tls(ep: &Endpoint) -> Result<TlsStream<TcpStream>, DialErr> {
    let name = rustls::pki_types::ServerName::try_from(ep.name.clone()).map_err(|e| DialErr::Server(e.to_string()))?;
    tls::connect(ep.addr, tls::std_config(), name, 10).await.map_err(DialErr::Server)
}

async fn connect_via(ep: &Endpoint, host: &str, port: u16) -> Result<(TlsStream<TcpStream>, Vec<u8>), DialErr> {
    let s = open_tls(ep).await?;
    connect_on(s, ep, host, port).await
}

/// `CONNECT` over a TLS stream to the proxy that is already open (fresh, or kept warm in the pool).
async fn connect_on(mut s: TlsStream<TcpStream>, ep: &Endpoint, host: &str, port: u16) -> Result<(TlsStream<TcpStream>, Vec<u8>), DialErr> {
    let target = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let req = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: {}\r\nUser-Agent: {UA}\r\nProxy-Connection: keep-alive\r\n\r\n",
        basic(&ep.user, &ep.pass)
    );
    let ioe = |e: std::io::Error| DialErr::Server(e.to_string());
    s.write_all(req.as_bytes()).await.map_err(ioe)?;
    s.flush().await.map_err(ioe)?;

    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 8192 {
            return Err(DialErr::Server("oversized proxy answer".into()));
        }
        let n = timeout(Duration::from_secs(12), s.read(&mut chunk))
            .await
            .map_err(|_| DialErr::Target("proxy didn't answer the CONNECT".into()))?
            .map_err(ioe)?;
        if n == 0 {
            return Err(DialErr::Server("proxy closed the connection".into()));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_string();
    let code: u16 = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    match code {
        200 => Ok((s, buf[end..].to_vec())),
        401 | 403 | 407 | 429 => Err(DialErr::Auth(format!("proxy refused the credentials ({code})"))),
        c => Err(DialErr::Target(format!("proxy answered {c} for {target}"))),
    }
}

/// Reachability + speed of one server: open a stream to a connectivity-check page through it. The time covers
/// TCP + TLS + CONNECT + the first answer, so it ranks servers by what a real connection costs.
async fn probe(ep: &Endpoint) -> Result<Duration, String> {
    let t = Instant::now();
    for (host, path) in [("cp.cloudflare.com", "/generate_204"), ("connectivitycheck.gstatic.com", "/generate_204")] {
        let attempt = async {
            let (mut s, _) = connect_via(ep, host, 80).await.map_err(DialErr::msg)?;
            s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            let mut b = [0u8; 64];
            let n = s.read(&mut b).await.map_err(|e| e.to_string())?;
            let head = String::from_utf8_lossy(&b[..n]);
            if head.contains(" 204") {
                Ok(())
            } else {
                Err(format!("unexpected answer: {}", head.lines().next().unwrap_or("")))
            }
        };
        match timeout(Duration::from_secs(12), attempt).await {
            Ok(Ok(())) => return Ok(t.elapsed()),
            Ok(Err(_)) | Err(_) => continue,
        }
    }
    Err(format!("{} didn't carry traffic", ep.name))
}

/// All endpoints (every region) tested in parallel; returns the working ones, fastest first.
pub async fn rank(eps: Vec<Endpoint>) -> Vec<(Endpoint, Duration)> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(Endpoint, Result<Duration, String>)>();
    let n = eps.len();
    for ep in eps {
        let tx = tx.clone();
        tokio::spawn(async move {
            let r = probe(&ep).await;
            let _ = tx.send((ep, r));
        });
    }
    drop(tx);
    let mut ok: Vec<(Endpoint, Duration)> = Vec::new();
    let hard = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut cut = hard;
    let mut seen = 0usize;
    // The first good server starts the countdown: the others get a short grace period to join the fail-over list.
    while seen < n {
        match tokio::time::timeout_at(cut, rx.recv()).await {
            Ok(Some((ep, r))) => {
                seen += 1;
                if let Ok(d) = r {
                    ok.push((ep, d));
                    if cut == hard {
                        cut = (tokio::time::Instant::now() + Duration::from_millis(2500)).min(hard);
                    }
                }
            }
            _ => break,
        }
    }
    ok.sort_by_key(|(_, d)| *d);
    ok
}

/// Ordered servers (fastest first) with fail-over. Credentials can be replaced while running.
pub struct Pool {
    eps: RwLock<Vec<Endpoint>>,
    cur: AtomicUsize,
    /// Fired when a server refuses our credentials: the renew task fetches new ones.
    pub auth_failed: Notify,
    /// Warm TLS connections to the current server, waiting for a `CONNECT` (one round trip instead of 3-4).
    idle: Mutex<Vec<(usize, Instant, TlsStream<TcpStream>)>>,
    pending: AtomicUsize,
}

const IDLE_TARGET: usize = 6;
const IDLE_MAX_AGE: Duration = Duration::from_secs(20);

impl Pool {
    pub fn new(eps: Vec<Endpoint>) -> Self {
        Self { eps: RwLock::new(eps), cur: AtomicUsize::new(0), auth_failed: Notify::new(), idle: Mutex::new(Vec::new()), pending: AtomicUsize::new(0) }
    }

    fn snapshot(&self) -> Vec<Endpoint> {
        self.eps.read().map(|e| e.clone()).unwrap_or_default()
    }

    pub fn current(&self) -> Option<Endpoint> {
        let v = self.snapshot();
        if v.is_empty() {
            None
        } else {
            Some(v[self.cur.load(Ordering::Relaxed) % v.len()].clone())
        }
    }

    pub fn ips(&self) -> Vec<IpAddr> {
        self.snapshot().iter().map(|e| e.addr.ip()).collect()
    }

    pub fn regions(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for e in self.snapshot() {
            if !out.contains(&e.region) {
                out.push(e.region);
            }
        }
        out
    }

    /// Makes the fastest server of `region` the current one and drops the warm connections to the old one.
    pub fn select_region(self: &Arc<Self>, region: &str) {
        let Some(i) = self.snapshot().iter().position(|e| e.region == region) else { return };
        self.cur.store(i, Ordering::Relaxed);
        if let Ok(mut g) = self.idle.lock() {
            g.clear();
        }
        self.refill();
    }

    /// New username / password for the servers we already use (matched by name; addresses stay as they are,
    /// because the TUN bypass list was built from them).
    pub fn update_creds(&self, fresh: &[Endpoint]) {
        if let Ok(mut v) = self.eps.write() {
            for e in v.iter_mut() {
                if let Some(f) = fresh.iter().find(|f| f.name == e.name && f.region == e.region) {
                    e.user = f.user.clone();
                    e.pass = f.pass.clone();
                }
            }
        }
    }

    fn take_idle(&self, i: usize) -> Option<TlsStream<TcpStream>> {
        let mut g = self.idle.lock().ok()?;
        g.retain(|(j, t, _)| *j == i && t.elapsed() < IDLE_MAX_AGE);
        g.pop().map(|(_, _, s)| s)
    }

    /// Opens warm TLS connections to the current server in the background, up to `IDLE_TARGET`.
    pub fn refill(self: &Arc<Self>) {
        let eps = self.snapshot();
        if eps.is_empty() {
            return;
        }
        let i = self.cur.load(Ordering::Relaxed) % eps.len();
        let have = self.idle.lock().map(|g| g.len()).unwrap_or(IDLE_TARGET);
        let pend = self.pending.load(Ordering::Relaxed);
        for _ in (have + pend)..IDLE_TARGET {
            self.pending.fetch_add(1, Ordering::Relaxed);
            let p = self.clone();
            let ep = eps[i].clone();
            tokio::spawn(async move {
                if let Ok(s) = open_tls(&ep).await {
                    if let Ok(mut g) = p.idle.lock() {
                        g.push((i, Instant::now(), s));
                    }
                }
                p.pending.fetch_sub(1, Ordering::Relaxed);
            });
        }
    }

    pub async fn dial(self: &Arc<Self>, host: &str, port: u16) -> Result<(TlsStream<TcpStream>, Vec<u8>), String> {
        let eps = self.snapshot();
        if eps.is_empty() {
            return Err("no servers".into());
        }
        let start = self.cur.load(Ordering::Relaxed);
        let mut last = String::from("no servers");
        // A warm connection to the current server first; a dead one (closed while idle) just falls through.
        let cur_i = start % eps.len();
        if let Some(s) = self.take_idle(cur_i) {
            self.refill();
            match connect_on(s, &eps[cur_i], host, port).await {
                Ok(r) => return Ok(r),
                Err(DialErr::Target(m)) => return Err(m),
                Err(DialErr::Auth(m)) => {
                    self.auth_failed.notify_one();
                    last = m;
                }
                Err(DialErr::Server(m)) => last = m,
            }
        } else {
            self.refill();
        }
        for k in 0..eps.len().min(6) {
            let i = (start + k) % eps.len();
            match connect_via(&eps[i], host, port).await {
                Ok(r) => {
                    self.cur.store(i, Ordering::Relaxed);
                    return Ok(r);
                }
                Err(DialErr::Target(m)) => return Err(m),
                Err(DialErr::Auth(m)) => {
                    self.auth_failed.notify_one();
                    last = m;
                }
                Err(DialErr::Server(m)) => last = m,
            }
        }
        Err(last)
    }
}

// ------------------------------------------------------------------------------------------- local SOCKS5

fn reply(code: u8) -> [u8; 10] {
    [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

async fn handle(mut c: TcpStream, pool: Arc<Pool>, bypass_ir: bool) -> std::io::Result<()> {
    let _ = c.set_nodelay(true);
    let hs = Duration::from_secs(10);
    let to = |_| std::io::Error::new(std::io::ErrorKind::TimedOut, "socks handshake timed out");

    let mut h = [0u8; 2];
    timeout(hs, c.read_exact(&mut h)).await.map_err(to)??;
    if h[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; h[1] as usize];
    timeout(hs, c.read_exact(&mut methods)).await.map_err(to)??;
    if !methods.contains(&0) {
        c.write_all(&[5, 0xff]).await?;
        return Ok(());
    }
    c.write_all(&[5, 0]).await?;

    let mut r = [0u8; 4];
    timeout(hs, c.read_exact(&mut r)).await.map_err(to)??;
    if r[0] != 5 || r[1] != 1 {
        // Only CONNECT: the VeePN proxies are TCP-only.
        c.write_all(&reply(0x07)).await?;
        return Ok(());
    }
    let host = match r[3] {
        1 => {
            let mut a = [0u8; 4];
            timeout(hs, c.read_exact(&mut a)).await.map_err(to)??;
            IpAddr::from(a).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            timeout(hs, c.read_exact(&mut a)).await.map_err(to)??;
            IpAddr::from(a).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            timeout(hs, c.read_exact(&mut l)).await.map_err(to)??;
            let mut d = vec![0u8; l[0] as usize];
            timeout(hs, c.read_exact(&mut d)).await.map_err(to)??;
            String::from_utf8_lossy(&d).to_string()
        }
        _ => {
            c.write_all(&reply(0x08)).await?;
            return Ok(());
        }
    };
    let mut p = [0u8; 2];
    timeout(hs, c.read_exact(&mut p)).await.map_err(to)??;
    let port = u16::from_be_bytes(p);

    if bypass_ir && host.to_ascii_lowercase().ends_with(".ir") {
        return match timeout(Duration::from_secs(15), TcpStream::connect((host.as_str(), port))).await {
            Ok(Ok(mut up)) => {
                let _ = up.set_nodelay(true);
                c.write_all(&reply(0)).await?;
                let _ = tokio::io::copy_bidirectional_with_sizes(&mut c, &mut up, 64 * 1024, 64 * 1024).await;
                Ok(())
            }
            _ => c.write_all(&reply(0x04)).await,
        };
    }

    match pool.dial(&host, port).await {
        Ok((mut up, left)) => {
            c.write_all(&reply(0)).await?;
            if !left.is_empty() {
                c.write_all(&left).await?;
            }
            let _ = tokio::io::copy_bidirectional_with_sizes(&mut c, &mut up, 64 * 1024, 64 * 1024).await;
            Ok(())
        }
        Err(_) => c.write_all(&reply(0x05)).await,
    }
}

/// Accept loop. Every connection ends when `stop` fires; `alive` goes false if the loop itself dies.
pub async fn serve(l: TcpListener, pool: Arc<Pool>, bypass_ir: bool, mut stop: watch::Receiver<bool>, alive: Arc<AtomicBool>) {
    loop {
        tokio::select! {
            a = l.accept() => match a {
                Ok((c, _)) => {
                    let pool = pool.clone();
                    let mut st = stop.clone();
                    tokio::spawn(async move {
                        tokio::select! {
                            _ = handle(c, pool, bypass_ir) => {}
                            _ = st.changed() => {}
                        }
                    });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            },
            _ = stop.changed() => break,
        }
    }
    alive.store(false, Ordering::Relaxed);
}
