//! The upstream side (TLS to an Opera proxy + `CONNECT`) and the local SOCKS5 listener that the rest of the
//! app (system proxy, tun2proxy) talks to, exactly like it talks to Tor's SOCKS port.

use super::tls;
use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};
use tokio_rustls::client::TlsStream;

#[derive(Clone, Debug)]
pub struct Endpoint {
    /// Region (EU / AM / AS)
    pub cc: String,
    /// TLS name the certificate is verified against, e.g. `eu5.sec-tunnel.com`
    pub name: String,
    pub addr: SocketAddr,
}

fn basic(user: &str, pass: &str) -> String {
    use base64::Engine as _;
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}")))
}

/// Why a dial failed: only transport / credential problems make us try the next server; a proxy that
/// answers "bad gateway" for one destination says nothing about the server itself.
enum DialErr {
    Server(String),
    Target(String),
}

impl DialErr {
    fn msg(self) -> String {
        match self {
            DialErr::Server(m) | DialErr::Target(m) => m,
        }
    }
}

/// TLS to the proxy, send `CONNECT host:port`, return the stream plus any bytes that followed the headers.
async fn open_tls(ep: &Endpoint) -> Result<TlsStream<TcpStream>, DialErr> {
    let name = rustls::pki_types::ServerName::try_from(ep.name.clone()).map_err(|e| DialErr::Server(e.to_string()))?;
    tls::connect(ep.addr, tls::proxy_config(), name, 10).await.map_err(DialErr::Server)
}

async fn connect_via(ep: &Endpoint, auth: &str, host: &str, port: u16) -> Result<(TlsStream<TcpStream>, Vec<u8>), DialErr> {
    let s = open_tls(ep).await?;
    connect_on(s, auth, host, port).await
}

/// `CONNECT` over a TLS stream to the proxy that is already open (fresh, or kept warm in the pool).
async fn connect_on(mut s: TlsStream<TcpStream>, auth: &str, host: &str, port: u16) -> Result<(TlsStream<TcpStream>, Vec<u8>), DialErr> {
    let target = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: {auth}\r\n\r\n");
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
        407 => Err(DialErr::Server("proxy refused the credentials (407)".into())),
        c => Err(DialErr::Target(format!("proxy answered {c} for {target}"))),
    }
}

/// Reachability + speed of one server: open a stream to a connectivity-check page through it.
async fn probe(ep: &Endpoint, auth: &str) -> Result<Duration, String> {
    let t = Instant::now();
    for (host, path) in [("cp.cloudflare.com", "/generate_204"), ("connectivitycheck.gstatic.com", "/generate_204")] {
        let attempt = async {
            let (mut s, _) = connect_via(ep, auth, host, 80).await.map_err(DialErr::msg)?;
            s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            let mut b = [0u8; 64];
            let n = s.read(&mut b).await.map_err(|e| e.to_string())?;
            let head = String::from_utf8_lossy(&b[..n]);
            if head.starts_with("HTTP/1.1 204") || head.starts_with("HTTP/1.0 204") || head.contains(" 204") {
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

/// All endpoints tested in parallel; returns the working ones, fastest first.
pub async fn rank(eps: Vec<Endpoint>, user: &str, pass: &str) -> Vec<(Endpoint, Duration)> {
    let auth = basic(user, pass);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(Endpoint, Result<Duration, String>)>();
    let n = eps.len();
    for ep in eps {
        let (tx, auth) = (tx.clone(), auth.clone());
        tokio::spawn(async move {
            let r = probe(&ep, &auth).await;
            let _ = tx.send((ep, r));
        });
    }
    drop(tx);
    let mut ok: Vec<(Endpoint, Duration)> = Vec::new();
    let hard = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut cut = hard;
    let mut seen = 0usize;
    // The first good server is enough to start: others get a short grace period to join the fail-over list.
    while seen < n {
        match tokio::time::timeout_at(cut, rx.recv()).await {
            Ok(Some((ep, r))) => {
                seen += 1;
                if let Ok(d) = r {
                    ok.push((ep, d));
                    if cut == hard {
                        cut = (tokio::time::Instant::now() + Duration::from_millis(2000)).min(hard);
                    }
                }
            }
            _ => break,
        }
    }
    ok.sort_by_key(|(_, d)| *d);
    ok
}

/// Ordered servers with fail-over, and the proxy credentials (replaced every few hours).
pub struct Pool {
    eps: Vec<Endpoint>,
    cur: AtomicUsize,
    auth: RwLock<String>,
    /// TLS connections to the current server that are already open and wait for a `CONNECT`: a new stream then
    /// costs one round trip instead of TCP + TLS + CONNECT (3-4 round trips to a far server, per stream).
    idle: Mutex<Vec<(usize, Instant, TlsStream<TcpStream>)>>,
    pending: AtomicUsize,
}

/// How many warm connections are kept, and how long one may wait before the server probably dropped it.
const IDLE_TARGET: usize = 6;
const IDLE_MAX_AGE: Duration = Duration::from_secs(20);

impl Pool {
    pub fn new(eps: Vec<Endpoint>, user: &str, pass: &str) -> Self {
        Self { eps, cur: AtomicUsize::new(0), auth: RwLock::new(basic(user, pass)), idle: Mutex::new(Vec::new()), pending: AtomicUsize::new(0) }
    }

    pub fn set_creds(&self, user: &str, pass: &str) {
        if let Ok(mut a) = self.auth.write() {
            *a = basic(user, pass);
        }
    }

    pub fn current(&self) -> &Endpoint {
        &self.eps[self.cur.load(Ordering::Relaxed) % self.eps.len()]
    }

    pub fn regions(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for e in &self.eps {
            if !out.contains(&e.cc) {
                out.push(e.cc.clone());
            }
        }
        out
    }

    /// Makes the fastest server of region `cc` the current one and drops the warm connections to the old one.
    pub fn select_cc(self: &Arc<Self>, cc: &str) {
        let Some(i) = self.eps.iter().position(|e| e.cc == cc) else { return };
        self.cur.store(i, Ordering::Relaxed);
        if let Ok(mut g) = self.idle.lock() {
            g.clear();
        }
        self.refill();
    }

    pub fn ips(&self) -> Vec<IpAddr> {
        self.eps.iter().map(|e| e.addr.ip()).collect()
    }

    fn take_idle(&self, i: usize) -> Option<TlsStream<TcpStream>> {
        let mut g = self.idle.lock().ok()?;
        g.retain(|(j, t, _)| *j == i && t.elapsed() < IDLE_MAX_AGE);
        g.pop().map(|(_, _, s)| s)
    }

    /// Opens warm TLS connections to the current server in the background, up to `IDLE_TARGET`.
    pub fn refill(self: &Arc<Self>) {
        let i = self.cur.load(Ordering::Relaxed) % self.eps.len();
        let have = self.idle.lock().map(|g| g.len()).unwrap_or(IDLE_TARGET);
        let pend = self.pending.load(Ordering::Relaxed);
        for _ in (have + pend)..IDLE_TARGET {
            self.pending.fetch_add(1, Ordering::Relaxed);
            let p = self.clone();
            tokio::spawn(async move {
                if let Ok(s) = open_tls(&p.eps[i]).await {
                    if let Ok(mut g) = p.idle.lock() {
                        g.push((i, Instant::now(), s));
                    }
                }
                p.pending.fetch_sub(1, Ordering::Relaxed);
            });
        }
    }

    pub async fn dial(self: &Arc<Self>, host: &str, port: u16) -> Result<(TlsStream<TcpStream>, Vec<u8>), String> {
        let auth = self.auth.read().map(|a| a.clone()).unwrap_or_default();
        let start = self.cur.load(Ordering::Relaxed);
        let mut last = String::from("no servers");
        // A warm connection to the current server first; a dead one (closed while idle) just falls through.
        if let Some(s) = self.take_idle(start % self.eps.len()) {
            self.refill();
            match connect_on(s, &auth, host, port).await {
                Ok(r) => return Ok(r),
                Err(DialErr::Target(m)) => return Err(m),
                Err(DialErr::Server(m)) => last = m,
            }
        } else {
            self.refill();
        }
        for k in 0..self.eps.len() {
            let i = (start + k) % self.eps.len();
            match connect_via(&self.eps[i], &auth, host, port).await {
                Ok(r) => {
                    self.cur.store(i, Ordering::Relaxed);
                    return Ok(r);
                }
                Err(DialErr::Target(m)) => return Err(m),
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
        // Only CONNECT: Opera's proxies are TCP-only, like Tor.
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
