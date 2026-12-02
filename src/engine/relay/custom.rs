//! Custom relay: any proxy you already have (address + port). The app doesn't ask which kind it is: it tries
//! SOCKS5, SOCKS4, HTTP CONNECT and HTTPS CONNECT side by side, each with a real request through the proxy, and
//! keeps the first that works. That proxy then plays the role of the relay: the local relay port (local.rs) opens
//! every connection through it.

use super::super::opera::tls;
use std::time::{Duration, Instant};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type Conn = Box<dyn Io>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proto {
    Socks5,
    Socks4,
    Http,
    Https,
}

impl Proto {
    pub const ALL: [Proto; 4] = [Proto::Socks5, Proto::Socks4, Proto::Http, Proto::Https];

    pub fn key(self) -> &'static str {
        match self {
            Proto::Socks5 => "socks5",
            Proto::Socks4 => "socks4",
            Proto::Http => "http",
            Proto::Https => "https",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Proto::Socks5 => "SOCKS5",
            Proto::Socks4 => "SOCKS4",
            Proto::Http => "HTTP",
            Proto::Https => "HTTPS",
        }
    }

    pub fn parse(s: &str) -> Option<Proto> {
        Proto::ALL.into_iter().find(|p| p.key() == s)
    }
}

/// Reads up to the blank line one byte at a time (nothing after the headers is consumed).
async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> Result<String, String> {
    let mut head: Vec<u8> = Vec::new();
    let mut b = [0u8; 1];
    loop {
        s.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        head.push(b[0]);
        if head.ends_with(b"\r\n\r\n") {
            return Ok(String::from_utf8_lossy(&head).to_string());
        }
        if head.len() > 8192 {
            return Err("answer too long".into());
        }
    }
}

/// A tunnel to `dst_host:dst_port` through the proxy `host:port` speaking `proto`.
pub async fn dial(proto: Proto, host: &str, port: u16, dst_host: &str, dst_port: u16) -> Result<Conn, String> {
    let work = async {
        let e = |x: std::io::Error| x.to_string();
        let tcp = TcpStream::connect((host, port)).await.map_err(e)?;
        let _ = tcp.set_nodelay(true);
        match proto {
            Proto::Socks5 => {
                let mut s = tcp;
                s.write_all(&[5, 1, 0]).await.map_err(e)?;
                let mut r = [0u8; 2];
                s.read_exact(&mut r).await.map_err(e)?;
                if r != [5, 0] {
                    return Err("not a SOCKS5 proxy without a password".to_string());
                }
                if dst_host.len() > 255 {
                    return Err("host name too long".to_string());
                }
                let mut req = vec![5u8, 1, 0, 3, dst_host.len() as u8];
                req.extend_from_slice(dst_host.as_bytes());
                req.extend_from_slice(&dst_port.to_be_bytes());
                s.write_all(&req).await.map_err(e)?;
                let mut h = [0u8; 4];
                s.read_exact(&mut h).await.map_err(e)?;
                if h[0] != 5 || h[1] != 0 {
                    return Err(format!("SOCKS5 refused (code {})", h[1]));
                }
                let skip = match h[3] {
                    1 => 6,
                    4 => 18,
                    3 => {
                        let mut l = [0u8; 1];
                        s.read_exact(&mut l).await.map_err(e)?;
                        l[0] as usize + 2
                    }
                    _ => return Err("bad SOCKS5 reply".to_string()),
                };
                let mut junk = vec![0u8; skip];
                s.read_exact(&mut junk).await.map_err(e)?;
                Ok(Box::new(s) as Conn)
            }
            Proto::Socks4 => {
                // SOCKS4a: the name goes along (plain SOCKS4 would need the address resolved here)
                let mut s = tcp;
                let mut req = vec![4u8, 1];
                req.extend_from_slice(&dst_port.to_be_bytes());
                req.extend_from_slice(&[0, 0, 0, 1, 0]);
                req.extend_from_slice(dst_host.as_bytes());
                req.push(0);
                s.write_all(&req).await.map_err(e)?;
                let mut r = [0u8; 8];
                s.read_exact(&mut r).await.map_err(e)?;
                if r[1] != 0x5a {
                    return Err(format!("SOCKS4 refused (code {})", r[1]));
                }
                Ok(Box::new(s) as Conn)
            }
            Proto::Http | Proto::Https => {
                let mut s: Conn = if proto == Proto::Https {
                    // self-signed certificates are common on private proxies, so the chain isn't verified here
                    let name = rustls::pki_types::ServerName::try_from("proxy.invalid".to_string()).map_err(|x| x.to_string())?;
                    let t = tokio_rustls::TlsConnector::from(tls::api_config()).connect(name, tcp).await.map_err(|x| format!("TLS: {x}"))?;
                    Box::new(t)
                } else {
                    Box::new(tcp)
                };
                let target = if dst_host.contains(':') { format!("[{dst_host}]:{dst_port}") } else { format!("{dst_host}:{dst_port}") };
                let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\n\r\n");
                s.write_all(req.as_bytes()).await.map_err(e)?;
                let head = read_head(&mut s).await?;
                let code: u16 = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
                if code != 200 {
                    return Err(format!("the proxy answered HTTP {code}"));
                }
                Ok(s)
            }
        }
    };
    timeout(Duration::from_secs(12), work).await.map_err(|_| format!("{} timed out", proto.name()))?
}

/// End to end: a tunnel through the proxy to a plain HTTP 204 page, and an HTTP answer back. Milliseconds.
pub async fn probe(proto: Proto, host: &str, port: u16) -> Result<u64, String> {
    let t = Instant::now();
    let mut s = dial(proto, host, port, "cp.cloudflare.com", 80).await?;
    s.write_all(b"GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n").await.map_err(|e| e.to_string())?;
    let mut b = [0u8; 16];
    let n = timeout(Duration::from_secs(10), s.read(&mut b)).await.map_err(|_| "no answer".to_string())?.map_err(|e| e.to_string())?;
    if b[..n].starts_with(b"HTTP/") {
        Ok((t.elapsed().as_millis() as u64).max(1))
    } else {
        Err("not an HTTP answer".into())
    }
}

/// Tries every protocol side by side; the first one that really carries traffic wins.
pub async fn detect(host: &str, port: u16) -> Result<(Proto, u64), String> {
    let mut set = tokio::task::JoinSet::new();
    for p in Proto::ALL {
        let h = host.to_string();
        set.spawn(async move { (p, probe(p, &h, port).await) });
    }
    let mut errs: Vec<String> = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok((p, res)) = r {
            match res {
                Ok(ms) => {
                    set.abort_all();
                    return Ok((p, ms));
                }
                Err(e) => errs.push(format!("{}: {e}", p.name())),
            }
        }
    }
    Err(format!("{host}:{port} didn't work as SOCKS5, SOCKS4, HTTP or HTTPS proxy ({})", errs.join(" · ")))
}
