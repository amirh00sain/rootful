//! A minimal WebSocket client (RFC 6455) over rustls, plus the relay's wire format.
//! Hand-written on purpose: the app already ships rustls, sha1 and base64, and this keeps Android and the
//! lockfile untouched.
//!
//! Wire format (see server/node.js):
//!   client -> [1, hostLen, host.., port(2)]  open a TCP connection   => server -> [0] ok | [1] failed
//!   client -> [2]                            ping                    => server -> [2]
//!   after [0]: every binary message is raw bytes in both directions.

use super::net;
use base64::Engine as _;
use sha1::{Digest, Sha1};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::Mutex,
    time::{sleep, timeout},
};
use tokio_rustls::client::TlsStream;

pub type Stream = TlsStream<TcpStream>;

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn rand<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    if getrandom::getrandom(&mut b).is_err() {
        // never expected; a clock-based fallback is still fine for a masking key
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(1);
        for (i, x) in b.iter_mut().enumerate() {
            *x = (t >> ((i % 16) * 8)) as u8 ^ (i as u8).wrapping_mul(31);
        }
    }
    b
}

/// Opens `wss://domain/<id>` (directly, never through the relay chain) and finishes the upgrade.
pub async fn open(domain: &str, id: &str) -> Result<Stream, String> {
    let mut s = net::tls_named(None, domain, 443, 12).await?;
    let key = base64::engine::general_purpose::STANDARD.encode(rand::<16>());
    let req = format!(
        "GET /{id} HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36\r\n\
         Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    let e = |x: std::io::Error| x.to_string();
    s.write_all(req.as_bytes()).await.map_err(e)?;
    s.flush().await.map_err(e)?;

    // one byte at a time up to the blank line: nothing after the headers is consumed
    let mut head: Vec<u8> = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    timeout(Duration::from_secs(12), async {
        loop {
            s.read_exact(&mut b).await.map_err(|x| x.to_string())?;
            head.push(b[0]);
            if head.ends_with(b"\r\n\r\n") {
                return Ok::<(), String>(());
            }
            if head.len() > 8192 {
                return Err("the relay's answer is too long".to_string());
            }
        }
    })
    .await
    .map_err(|_| "the relay didn't answer the upgrade".to_string())??;

    let text = String::from_utf8_lossy(&head).to_string();
    let first = text.lines().next().unwrap_or("");
    let code: u16 = first.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    if code != 101 {
        return Err(match code {
            404 => "the relay refused this device (wrong id, or nothing is deployed there)".to_string(),
            0 => "not a WebSocket server".to_string(),
            c => format!("the relay answered HTTP {c}"),
        });
    }
    let want = base64::engine::general_purpose::STANDARD.encode(Sha1::digest(format!("{key}{GUID}").as_bytes()).as_slice());
    let ok = text
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("sec-websocket-accept:") && l.split_once(':').map_or(false, |(_, v)| v.trim() == want));
    if !ok {
        return Err("the relay's WebSocket answer is wrong".to_string());
    }
    Ok(s)
}

/// One client frame (masked, as the RFC demands).
pub fn encode(op: u8, p: &[u8]) -> Vec<u8> {
    let n = p.len();
    let mut out = Vec::with_capacity(n + 14);
    out.push(0x80 | op);
    if n < 126 {
        out.push(0x80 | n as u8);
    } else if n < 65536 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(n as u64).to_be_bytes());
    }
    let m = rand::<4>();
    out.extend_from_slice(&m);
    out.extend(p.iter().enumerate().map(|(i, b)| b ^ m[i & 3]));
    out
}

pub enum Msg {
    Data(Vec<u8>),
    Ping(Vec<u8>),
    Pong,
    Close,
}

/// The next message (fragments are joined). Not cancel-safe: only call it from a task that owns the reader.
pub async fn read_msg<R: AsyncRead + Unpin>(r: &mut R) -> Result<Msg, String> {
    let io = |e: std::io::Error| e.to_string();
    let mut data: Vec<u8> = Vec::new();
    loop {
        let mut h = [0u8; 2];
        r.read_exact(&mut h).await.map_err(io)?;
        let fin = h[0] & 0x80 != 0;
        let op = h[0] & 15;
        let masked = h[1] & 0x80 != 0;
        let mut len = (h[1] & 0x7f) as u64;
        if len == 126 {
            let mut b = [0u8; 2];
            r.read_exact(&mut b).await.map_err(io)?;
            len = u16::from_be_bytes(b) as u64;
        } else if len == 127 {
            let mut b = [0u8; 8];
            r.read_exact(&mut b).await.map_err(io)?;
            len = u64::from_be_bytes(b);
        }
        if len > 16 * 1024 * 1024 {
            return Err("frame too large".into());
        }
        let mut mk = [0u8; 4];
        if masked {
            r.read_exact(&mut mk).await.map_err(io)?;
        }
        let mut p = vec![0u8; len as usize];
        r.read_exact(&mut p).await.map_err(io)?;
        if masked {
            for (i, b) in p.iter_mut().enumerate() {
                *b ^= mk[i & 3];
            }
        }
        match op {
            8 => return Ok(Msg::Close),
            9 => return Ok(Msg::Ping(p)),
            10 => return Ok(Msg::Pong),
            0 | 1 | 2 => {
                data.extend_from_slice(&p);
                if fin {
                    return Ok(Msg::Data(data));
                }
            }
            _ => {}
        }
    }
}

/// Payload of the "open a TCP connection" message.
pub fn open_payload(host: &str, port: u16) -> Result<Vec<u8>, String> {
    if host.is_empty() || host.len() > 255 {
        return Err("bad host name".into());
    }
    let mut p = vec![1u8, host.len() as u8];
    p.extend_from_slice(host.as_bytes());
    p.extend_from_slice(&port.to_be_bytes());
    Ok(p)
}

/// Round trip to the relay (opens a fresh WebSocket, asks `[2]`, waits for `[2]`). Milliseconds of the question
/// and answer alone, without the TLS set-up.
pub async fn ping(domain: &str, id: &str) -> Result<u64, String> {
    let mut s = open(domain, id).await?;
    let t = Instant::now();
    s.write_all(&encode(2, &[2])).await.map_err(|e| e.to_string())?;
    match timeout(Duration::from_secs(10), read_msg(&mut s)).await {
        Ok(Ok(Msg::Data(d))) if d.as_slice() == [2u8] => {
            let ms = t.elapsed().as_millis() as u64;
            let _ = s.write_all(&encode(8, &[])).await;
            Ok(ms.max(1))
        }
        Ok(Ok(_)) => Err("unexpected answer".into()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("no answer".into()),
    }
}

/// Both directions of one proxied connection: `local` (an engine's connection) <-> the relay's WebSocket.
/// A WebSocket ping every 25 s keeps platform proxies from calling the connection idle.
pub async fn bridge(local: TcpStream, ws: Stream) {
    let (rd, wr) = tokio::io::split(ws);
    let wr = Arc::new(Mutex::new(wr));
    let (mut lr, mut lw) = local.into_split();

    let wr_up = wr.clone();
    let up = async move {
        let mut buf = vec![0u8; 32 * 1024];
        let mut tick = tokio::time::interval(Duration::from_secs(25));
        tick.tick().await;
        loop {
            tokio::select! {
                n = lr.read(&mut buf) => match n {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let f = encode(2, &buf[..n]);
                        if wr_up.lock().await.write_all(&f).await.is_err() {
                            return false;
                        }
                    }
                },
                _ = tick.tick() => {
                    if wr_up.lock().await.write_all(&encode(9, &[])).await.is_err() {
                        return false;
                    }
                }
            }
        }
        true
    };
    let down = async move {
        let mut rd = rd;
        loop {
            match read_msg(&mut rd).await {
                Ok(Msg::Data(d)) => {
                    if lw.write_all(&d).await.is_err() {
                        break;
                    }
                }
                Ok(Msg::Ping(p)) => {
                    let _ = wr.lock().await.write_all(&encode(10, &p)).await;
                }
                Ok(Msg::Pong) => {}
                Ok(Msg::Close) | Err(_) => break,
            }
        }
        let _ = lw.shutdown().await;
    };
    // The local side finished writing: the relay has no half-close, so give the answer a little time to arrive.
    let up_then_grace = async move {
        if up.await {
            sleep(Duration::from_secs(8)).await;
        }
    };
    tokio::pin!(down);
    tokio::pin!(up_then_grace);
    tokio::select! {
        _ = &mut down => {}
        _ = &mut up_then_grace => {}
    }
}
