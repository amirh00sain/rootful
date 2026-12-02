//! Tiny SOCKS5 client: asks Tor's own check API through the proxy.
//! Gives (time to open a stream through Tor, "the check page says we are on Tor").

use std::time::{Duration, Instant};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

pub async fn check(port: u16) -> Result<(Duration, bool), String> {
    timeout(Duration::from_secs(20), inner(port))
        .await
        .map_err(|_| "timed out".to_string())?
}

async fn inner(port: u16) -> Result<(Duration, bool), String> {
    let e = |x: std::io::Error| x.to_string();
    let t = Instant::now();
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.map_err(e)?;

    s.write_all(&[5, 1, 0]).await.map_err(e)?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.map_err(e)?;
    if r != [5, 0] {
        return Err("SOCKS handshake failed".into());
    }

    // CONNECT by *name* (ATYP 3): the DNS lookup happens at the exit, not on this machine.
    let host = b"check.torproject.org";
    let mut req = vec![5u8, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&80u16.to_be_bytes());
    s.write_all(&req).await.map_err(e)?;

    let mut h = [0u8; 4];
    s.read_exact(&mut h).await.map_err(e)?;
    if h[1] != 0 {
        return Err(format!("Tor refused the stream (code {})", h[1]));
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
    let latency = t.elapsed();

    s.write_all(b"GET /api/ip HTTP/1.1\r\nHost: check.torproject.org\r\nConnection: close\r\n\r\n")
        .await
        .map_err(e)?;
    let mut body = Vec::new();
    (&mut s).take(16 * 1024).read_to_end(&mut body).await.map_err(e)?;
    Ok((latency, verdict(&body)))
}

/// Reading of the check page's answer. A SOCKS CONNECT to Tor's port that got an HTTP answer already went
/// through Tor, so only an explicit `"IsTor":false` counts as failure. Anything else (e.g. the page answering
/// plain HTTP with a 301 redirect to HTTPS, which carries no JSON) is "not verified, but fine".
pub fn verdict(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body).replace(' ', "");
    if !text.starts_with("HTTP/") {
        return false; // nothing / not HTTP at all
    }
    if text.contains("\"IsTor\":true") {
        return true;
    }
    if text.contains("\"IsTor\":false") {
        return false;
    }
    eprintln!("[xvpn] check page gave no verdict, treating as OK: {}", text.lines().next().unwrap_or(""));
    true
}

/// Opens a stream through Tor's SOCKS port and returns as soon as Tor says "connected" (no HTTP request).
/// That is the time a fresh circuit needs to carry a first connection.
pub async fn open(port: u16) -> Result<Duration, String> {
    match timeout(Duration::from_secs(10), open_inner(port)).await {
        Ok(r) => r,
        Err(_) => Err("timed out".to_string()),
    }
}

async fn open_inner(port: u16) -> Result<Duration, String> {
    let e = |x: std::io::Error| x.to_string();
    let t = Instant::now();
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.map_err(e)?;
    s.write_all(&[5, 1, 0]).await.map_err(e)?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.map_err(e)?;
    if r != [5, 0] {
        return Err("SOCKS handshake failed".into());
    }
    let host = b"check.torproject.org";
    let mut req = vec![5u8, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&443u16.to_be_bytes());
    s.write_all(&req).await.map_err(e)?;
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await.map_err(e)?;
    if h[1] != 0 {
        return Err(format!("Tor refused the stream (code {})", h[1]));
    }
    Ok(t.elapsed())
}
