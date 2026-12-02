//! Traffic meter: a loopback relay between everything that uses the engine (system proxy gateway, TUN,
//! Android tun2proxy) and the engine's own SOCKS5 port. It copies bytes both ways and counts them, so the
//! Home screen can show live upload / download speed in every mode.
//!
//! Upload = bytes going from the apps to the engine, download = bytes coming back.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        tcp::{OwnedReadHalf, OwnedWriteHalf},
        TcpListener, TcpStream,
    },
    task::JoinHandle,
    time::{sleep, timeout},
};

static UP: AtomicU64 = AtomicU64::new(0);
static DOWN: AtomicU64 = AtomicU64::new(0);
static TASK: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);

/// Total bytes `(uploaded, downloaded)` since the meter was started.
pub fn totals() -> (u64, u64) {
    (UP.load(Relaxed), DOWN.load(Relaxed))
}

pub fn stop() {
    if let Ok(mut g) = TASK.lock() {
        if let Some(t) = g.take() {
            t.abort();
        }
    }
}

/// Opens the meter in front of `engine` (its SOCKS5 port) and returns the meter's own port. Must run in a tokio runtime.
pub async fn start(engine: u16) -> Result<u16, String> {
    stop();
    UP.store(0, Relaxed);
    DOWN.store(0, Relaxed);
    let l = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| format!("Can't open the traffic meter port ({e})"))?;
    let port = l.local_addr().map_err(|e| e.to_string())?.port();
    let t = tokio::spawn(async move {
        loop {
            match l.accept().await {
                Ok((c, _)) => {
                    tokio::spawn(relay(c, engine));
                }
                Err(_) => sleep(Duration::from_millis(100)).await,
            }
        }
    });
    if let Ok(mut g) = TASK.lock() {
        *g = Some(t);
    }
    Ok(port)
}

async fn relay(c: TcpStream, engine: u16) {
    let _ = c.set_nodelay(true);
    let Ok(Ok(u)) = timeout(Duration::from_secs(10), TcpStream::connect(("127.0.0.1", engine))).await else {
        return;
    };
    let _ = u.set_nodelay(true);
    let (cr, cw) = c.into_split();
    let (ur, uw) = u.into_split();
    tokio::join!(pump(cr, uw, &UP), pump(ur, cw, &DOWN));
}

async fn pump(mut r: OwnedReadHalf, mut w: OwnedWriteHalf, ctr: &'static AtomicU64) {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if w.write_all(&buf[..n]).await.is_err() {
            break;
        }
        ctr.fetch_add(n as u64, Relaxed);
    }
    let _ = w.shutdown().await;
}
