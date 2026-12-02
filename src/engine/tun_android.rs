//! Android: the VpnService (android/XVpn.kt) only creates the TUN interface. Its file descriptor is
//! handed to tun2proxy here, which forwards TCP to the SOCKS5 listener Tor opened on 127.0.0.1 and
//! answers DNS itself (virtual DNS), so names are resolved by the Tor exit. No system proxy is touched:
//! the proxy only listens.

use clap::Parser;
use std::time::Duration;
use tokio::{task::JoinHandle, time::timeout};
use tun2proxy::{Args, CancellationToken};

pub struct Handle {
    token: CancellationToken,
    job: JoinHandle<std::io::Result<usize>>,
}

/// Must run inside a tokio runtime. `fd` stays owned by the VpnService (`close-fd-on-drop false`).
pub fn start(fd: i32, socks_port: u16) -> Result<Handle, String> {
    let argv: Vec<String> = vec![
        "x-vpn".into(),
        "--proxy".into(),
        format!("socks5://127.0.0.1:{socks_port}"),
        "--dns".into(),
        "virtual".into(),
        "--tun-fd".into(),
        fd.to_string(),
        "--close-fd-on-drop".into(),
        "false".into(),
        "--verbosity".into(),
        "warn".into(),
    ];
    let args = Args::try_parse_from(argv).map_err(|e| e.to_string())?;
    let token = CancellationToken::new();
    let t = token.clone();
    let job = tokio::spawn(async move { tun2proxy::general_run_async(args, tun2proxy::DEFAULT_MTU, false, t).await });
    Ok(Handle { token, job })
}

impl Handle {
    pub async fn stop(self) {
        self.token.cancel();
        let _ = timeout(Duration::from_secs(5), self.job).await;
    }
}
