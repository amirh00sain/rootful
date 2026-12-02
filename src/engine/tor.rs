//! Running `tor` as a child process: finding binaries, torrc, bootstrap progress, ControlPort.

use super::bridges::Bridge;
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::OnceLock,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    process::{Child, Command},
    sync::watch,
    time::timeout,
};

/// Speed-oriented client options. Padding only wastes bandwidth, more pending circuits lets a busy TUN open
/// many connections at once, and a lower "paths needed" threshold starts using circuits sooner after bootstrap.
/// They are added only if this tor binary accepts them (`--verify-config`, checked once): a rejected option
/// would otherwise stop tor from starting at all.
const FAST_OPTS: &str = "ConnectionPadding 0\nCircuitPadding 0\nMaxClientCircuitsPending 128\nPathsNeededToBuildCircuits 0.25\n";
static FAST: OnceLock<bool> = OnceLock::new();

/// Idle-power options, verified separately from FAST_OPTS so that one unsupported option can't disable the
/// other set. `DormantClientTimeout` (minimum 10 minutes): after that long without any client activity tor
/// stops building circuits and fetching directory data until the next SOCKS request wakes it, instead of
/// keeping the radio busy on a phone that sits in a pocket. Open streams keep it awake
/// (`DormantTimeoutDisabledByIdleStreams` defaults to 1), so active use is unaffected.
const LOW_POWER_OPTS: &str = "DormantClientTimeout 10 minutes\nDormantCanceledByStartup 1\n";
static LOW_POWER: OnceLock<bool> = OnceLock::new();

/// Robustness options: a stream whose circuit stalls is retried on another circuit after 30 s instead of waiting
/// for the default timeout, and keep-alives stop NAT / mobile-network boxes from silently dropping the link to
/// the bridge. Verified on their own like the other sets.
const TUNE_OPTS: &str = "CircuitStreamTimeout 30\nKeepalivePeriod 30\n";
static TUNE: OnceLock<bool> = OnceLock::new();

pub async fn probe_extras(paths: &Paths) {
    if FAST.get().is_some() {
        return;
    }
    // The three checks are independent processes: run them side by side (each used to wait for the previous one).
    let (ok, lp, tune) = tokio::join!(
        verify_extras(paths, FAST_OPTS, "fast"),
        verify_extras(paths, LOW_POWER_OPTS, "power"),
        verify_extras(paths, TUNE_OPTS, "tune")
    );
    let _ = LOW_POWER.set(lp);
    let _ = TUNE.set(tune);
    let _ = FAST.set(ok); // last: `FAST.get().is_some()` above means "all three are known"
}

async fn verify_extras(paths: &Paths, opts: &str, tag: &str) -> bool {
    let id = std::process::id();
    let tmp = std::env::temp_dir();
    let data = tmp.join(format!("xvpn-verify-{id}-{tag}"));
    let rc = tmp.join(format!("xvpn-verify-{id}-{tag}.torrc"));
    let _ = std::fs::create_dir_all(&data);
    if std::fs::write(&rc, format!("DataDirectory {}\n{}", data.display(), opts)).is_err() {
        return false;
    }
    let mut cmd = Command::new(&paths.tor);
    cmd.arg("--verify-config")
        .arg("-f")
        .arg(&rc)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    {
        if let Some(dir) = paths.tor.parent() {
            cmd.env("LD_LIBRARY_PATH", dir);
        }
    }
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    let ok = match timeout(Duration::from_secs(6), cmd.status()).await {
        Ok(Ok(st)) => st.success(),
        _ => false,
    };
    let _ = std::fs::remove_file(&rc);
    let _ = std::fs::remove_dir_all(&data);
    ok
}

pub struct Paths {
    pub tor: PathBuf,
    /// lyrebird (or old obfs4proxy): obfs4, webtunnel, meek_lite — and snowflake in current bundles
    pub lyrebird: Option<PathBuf>,
    /// only older bundles ship a separate snowflake-client; otherwise lyrebird is used
    pub snowflake: Option<PathBuf>,
    /// newer bundles ship a separate webtunnel-client; otherwise lyrebird is used
    pub webtunnel: Option<PathBuf>,
}

fn exe(name: &str) -> String {
    if cfg!(windows) { format!("{name}.exe") } else { name.to_string() }
}

/// Places a Tor Expert Bundle may live: `$X_VPN_TOR_DIR`, the unpacked embedded bundle,
/// the folder of the executable.
pub fn roots(extra: Option<&Path>) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = Vec::new();
    if let Ok(d) = std::env::var("X_VPN_TOR_DIR") {
        v.push(PathBuf::from(d));
    }
    #[cfg(target_os = "android")]
    if let Some(d) = crate::platform::android::native_lib_dir() {
        v.push(d);
    }
    if let Some(e) = extra {
        v.push(e.to_path_buf());
    }
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
        v.push(dir);
    }
    v
}

fn find(names: &[&str], extra: Option<&Path>) -> Option<PathBuf> {
    for root in roots(extra) {
        // Expert Bundle layout: <root>/tor/tor, <root>/tor/pluggable_transports/lyrebird
        for sub in ["tor/pluggable_transports", "tor", "pluggable_transports", ""] {
            for n in names {
                let p = root.join(sub).join(exe(n));
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).find_map(|d| names.iter().map(|n| d.join(exe(n))).find(|p| p.is_file()))
}

pub fn find_paths(extra: Option<&Path>) -> Result<Paths, String> {
    // The second name of each pair is how the binary is packaged inside an Android APK (lib/<abi>/lib*.so).
    let tor = find(&["tor", "libTor.so"], extra).ok_or_else(|| {
        "Can't find the tor binary (build with --features embed-tor, or set X_VPN_TOR_DIR)".to_string()
    })?;
    let lyrebird = find(&["lyrebird", "obfs4proxy", "libLyrebird.so"], extra);
    let snowflake = find(&["snowflake-client", "libSnowflake.so"], extra).or_else(|| lyrebird.clone());
    let webtunnel = find(&["webtunnel-client", "libWebtunnel.so"], extra).or_else(|| lyrebird.clone());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [Some(&tor), lyrebird.as_ref(), snowflake.as_ref(), webtunnel.as_ref()].into_iter().flatten() {
            let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755));
        }
    }
    Ok(Paths { tor, lyrebird, snowflake, webtunnel })
}

/// Two distinct free loopback ports (both listeners are held until both are known).
fn free_ports() -> (u16, u16) {
    let a = std::net::TcpListener::bind("127.0.0.1:0");
    let b = std::net::TcpListener::bind("127.0.0.1:0");
    let port = |l: &std::io::Result<std::net::TcpListener>, d: u16| {
        l.as_ref().ok().and_then(|l| l.local_addr().ok()).map(|x| x.port()).unwrap_or(d)
    };
    (port(&a, 19050), port(&b, 19051))
}

pub struct Instance {
    /// Every bridge in this Tor's torrc, the primary first (empty = direct). TUN mode keeps all of them outside the tunnel.
    pub bridges: Vec<Bridge>,
    child: Child,
    rx: watch::Receiver<u8>,
    data_dir: PathBuf,
    control_port: u16,
    pub socks_port: u16,
}

impl Instance {
    /// Last "Bootstrapped N%" Tor reported.
    pub fn pct(&self) -> u8 {
        *self.rx.borrow()
    }

    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Kill and wait, so the DataDirectory lock is released before anyone reuses it.
    pub async fn stop(mut self) {
        let _ = self.child.kill().await;
    }

    /// Asks tor to exit (it then saves its state: learned circuit timeouts, guards), and kills it if it doesn't
    /// within 1.5 s. Used on disconnect; losers of a race are simply killed with `stop()`.
    pub async fn stop_graceful(mut self) {
        let _ = self.ctl(vec!["SIGNAL HALT".to_string()]).await;
        if timeout(Duration::from_millis(1500), self.child.wait()).await.is_err() {
            let _ = self.child.kill().await;
        }
    }

    /// `SIGNAL NEWNYM` over the ControlPort (cookie auth): next streams use fresh circuits.
    pub async fn newnym(&self) -> Result<(), String> {
        self.ctl(vec!["SIGNAL NEWNYM".to_string()]).await.map(|_| ())
    }

    /// IPv4 addresses (as `ip/32`) of Tor's entry guards. TUN mode needs them to keep Tor's own
    /// connections outside the tunnel when no bridge is used.
    pub async fn guard_ips(&self) -> Result<Vec<String>, String> {
        let r = self.ctl(vec!["GETINFO entry-guards".to_string()]).await?;
        let mut fps: Vec<String> = Vec::new();
        for l in r.first().into_iter().flatten() {
            // "250+entry-guards=" / "250-entry-guards=$FP~nick up" / "$FP~nick up"
            let l = l.trim_start_matches("250+entry-guards=").trim_start_matches("250-entry-guards=");
            let tok = l.split_whitespace().next().unwrap_or("");
            let id = tok.trim_start_matches('$').split('~').next().unwrap_or("");
            if id.len() == 40 && id.chars().all(|c| c.is_ascii_hexdigit()) && !fps.iter().any(|x| x == id) {
                fps.push(id.to_string());
            }
        }
        let mut ips: Vec<String> = Vec::new();
        for fp in fps.iter().take(40) {
            let Ok(r) = self.ctl(vec![format!("GETINFO ns/id/{fp}")]).await else { continue };
            for l in r.iter().flatten() {
                // r <nick> <id> <digest> <date> <time> <IP> <ORPort> <DirPort>
                if let Some(rest) = l.strip_prefix("r ") {
                    if let Some(ip) = rest.split_whitespace().nth(5) {
                        if ip.parse::<std::net::Ipv4Addr>().is_ok() {
                            let c = format!("{ip}/32");
                            if !ips.contains(&c) {
                                ips.push(c);
                            }
                        }
                    }
                }
            }
        }
        if ips.is_empty() {
            Err("Tor reports no usable entry guards".into())
        } else {
            Ok(ips)
        }
    }

    /// Runs commands over the ControlPort; returns the reply lines of each command (not of AUTHENTICATE).
    async fn ctl(&self, cmds: Vec<String>) -> Result<Vec<Vec<String>>, String> {
        timeout(Duration::from_secs(8), self.ctl_inner(cmds))
            .await
            .map_err(|_| "control port timed out".to_string())?
    }

    async fn ctl_inner(&self, cmds: Vec<String>) -> Result<Vec<Vec<String>>, String> {
        let e = |x: std::io::Error| x.to_string();
        let cookie = std::fs::read(self.data_dir.join("control_auth_cookie")).map_err(e)?;
        let hex: String = cookie.iter().map(|b| format!("{b:02x}")).collect();
        let s = TcpStream::connect(("127.0.0.1", self.control_port)).await.map_err(e)?;
        let (r, mut w) = s.into_split();
        let mut r = BufReader::new(r);
        let mut all = vec![format!("AUTHENTICATE {hex}")];
        all.extend(cmds);
        let mut out = Vec::new();
        for (n, c) in all.iter().enumerate() {
            w.write_all(format!("{c}\r\n").as_bytes()).await.map_err(e)?;
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).await.map_err(e)? == 0 {
                    return Err("control port closed".into());
                }
                let t = line.trim_end().to_string();
                let b = t.as_bytes();
                // a final line is "<3 digits><space>..."; "250-"/"250+" lines and data lines continue
                let last = b.len() >= 4 && b[..3].iter().all(u8::is_ascii_digit) && b[3] == b' ';
                lines.push(t.clone());
                if last {
                    if !t.starts_with("250") {
                        return Err(format!("control port said: {t}"));
                    }
                    break;
                }
            }
            if n > 0 {
                out.push(lines);
            }
        }
        let _ = w.write_all(b"QUIT\r\n").await;
        Ok(out)
    }
}

fn parse_pct(line: &str) -> Option<u8> {
    const KEY: &str = "Bootstrapped ";
    let i = line.find(KEY)?;
    let n: String = line[i + KEY.len()..].chars().take_while(|c| c.is_ascii_digit()).collect();
    n.parse().ok()
}

/// Starts one Tor with its own SOCKS + control port. `bridge = None` means "connect directly".
/// Must be called inside a tokio runtime (it spawns the stdout reader).
pub fn start(paths: &Paths, data_dir: &Path, bridge: Option<&Bridge>, backups: &[Bridge]) -> Result<Instance, String> {
    if let Some(parent) = data_dir.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let (socks_port, control_port) = free_ports();
    // a stale cookie from an earlier run must not be mistaken for the new one
    let _ = std::fs::remove_file(data_dir.join("control_auth_cookie"));

    let mut rc = format!(
        "DataDirectory {}\nSocksPort 127.0.0.1:{socks_port}\nControlPort 127.0.0.1:{control_port}\n\
         CookieAuthentication 1\nLog notice stdout\nClientOnly 1\nAvoidDiskWrites 1\n\
         __OwningControllerProcess {}\n",
        data_dir.display(),
        std::process::id()
    );
    // A relay chain is on: every connection Tor makes (guards, bridges, directory fetches) goes through it. Tor hands
    // the same proxy to its pluggable transports (TOR_PT_PROXY). Snowflake is UDP/WebRTC and can't use it.
    if let Some(p) = super::relay::port() {
        rc.push_str(&format!("Socks5Proxy 127.0.0.1:{p}\n"));
    }
    let mut all: Vec<Bridge> = bridge.cloned().into_iter().collect();
    if let Some(b) = bridge {
        if b.transport != "vanilla" {
            let pt = match b.transport.as_str() {
                "snowflake" => paths.snowflake.as_ref(),
                "webtunnel" => paths.webtunnel.as_ref(),
                "obfs4" | "meek_lite" | "scramblesuit" => paths.lyrebird.as_ref(),
                _ => None,
            }
            .ok_or_else(|| format!("No pluggable-transport binary for {}", b.transport))?;
            rc.push_str(&format!("ClientTransportPlugin {} exec {}\n", b.transport, pt.display()));
        }
        rc.push_str(&format!("UseBridges 1\nBridge {}\n", b.line));
        // Fail-over bridges (same transport, so the one ClientTransportPlugin line above serves them all).
        for x in backups.iter().filter(|x| x.transport == b.transport && x.line != b.line) {
            rc.push_str(&format!("Bridge {}\n", x.line));
            all.push(x.clone());
        }
    }
    if FAST.get().copied().unwrap_or(false) {
        rc.push_str(FAST_OPTS);
    }
    if LOW_POWER.get().copied().unwrap_or(false) {
        rc.push_str(LOW_POWER_OPTS);
    }
    if TUNE.get().copied().unwrap_or(false) {
        rc.push_str(TUNE_OPTS);
    }
    let rc_path = data_dir.with_extension("torrc");
    std::fs::write(&rc_path, rc).map_err(|e| format!("Can't write torrc ({e})"))?;

    let mut cmd = Command::new(&paths.tor);
    cmd.arg("-f")
        .arg(&rc_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    if let Some(dir) = paths.tor.parent() {
        cmd.env("LD_LIBRARY_PATH", dir); // the bundle ships its own libevent etc.
    }
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW

    let mut child = cmd.spawn().map_err(|e| format!("Can't start tor ({e})"))?;
    let stdout = child.stdout.take().ok_or_else(|| "tor has no stdout".to_string())?;

    let (tx, rx) = watch::channel(0u8);
    tokio::spawn(async move {
        let mut lines = BufReader::new(stdout).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            if let Some(p) = parse_pct(&l) {
                let _ = tx.send(p);
            }
        }
    });

    Ok(Instance { bridges: all, child, rx, data_dir: data_dir.to_path_buf(), control_port, socks_port })
}
