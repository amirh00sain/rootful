//! The elevated TUN helper (the `helper/` crate): finding it, staging the embedded copy, launching it with
//! administrator rights (pkexec on Linux, UAC through PowerShell on Windows).

use std::{
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::process::{Child, Command};

#[cfg(feature = "embed-helper")]
static HELPER: &[u8] = include_bytes!("../../sidecar/x-vpn-helper.bin");
#[cfg(all(feature = "embed-helper", windows))]
static WINTUN: &[u8] = include_bytes!("../../sidecar/wintun.dll");

#[cfg(feature = "embed-helper")]
fn fnv(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Windows: next to the Tor bundle under %ProgramData% (no spaces in the path: it goes through a
/// PowerShell argument). Elsewhere: inside the config dir.
#[cfg(feature = "embed-helper")]
fn stage_dir(store_root: &Path) -> PathBuf {
    #[cfg(windows)]
    if let Some(pd) = std::env::var_os("ProgramData") {
        return PathBuf::from(pd).join("x-vpn").join("helper");
    }
    store_root.join("helper")
}

/// Writes the embedded helper (and wintun.dll on Windows) once per build and returns its path.
#[cfg(feature = "embed-helper")]
pub fn locate(store_root: &Path) -> Result<PathBuf, String> {
    let dir = stage_dir(store_root);
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let path = dir.join(format!("x-vpn-helper-{:016x}{ext}", fnv(HELPER)));
    if path.is_file() {
        return Ok(path);
    }
    let e = |x: std::io::Error| format!("Can't unpack the TUN helper ({x})");
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for f in rd.flatten() {
            if f.file_name().to_string_lossy().starts_with("x-vpn-helper-") {
                let _ = std::fs::remove_file(f.path()); // older builds
            }
        }
    }
    std::fs::create_dir_all(&dir).map_err(e)?;
    std::fs::write(&path, HELPER).map_err(e)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).map_err(e)?;
    }
    #[cfg(windows)]
    std::fs::write(dir.join("wintun.dll"), WINTUN).map_err(e)?;
    Ok(path)
}

/// Without `embed-helper`: `$X_VPN_HELPER`, or `x-vpn-helper` next to the executable.
#[cfg(not(feature = "embed-helper"))]
pub fn locate(_store_root: &Path) -> Result<PathBuf, String> {
    if let Some(p) = std::env::var_os("X_VPN_HELPER") {
        let p = PathBuf::from(p);
        if p.is_file() {
            return Ok(p);
        }
    }
    let name = if cfg!(windows) { "x-vpn-helper.exe" } else { "x-vpn-helper" };
    std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|d| d.join(name)))
        .filter(|p| p.is_file())
        .ok_or_else(|| "Can't find the TUN helper (build with --features embed-helper, or set X_VPN_HELPER)".to_string())
}

/// Linux: copy the helper to a root-owned directory (if it changed) and exec it from there, so what runs
/// as root is not a file a user-level process can swap afterwards.
#[cfg(unix)]
const INSTALL_AND_RUN: &str = r#"set -e
src="$1"; shift
d=/usr/local/lib/x-vpn
dst="$d/$(basename "$src")"
if [ ! -x "$dst" ] || ! cmp -s "$src" "$dst"; then
  mkdir -p "$d"
  cp "$src" "$dst.tmp"
  chmod 0755 "$dst.tmp"
  chown root:root "$dst.tmp" 2>/dev/null || true
  mv -f "$dst.tmp" "$dst"
fi
exec "$dst" "$@""#;

#[cfg(unix)]
fn is_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").map(|m| m.uid() == 0).unwrap_or(false)
}

/// Starts the helper with administrator rights. `args` must be plain tokens (no quotes, no spaces).
#[cfg(unix)]
pub fn spawn_elevated(helper: &Path, args: &[String]) -> Result<Child, String> {
    let mut cmd;
    if is_root() {
        cmd = Command::new(helper);
        cmd.args(args);
    } else {
        cmd = Command::new("pkexec");
        cmd.arg("/bin/sh").arg("-c").arg(INSTALL_AND_RUN).arg("sh").arg(helper).args(args);
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "TUN needs administrator rights: install polkit (pkexec) or start the app as root".to_string()
        } else {
            format!("Can't start the TUN helper ({e})")
        }
    })
}

#[cfg(windows)]
pub fn spawn_elevated(helper: &Path, args: &[String]) -> Result<Child, String> {
    spawn_elevated_opt(helper, args, false)
}

/// Like `spawn_elevated`, but the PowerShell process only ends when the elevated helper has.
#[cfg(windows)]
pub fn spawn_elevated_wait(helper: &Path, args: &[String]) -> Result<Child, String> {
    spawn_elevated_opt(helper, args, true)
}

#[cfg(unix)]
pub fn spawn_elevated_wait(helper: &Path, args: &[String]) -> Result<Child, String> {
    spawn_elevated(helper, args) // pkexec only exits when the helper does
}

#[cfg(windows)]
fn spawn_elevated_opt(helper: &Path, args: &[String], wait: bool) -> Result<Child, String> {
    if args.iter().any(|a| a.contains('\'') || a.contains(' ')) {
        return Err("internal error: bad helper argument".into());
    }
    let list = args.iter().map(|a| format!("'{a}'")).collect::<Vec<_>>().join(",");
    let w = if wait { " -Wait" } else { "" };
    let ps = format!(
        "Start-Process -FilePath '{}' -ArgumentList {list} -Verb RunAs -WindowStyle Hidden{w}",
        helper.display().to_string().replace('\'', "''")
    );
    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &ps])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x0800_0000);
    cmd.spawn().map_err(|e| format!("Can't start PowerShell ({e})"))
}

// ------------------------------------------------------------------------------------ kill-switch leftovers

/// File the helper keeps while its kill-switch rules are (or may be) in place. Must match helper/src/guard.rs.
fn marker() -> PathBuf {
    #[cfg(windows)]
    {
        let pd = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        pd.join("x-vpn").join("killswitch")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/var/lib/x-vpn/killswitch")
    }
}

/// True when a previous helper left kill-switch rules behind. Linux: the rules live in the kernel and vanish
/// at reboot, so the marker only counts if it was written during this boot. Windows: rules are persistent.
pub fn stale_killswitch() -> bool {
    let Ok(m) = std::fs::read_to_string(marker()) else { return false };
    if cfg!(target_os = "linux") {
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
        return m.trim() == boot.trim();
    }
    true
}

/// Runs `helper --cleanup` with administrator rights: removes the kill-switch rules and the marker.
pub async fn cleanup(helper: &Path) -> Result<(), String> {
    let mut child = spawn_elevated_wait(helper, &["--cleanup".to_string()])?;
    let _ = child.wait().await;
    if stale_killswitch() {
        Err("The old kill switch is still active (administrator permission denied?)".into())
    } else {
        Ok(())
    }
}
