//! Linux desktop Firefox Account sign-in through Mozilla's own WebChannel in WebKitGTK.
//! Arbitrary browser cookies are never read or exported.
use std::{path::Path, process::Stdio, time::Duration};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};
const HELPER: &str = include_str!("webview.py");
pub async fn login(store_root: &Path) -> Result<(), String> {
    std::fs::create_dir_all(store_root).map_err(|e| format!("Cannot create app data directory: {e}"))?;
    let helper = store_root.join("fxa-webview.py");
    std::fs::write(&helper, HELPER).map_err(|e| format!("Cannot install browser helper: {e}"))?;
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    let mut child = Command::new("python3").arg(&helper).stdout(Stdio::piped()).stderr(Stdio::piped())
        .kill_on_drop(true).spawn().map_err(|e| format!("Cannot start Firefox sign-in. Install python-gobject and webkit2gtk-4.1: {e}"))?;
    let mut stdout = child.stdout.take().ok_or("Could not read browser sign-in result")?;
    let mut output = Vec::new();
    if timeout(Duration::from_secs(300), stdout.read_to_end(&mut output)).await.is_err() {
        let _ = child.kill().await;
        return Err("Firefox sign-in timed out after five minutes".into());
    }
    let status = child.wait().await.map_err(|e| e.to_string())?;
    if !status.success() {
        let mut err = String::new();
        if let Some(mut pipe) = child.stderr.take() { let _ = pipe.read_to_string(&mut err).await; }
        return Err(format!("Firefox browser sign-in failed: {}. Install: sudo pacman -S webkit2gtk-4.1 python-gobject", err.lines().last().unwrap_or("WebKitGTK could not open")));
    }
    let value: serde_json::Value = serde_json::from_slice(&output).map_err(|_| "The Firefox sign-in window closed without a confirmed account".to_string())?;
    let email = value.get("email").and_then(|v| v.as_str()).ok_or("Mozilla did not return an account email")?;
    let token = value.get("sessionToken").and_then(|v| v.as_str()).ok_or("Mozilla did not return a confirmed session")?;
    super::finish_browser_login(store_root, email, token).await
}
