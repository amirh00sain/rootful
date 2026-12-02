//! In-app update. Asks GitHub Releases for the newest version; if it is newer than this build, the UI shows a
//! download button, and a tap downloads the file for this platform and installs it:
//!   * Linux   - AppImage: the new file replaces `$APPIMAGE` (rename is atomic and fine while it runs), then restarts.
//!   * Windows - the portable exe is swapped in place (a running exe can be renamed), then restarts; if the
//!               folder isn't writable (Program Files) the installer is downloaded and started instead.
//!   * Android - the APK is downloaded by the Kotlin side and handed to PackageInstaller (system confirm dialog).
//! The check and the download go through Tor's SOCKS5 listener when the VPN is connected, else directly.

use super::{remote, Say};
use std::time::Duration;

pub const REPO: &str = "amirh00sain/x-vpn";
pub const PAGE: &str = "https://github.com/amirh00sain/x-vpn/releases/latest";

#[derive(Clone, PartialEq, Debug)]
pub struct Release {
    /// "0.2.0" (no leading v)
    pub version: String,
    /// (file name, download url) of every asset of the release
    pub assets: Vec<(String, String)>,
}

pub fn current() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// "v1.2.3" / "1.2.3-beta" -> [1, 2, 3]
fn parse(v: &str) -> Vec<u64> {
    let mut n: Vec<u64> = v
        .trim()
        .trim_start_matches(|c: char| !c.is_ascii_digit())
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .take(3)
        .map(|s| s.parse().unwrap_or(0))
        .collect();
    n.resize(3, 0);
    n
}

fn newer(latest: &str, cur: &str) -> bool {
    parse(latest) > parse(cur)
}

fn parse_release(body: &str) -> Result<Option<Release>, String> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|e| format!("bad answer from GitHub: {e}"))?;
    let tag = v["tag_name"].as_str().ok_or("no release found")?;
    if !newer(tag, current()) {
        return Ok(None);
    }
    let assets: Vec<(String, String)> = v["assets"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| Some((x["name"].as_str()?.to_string(), x["browser_download_url"].as_str()?.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let version = parse(tag).iter().map(|n| n.to_string()).collect::<Vec<_>>().join(".");
    Ok(Some(Release { version, assets }))
}

/// The asset whose (lower-cased) name ends with the first matching suffix.
fn pick(rel: &Release, suffixes: &[&str]) -> Option<(String, String)> {
    for s in suffixes {
        if let Some(a) = rel.assets.iter().find(|(n, _)| n.to_lowercase().ends_with(s)) {
            return Some(a.clone());
        }
    }
    None
}

/// The update check and download are the one thing that never goes through the relay chain. While a relay is on,
/// the engine's own tunnel would carry them through it, so they go out directly then.
fn routes(socks: Option<u16>) -> Vec<Option<u16>> {
    if super::relay::active() {
        return vec![None];
    }
    let mut r = Vec::new();
    if socks.is_some() {
        r.push(socks);
    }
    r.push(None);
    r
}

/// `Ok(None)` = this is the latest version.
pub async fn check(socks: Option<u16>) -> Result<Option<Release>, String> {
    if cfg!(feature = "demo") {
        return Ok(Some(Release { version: "9.9.9".into(), assets: vec![] }));
    }
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let mut last = String::from("no answer");
    for r in routes(socks) {
        match remote::get_raw(&url, r, Duration::from_secs(20)).await {
            Ok(body) => return parse_release(&body),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Removes leftovers of a previous update (called at startup).
pub fn cleanup() {
    #[cfg(not(target_os = "android"))]
    {
        if let Ok(exe) = std::env::current_exe() {
            let mut old = exe.into_os_string();
            old.push(".old");
            let _ = std::fs::remove_file(old);
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(p) = std::env::var_os("APPIMAGE") {
            let mut tmp = p;
            tmp.push(".update");
            let _ = std::fs::remove_file(tmp);
        }
    }
}

// ------------------------------------------------------------------------------ desktop

#[cfg(not(target_os = "android"))]
async fn download_once(url: &str, dest: &std::path::Path, socks: Option<u16>, say: Say<'_>) -> Result<(), String> {
    use std::io::Write;
    let mut b = reqwest::Client::builder().user_agent("x-vpn").connect_timeout(Duration::from_secs(20));
    if let Some(p) = socks {
        b = b.proxy(reqwest::Proxy::all(format!("socks5h://127.0.0.1:{p}")).map_err(|e| e.to_string())?);
    }
    let client = b.build().map_err(|e| e.to_string())?;
    let mut r = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("HTTP {}", r.status()));
    }
    let total = r.content_length().unwrap_or(0);
    let mut f = std::fs::File::create(dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    let (mut got, mut last) = (0u64, 101u64);
    loop {
        let chunk = tokio::time::timeout(Duration::from_secs(30), r.chunk())
            .await
            .map_err(|_| "download stalled".to_string())?
            .map_err(|e| e.to_string())?;
        let Some(chunk) = chunk else { break };
        f.write_all(&chunk).map_err(|e| e.to_string())?;
        got += chunk.len() as u64;
        if total > 0 && got * 100 / total != last {
            last = got * 100 / total;
            say(format!("Downloading… {last}%"));
        }
    }
    f.flush().map_err(|e| e.to_string())?;
    if (total > 0 && got != total) || got < 1_000_000 {
        return Err("download incomplete".into());
    }
    Ok(())
}

/// Tries through Tor first when connected, then directly. Removes a partial file on failure.
#[cfg(not(target_os = "android"))]
async fn download(url: &str, dest: &std::path::Path, say: Say<'_>) -> Result<(), String> {
    let mut last = String::new();
    for r in routes(super::socks()) {
        say("Downloading… 0%".into());
        match download_once(url, dest, r, say).await {
            Ok(()) => return Ok(()),
            Err(e) => last = e,
        }
    }
    let _ = std::fs::remove_file(dest);
    Err(last)
}

#[cfg(not(target_os = "android"))]
fn sibling(path: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    s.into()
}

#[cfg(target_os = "linux")]
pub async fn install(rel: Release, say: Say<'_>) -> Result<String, String> {
    use std::os::unix::fs::PermissionsExt;
    if cfg!(feature = "demo") {
        return demo(say).await;
    }
    let Some(target) = std::env::var_os("APPIMAGE").map(std::path::PathBuf::from) else {
        crate::platform::open_url(PAGE);
        return Err("Not running as an AppImage, opened the download page instead".into());
    };
    let (_, url) = pick(&rel, &[".appimage"]).ok_or("This release has no AppImage")?;
    let tmp = sibling(&target, ".update");
    download(&url, &tmp, say).await?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &target).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("can't replace {}: {e}", target.display())
    })?;
    say("Restarting…".into());
    super::disconnect().await; // restore the system proxy / routes before this process goes away
    let mut cmd = std::process::Command::new(&target);
    for k in ["APPDIR", "APPIMAGE", "ARGV0", "OWD"] {
        cmd.env_remove(k);
    }
    cmd.spawn().map_err(|e| format!("can't start the new version: {e}"))?;
    std::process::exit(0)
}

#[cfg(windows)]
pub async fn install(rel: Release, say: Say<'_>) -> Result<String, String> {
    use std::fs;
    if cfg!(feature = "demo") {
        return demo(say).await;
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;

    // 1) swap the portable exe in place (works for the portable build and for per-user installs)
    if let Some((_, url)) = pick(&rel, &["-portable.exe"]) {
        let new = sibling(&exe, ".new");
        let old = sibling(&exe, ".old");
        let _ = fs::remove_file(&old);
        download(&url, &new, say).await?;
        if fs::rename(&exe, &old).is_ok() {
            if fs::rename(&new, &exe).is_ok() {
                say("Restarting…".into());
                super::disconnect().await;
                std::process::Command::new(&exe).spawn().map_err(|e| format!("can't start the new version: {e}"))?;
                std::process::exit(0);
            }
            let _ = fs::rename(&old, &exe); // roll back
        }
        let _ = fs::remove_file(&new);
    }

    // 2) folder not writable (Program Files ...): run the installer, it asks for elevation itself
    let (_, url) = pick(&rel, &["-setup.exe"]).ok_or("This release has no Windows build")?;
    let setup = std::env::temp_dir().join("XVPN-setup.exe");
    download(&url, &setup, say).await?;
    say("Starting the installer…".into());
    super::disconnect().await;
    open::that(&setup).map_err(|e| format!("can't start the installer: {e}"))?;
    std::process::exit(0)
}

#[cfg(all(not(target_os = "android"), not(target_os = "linux"), not(windows)))]
pub async fn install(_: Release, _: Say<'_>) -> Result<String, String> {
    crate::platform::open_url(PAGE);
    Err("Automatic updates aren't available on this system, opened the download page".into())
}

#[cfg(not(target_os = "android"))]
async fn demo(say: Say<'_>) -> Result<String, String> {
    for p in [10, 35, 60, 85, 100] {
        say(format!("Downloading… {p}%"));
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Ok("Demo mode: nothing was installed".into())
}

// ------------------------------------------------------------------------------ Android

#[cfg(target_os = "android")]
pub async fn install(rel: Release, say: Say<'_>) -> Result<String, String> {
    use crate::platform::android as jni_bridge;
    if cfg!(feature = "demo") {
        for p in [10, 35, 60, 85, 100] {
            say(format!("Downloading… {p}%"));
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        return Ok("Demo mode: nothing was installed".into());
    }
    let (_, url) = pick(&rel, &[".apk"]).ok_or("This release has no APK")?;
    let rs = routes(super::socks());
    say("Downloading… 0%".into());
    let mut dl = tokio::task::spawn_blocking(move || {
        let mut last = String::new();
        for r in rs {
            match jni_bridge::download_apk(&url, r) {
                Ok(p) => return Ok(p),
                Err(e) => last = e,
            }
        }
        Err(last)
    });
    let path = loop {
        tokio::select! {
            r = &mut dl => break r.map_err(|e| e.to_string())??,
            _ = tokio::time::sleep(Duration::from_millis(400)) => {
                if let Ok(p) = jni_bridge::download_progress() {
                    say(format!("Downloading… {p}%"));
                }
            }
        }
    };
    say("Opening the installer…".into());
    jni_bridge::install_apk(&path)?;
    Ok("Confirm the update in the system dialog".into())
}
