//! Finding (and, on desktop, unpacking) the `aether` binary and the `psiphon-tunnel-core` it drives.
//!
//! Layout of the release archive Aether ships (and of `sidecar/aether-bundle.tar.gz`, which CI builds from it):
//!   aether[.exe]
//!   pt/psiphon-tunnel-core[.exe]
//! On Android both are packaged as `lib/<abi>/libAether.so` / `libPsiphon.so` (the only place Android 10+
//! lets an app execute from) and found in the native library directory.

use std::path::{Path, PathBuf};

#[cfg(feature = "embed-aether")]
static BUNDLE: &[u8] = include_bytes!("../../../sidecar/aether-bundle.tar.gz");

/// Unpacks the embedded bundle once (per bundle size) and returns its folder. Desktop only.
#[cfg(all(feature = "embed-aether", not(target_os = "android")))]
pub async fn prepare(store_root: &Path) -> Option<PathBuf> {
    let dest = store_root.join(format!("aether-bundle-{}", BUNDLE.len()));
    if dest.join(".ok").exists() {
        return Some(dest);
    }
    let d = dest.clone();
    let base = store_root.to_path_buf();
    let r = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        // drop bundles of older builds
        if let Ok(rd) = std::fs::read_dir(&base) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().starts_with("aether-bundle-") {
                    let _ = std::fs::remove_dir_all(e.path());
                }
            }
        }
        std::fs::create_dir_all(&d)?;
        let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(BUNDLE));
        ar.set_preserve_permissions(true);
        ar.unpack(&d)?;
        std::fs::write(d.join(".ok"), "1")
    })
    .await;
    matches!(r, Ok(Ok(()))).then_some(dest)
}

#[cfg(not(all(feature = "embed-aether", not(target_os = "android"))))]
pub async fn prepare(_store_root: &Path) -> Option<PathBuf> {
    None
}

fn exe(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

/// `$X_VPN_AETHER_DIR`, the Android native library dir, the unpacked bundle, the folder of the executable.
fn roots(extra: Option<&Path>) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = Vec::new();
    if let Ok(d) = std::env::var("X_VPN_AETHER_DIR") {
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
        for sub in ["", "pt", "aether"] {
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

#[cfg(unix)]
fn make_exec(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755));
}
#[cfg(not(unix))]
fn make_exec(_: &Path) {}

pub struct Bins {
    pub aether: PathBuf,
    /// `None`: Aether still runs (WireGuard / MASQUE), only the Psiphon type is unavailable.
    pub psiphon: Option<PathBuf>,
}

pub fn find_bins(extra: Option<&Path>) -> Result<Bins, String> {
    let aether = find(&["aether", "libAether.so"], extra)
        .ok_or_else(|| "Can't find the aether binary (build with --features embed-aether, or set X_VPN_AETHER_DIR)".to_string())?;
    let psiphon = find(&["psiphon-tunnel-core", "libPsiphon.so"], extra);
    make_exec(&aether);
    if let Some(p) = &psiphon {
        make_exec(p);
    }
    Ok(Bins { aether, psiphon })
}
