//! The Tor Expert Bundle: unpacking the copy baked into the executable (feature `embed-tor`)
//! and reading the built-in bridges from its `pt_config.json`.

use super::tor::roots;
use std::path::{Path, PathBuf};

#[cfg(feature = "embed-tor")]
static BUNDLE: &[u8] = include_bytes!("../../sidecar/tor-bundle.tar.gz");

/// Windows: `ClientTransportPlugin ... exec <path>` can't be trusted with spaces in the path
/// (e.g. `C:\Users\John Smith\...`), so unpack under `%ProgramData%` there.
#[cfg(feature = "embed-tor")]
fn unpack_base(store_root: &Path) -> PathBuf {
    #[cfg(windows)]
    if let Some(pd) = std::env::var_os("ProgramData") {
        return PathBuf::from(pd).join("x-vpn");
    }
    store_root.to_path_buf()
}

/// Unpacks the embedded bundle once (per bundle size) and returns its folder.
#[cfg(feature = "embed-tor")]
pub async fn prepare(store_root: &Path) -> Option<PathBuf> {
    let base = unpack_base(store_root);
    let dest = base.join(format!("tor-bundle-{}", BUNDLE.len()));
    if dest.join(".ok").exists() {
        return Some(dest);
    }
    let d = dest.clone();
    let b = base.clone();
    let r = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        // drop bundles of older builds
        if let Ok(rd) = std::fs::read_dir(&b) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().starts_with("tor-bundle-") {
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

#[cfg(not(feature = "embed-tor"))]
pub async fn prepare(_store_root: &Path) -> Option<PathBuf> {
    None
}

/// Bridge lines from the bundle's `pt_config.json` ("bridges": { "obfs4": [...], "snowflake": [...], … }).
/// The Tor Project refreshes these with every Tor Browser release.
pub fn builtin_bridges(extra: Option<&Path>) -> Vec<String> {
    for root in roots(extra) {
        // "libptconfig.so": on Android CI stores pt_config.json under that name so it lands in nativeLibraryDir
        for rel in ["tor/pluggable_transports/pt_config.json", "pluggable_transports/pt_config.json", "tor/pt_config.json", "pt_config.json", "libptconfig.so"] {
            let Ok(text) = std::fs::read_to_string(root.join(rel)) else { continue };
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
            let mut out = Vec::new();
            if let Some(map) = v.get("bridges").and_then(|b| b.as_object()) {
                for (_, arr) in map {
                    for line in arr.as_array().into_iter().flatten().filter_map(|x| x.as_str()) {
                        out.push(line.to_string());
                    }
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    Vec::new()
}
