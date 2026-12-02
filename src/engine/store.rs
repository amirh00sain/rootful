//! Small on-disk state: Tor data dirs (cached consensus), last working route, bridge list.

use super::bridges::Bridge;
use std::path::{Path, PathBuf};

/// Bridges shipped with the app. Fill `bridges/builtin.txt` (see README).
const BUILTIN: &str = include_str!("../../bridges/builtin.txt");

#[cfg(windows)]
fn base() -> PathBuf {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
}

#[cfg(target_os = "android")]
fn base() -> PathBuf {
    crate::platform::android::files_dir().unwrap_or_else(std::env::temp_dir)
}

#[cfg(all(not(windows), not(target_os = "android")))]
fn base() -> PathBuf {
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(x);
    }
    match std::env::var_os("HOME") {
        Some(h) => PathBuf::from(h).join(if cfg!(target_os = "macos") {
            "Library/Application Support"
        } else {
            ".config"
        }),
        None => std::env::temp_dir(),
    }
}

pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn open() -> Self {
        let root = base().join("x-vpn");
        let _ = std::fs::create_dir_all(root.join("data"));
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Bridges fetched from the circumvention API (see moat.rs), one per line.
    pub fn moat_cache(&self) -> PathBuf {
        self.root.join("moat_cache.txt")
    }

    pub fn save_moat(&self, lines: &[String]) {
        let _ = std::fs::write(self.moat_cache(), lines.join("\n"));
    }

    /// One Tor DataDirectory per transport, so the consensus stays cached between runs.
    pub fn data_dir(&self, name: &str) -> PathBuf {
        let clean: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        self.root.join("data").join(clean)
    }

    pub fn last_route(&self) -> Option<String> {
        std::fs::read_to_string(self.root.join("last_route.txt"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn save_last_route(&self, line: &str) {
        let _ = std::fs::write(self.root.join("last_route.txt"), line);
    }

    /// Bridges downloaded from the internet (see remote.rs), one per line.
    pub fn remote_cache(&self) -> PathBuf {
        self.root.join("remote_cache.txt")
    }

    pub fn save_remote(&self, lines: &[String]) {
        let _ = std::fs::write(self.remote_cache(), lines.join("\n"));
    }

    /// How old the downloaded list is (None = never downloaded).
    pub fn remote_age(&self) -> Option<std::time::Duration> {
        std::fs::metadata(self.remote_cache()).ok()?.modified().ok()?.elapsed().ok()
    }

    /// Bridges that passed a real handshake on an earlier run; they are tested first next time.
    pub fn load_good(&self) -> Vec<String> {
        std::fs::read_to_string(self.root.join("good.txt"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()
    }

    pub fn save_good(&self, fresh: &[String]) {
        let mut seen = std::collections::HashSet::new();
        let mut out: Vec<String> = Vec::new();
        for l in fresh.iter().cloned().chain(self.load_good()) {
            if seen.insert(l.clone()) {
                out.push(l);
            }
            if out.len() >= 120 {
                break;
            }
        }
        let _ = std::fs::write(self.root.join("good.txt"), out.join("\n"));
    }

    /// Result of the last scan (Scan tab): up to three lines `<handshake ms>\t<bridge line>`, the fastest first.
    pub fn save_scan(&self, top: &[(u64, String)]) {
        let body: Vec<String> = top.iter().map(|(ms, l)| format!("{ms}\t{l}")).collect();
        let _ = std::fs::write(self.root.join("scan_best.txt"), body.join("\n"));
    }

    pub fn load_scan(&self) -> Vec<(u64, String)> {
        std::fs::read_to_string(self.root.join("scan_best.txt"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| {
                let (ms, line) = l.split_once('\t')?;
                Some((ms.trim().parse().ok()?, line.trim().to_string()))
            })
            .filter(|(_, l)| !l.is_empty())
            .collect()
    }

    /// A fresh Tor data dir would download the whole consensus (several MB, slow over a bridge). Copy the
    /// newest cached consensus from any other data dir so the new instance only has to build circuits.
    pub fn seed_cache(&self, dest: &Path) {
        const FILES: [&str; 4] = ["cached-certs", "cached-microdesc-consensus", "cached-microdescs", "cached-microdescs.new"];
        let stamp = |d: &Path| std::fs::metadata(d.join("cached-microdesc-consensus")).and_then(|m| m.modified()).ok();
        let mine = stamp(dest);
        let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
        if let Ok(rd) = std::fs::read_dir(self.root.join("data")) {
            for e in rd.flatten() {
                let p = e.path();
                if p == dest || !p.is_dir() {
                    continue;
                }
                if let Some(t) = stamp(&p) {
                    if best.as_ref().map_or(true, |(bt, _)| t > *bt) {
                        best = Some((t, p));
                    }
                }
            }
        }
        let Some((t, src)) = best else { return };
        if let Some(m) = mine {
            if m >= t {
                return;
            }
        }
        let _ = std::fs::create_dir_all(dest);
        for f in FILES {
            let from = src.join(f);
            if from.is_file() {
                let _ = std::fs::copy(&from, dest.join(f));
            }
        }
    }

    /// Order: your `bridges.txt`, bridges that worked before, the Moat cache, the downloaded list, the Expert
    /// Bundle's `pt_config.json`, `bridges/builtin.txt`. Sanitised and deduplicated.
    pub fn load_bridges(&self, bundle_dir: Option<&Path>) -> Vec<Bridge> {
        let user = std::fs::read_to_string(self.root.join("bridges.txt")).unwrap_or_default();
        let good = self.load_good().join("\n");
        let moat = std::fs::read_to_string(self.moat_cache()).unwrap_or_default();
        let remote = std::fs::read_to_string(self.remote_cache()).unwrap_or_default();
        let bundled = super::bundle::builtin_bridges(bundle_dir).join("\n");
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut out: Vec<Bridge> = Vec::new();
        for line in [user.as_str(), good.as_str(), moat.as_str(), remote.as_str(), bundled.as_str(), BUILTIN]
            .iter()
            .flat_map(|t| t.lines())
        {
            if let Some(b) = Bridge::parse(line) {
                if b.sane() && seen.insert(b.line.clone()) {
                    out.push(b);
                }
            }
        }
        out
    }

    /// Exists while *we* have changed the system proxy, so we only ever undo our own change.
    pub fn proxy_marker(&self) -> PathBuf {
        self.root.join("proxy-active")
    }
}
