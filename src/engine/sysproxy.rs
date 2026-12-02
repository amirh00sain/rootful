//! System-wide proxy (the gateway's HTTP port, plus its SOCKS5 port where the desktop has a field for it): Windows registry (+ WinINet refresh), GNOME gsettings, KDE kioslaverc.
//! The previous settings are written to the marker file first and put back by `disable`, also after a
//! crash (`recover()` calls `disable` at startup). We only ever undo our own change.

use super::store::Store;
use std::process::Command;

pub fn enable(http: u16, socks: u16, bypass_ir: bool, store: &Store) -> Result<String, String> {
    imp::enable(http, socks, bypass_ir, store)
}

pub fn disable(store: &Store) {
    imp::disable(store)
}

// ------------------------------------------------------------------------------------------ Windows
#[cfg(windows)]
mod imp {
    use super::*;
    use std::os::windows::process::CommandExt;

    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const NAMES: [&str; 3] = ["ProxyEnable", "ProxyServer", "ProxyOverride"];

    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(h: *mut core::ffi::c_void, option: u32, buffer: *mut core::ffi::c_void, len: u32) -> i32;
    }

    /// Tell running WinINet clients (Edge, Chrome, ...) to re-read the settings now.
    fn refresh() {
        unsafe {
            InternetSetOptionW(core::ptr::null_mut(), 39, core::ptr::null_mut(), 0); // SETTINGS_CHANGED
            InternetSetOptionW(core::ptr::null_mut(), 37, core::ptr::null_mut(), 0); // REFRESH
        }
    }

    fn reg(args: &[&str]) -> Option<String> {
        let o = Command::new("reg").args(args).creation_flags(0x0800_0000).output().ok()?;
        if !o.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&o.stdout).into_owned())
    }

    /// (type, data) of a value; None if it doesn't exist.
    fn read(name: &str) -> Option<(String, String)> {
        let out = reg(&["query", KEY, "/v", name])?;
        for line in out.lines() {
            let mut it = line.split_whitespace();
            if it.next() == Some(name) {
                let ty = it.next()?.to_string();
                let data: Vec<&str> = it.collect();
                return Some((ty, data.join(" ")));
            }
        }
        None
    }

    fn write(name: &str, ty: &str, data: &str) -> Result<(), String> {
        reg(&["add", KEY, "/v", name, "/t", ty, "/d", data, "/f"])
            .map(|_| ())
            .ok_or_else(|| "Could not update the Windows proxy settings".to_string())
    }

    pub fn enable(http: u16, _socks: u16, bypass_ir: bool, store: &Store) -> Result<String, String> {
        if !store.proxy_marker().exists() {
            let mut saved = String::new();
            for n in NAMES {
                match read(n) {
                    Some((t, d)) => saved.push_str(&format!("{n}\t{t}\t{d}\n")),
                    None => saved.push_str(&format!("{n}\t-\t-\n")),
                }
            }
            let _ = std::fs::write(store.proxy_marker(), saved);
        }
        write("ProxyServer", "REG_SZ", &format!("127.0.0.1:{http}"))?; // plain host:port = the HTTP proxy (the Settings page shows it as the address)
        write(
            "ProxyOverride",
            "REG_SZ",
            if bypass_ir { "*.ir;localhost;127.*;<local>" } else { "localhost;127.*;<local>" },
        )?;
        write("ProxyEnable", "REG_DWORD", "1")?;
        // Read it back: the Settings page must show exactly 127.0.0.1 + the HTTP port. A per-protocol string
        // such as `socks=...` / `https=...` is what makes Windows show "https://socks..." in the address box.
        let want = format!("127.0.0.1:{http}");
        match read("ProxyServer") {
            Some((_, d)) if d.trim() == want => {}
            other => return Err(format!("Windows kept a different proxy address ({other:?}), expected {want}")),
        }
        refresh();
        Ok(format!("System proxy is on ({want})"))
    }

    pub fn disable(store: &Store) {
        let Ok(saved) = std::fs::read_to_string(store.proxy_marker()) else { return };
        if !saved.contains('\t') {
            // marker written by an older build: it only knew how to switch the proxy off
            let _ = write("ProxyEnable", "REG_DWORD", "0");
        }
        for line in saved.lines() {
            let mut p = line.splitn(3, '\t');
            let (Some(n), Some(t), Some(d)) = (p.next(), p.next(), p.next()) else { continue };
            if t == "-" {
                let _ = reg(&["delete", KEY, "/v", n, "/f"]);
            } else {
                let _ = write(n, t, d);
            }
        }
        let _ = std::fs::remove_file(store.proxy_marker());
        refresh();
    }
}

// ------------------------------------------------------------------------------------------- Linux
#[cfg(all(unix, not(target_os = "android")))]
mod imp {
    use super::*;

    fn run(cmd: &str, args: &[&str]) -> Option<String> {
        let o = Command::new(cmd).args(args).output().ok()?;
        o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
    }

    // ---- GNOME (also Cinnamon, MATE-via-dconf, Budgie, ...)
    const G: [(&str, &str); 8] = [
        ("org.gnome.system.proxy", "mode"),
        ("org.gnome.system.proxy", "ignore-hosts"),
        ("org.gnome.system.proxy.socks", "host"),
        ("org.gnome.system.proxy.socks", "port"),
        ("org.gnome.system.proxy.http", "host"),
        ("org.gnome.system.proxy.http", "port"),
        ("org.gnome.system.proxy.https", "host"),
        ("org.gnome.system.proxy.https", "port"),
    ];

    fn gset(schema: &str, key: &str, val: &str) -> bool {
        run("gsettings", &["set", schema, key, val]).is_some()
    }

    /// Returns the previous values (marker lines) when the proxy was set.
    fn gnome_enable(http: u16, socks: u16, bypass_ir: bool) -> Option<String> {
        let mut saved = String::new();
        for (s, k) in G {
            // `get` output is GVariant text, which `set` takes back verbatim
            saved.push_str(&format!("G\t{s}\t{k}\t{}\n", run("gsettings", &["get", s, k])?));
        }
        let hosts = if bypass_ir {
            "['localhost', '127.0.0.0/8', '::1', '*.ir']"
        } else {
            "['localhost', '127.0.0.0/8', '::1']"
        };
        let (hp, sp) = (http.to_string(), socks.to_string());
        let ok = gset("org.gnome.system.proxy.http", "host", "'127.0.0.1'")
            && gset("org.gnome.system.proxy.http", "port", &hp)
            && gset("org.gnome.system.proxy.https", "host", "'127.0.0.1'")
            && gset("org.gnome.system.proxy.https", "port", &hp)
            && gset("org.gnome.system.proxy.socks", "host", "'127.0.0.1'")
            && gset("org.gnome.system.proxy.socks", "port", &sp)
            && gset("org.gnome.system.proxy", "ignore-hosts", hosts)
            && gset("org.gnome.system.proxy", "mode", "'manual'");
        if ok {
            Some(saved)
        } else {
            gnome_restore(&saved);
            None
        }
    }

    fn gnome_restore(saved: &str) {
        for line in saved.lines() {
            let mut p = line.splitn(4, '\t');
            if let (Some("G"), Some(s), Some(k), Some(v)) = (p.next(), p.next(), p.next(), p.next()) {
                let _ = gset(s, k, v);
            }
        }
    }

    // ---- KDE
    const K: [&str; 5] = ["ProxyType", "socksProxy", "NoProxyFor", "httpProxy", "httpsProxy"];

    fn kde_tool(prefix: &str) -> Option<String> {
        ["6", "5"]
            .iter()
            .map(|v| format!("{prefix}{v}"))
            .find(|c| Command::new(c).arg("--help").output().is_ok())
    }

    fn kwrite(tool: &str, key: &str, val: Option<&str>) -> bool {
        let mut a = vec!["--file", "kioslaverc", "--group", "Proxy Settings", "--key", key];
        match val {
            Some(v) => a.push(v),
            None => a.push("--delete"),
        }
        run(tool, &a).is_some()
    }

    fn kde_notify() {
        let _ = run(
            "dbus-send",
            &["--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:"],
        );
    }

    fn kde_enable(http: u16, socks: u16, bypass_ir: bool) -> Option<String> {
        if !std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default().to_uppercase().contains("KDE") {
            return None;
        }
        let (w, r) = (kde_tool("kwriteconfig")?, kde_tool("kreadconfig")?);
        let mut saved = String::new();
        for k in K {
            let v = run(&r, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", k]).unwrap_or_default();
            saved.push_str(&format!("K\t{k}\t{v}\n"));
        }
        let no_proxy = if bypass_ir { "localhost,127.0.0.0/8,.ir" } else { "localhost,127.0.0.0/8" };
        let ok = kwrite(&w, "socksProxy", Some(&format!("socks://127.0.0.1 {socks}")))
            && kwrite(&w, "httpProxy", Some(&format!("http://127.0.0.1 {http}")))
            && kwrite(&w, "httpsProxy", Some(&format!("http://127.0.0.1 {http}")))
            && kwrite(&w, "NoProxyFor", Some(no_proxy))
            && kwrite(&w, "ProxyType", Some("1"));
        if ok {
            kde_notify();
            Some(saved)
        } else {
            kde_restore(&saved);
            None
        }
    }

    fn kde_restore(saved: &str) {
        let Some(w) = kde_tool("kwriteconfig") else { return };
        for line in saved.lines() {
            let mut p = line.splitn(3, '\t');
            if let (Some("K"), Some(k), Some(v)) = (p.next(), p.next(), p.next()) {
                let _ = kwrite(&w, k, if v.is_empty() { None } else { Some(v) });
            }
        }
        kde_notify();
    }

    pub fn enable(http: u16, socks: u16, bypass_ir: bool, store: &Store) -> Result<String, String> {
        let mut marker = String::new();
        if let Some(s) = gnome_enable(http, socks, bypass_ir) {
            marker.push_str(&s);
        }
        if let Some(s) = kde_enable(http, socks, bypass_ir) {
            marker.push_str(&s);
        }
        if marker.is_empty() {
            // Hyprland & co.: no settings daemon we know. Say so instead of pretending traffic is routed.
            return Ok(format!("Proxy ready: HTTP 127.0.0.1:{http} · SOCKS5 127.0.0.1:{socks} (set it in your apps, or use TUN mode)"));
        }
        let _ = std::fs::write(store.proxy_marker(), marker);
        Ok("System proxy is on".into())
    }

    pub fn disable(store: &Store) {
        let Ok(saved) = std::fs::read_to_string(store.proxy_marker()) else { return };
        if !saved.contains('\t') {
            let _ = gset("org.gnome.system.proxy", "mode", "'none'"); // marker of an older build
        }
        gnome_restore(&saved);
        if saved.lines().any(|l| l.starts_with("K\t")) {
            kde_restore(&saved);
        }
        let _ = std::fs::remove_file(store.proxy_marker());
    }
}
