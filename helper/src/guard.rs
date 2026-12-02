//! Things the helper changes besides tun2proxy's routes, all undone when the helper ends normally:
//!   * IPv6 block: tun2proxy only tunnels IPv4, so IPv6 would bypass it. Linux: black-hole routes.
//!     Windows: a firewall rule on the physical adapters (apps then fall back to IPv4 at once).
//!   * Kill switch (optional): while the tunnel is up, everything that does not go through the tunnel device,
//!     to the engine's own servers (the bypass list), to loopback or to the local network is dropped. If the
//!     engine, tun2proxy or even this helper dies, traffic does not fall back to the plain route.
//!     Linux: nftables (iptables as fallback). Windows: Windows Firewall block rules on the physical adapters.
//!
//! If the helper is killed (SIGKILL, crash) it cannot undo anything: the rules stay on purpose (fail closed)
//! and `x-vpn-helper --cleanup` — which the app runs before the next connect — removes them. A marker file
//! tells the app that something may be left over.

use std::{
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
};

// ------------------------------------------------------------------------------------------- marker

fn marker_path() -> PathBuf {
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

fn write_marker() {
    let p = marker_path();
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    // Linux rules live in the kernel and vanish at reboot, so the marker carries the boot id.
    let content = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_else(|_| "1".into());
    let _ = std::fs::write(p, content);
}

fn remove_marker() {
    let _ = std::fs::remove_file(marker_path());
}

// ------------------------------------------------------------------------------------------- address maths

fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    match s.split_once('/') {
        Some((a, p)) => Some((a.parse().ok()?, p.parse().ok()?)),
        None => {
            let ip: IpAddr = s.parse().ok()?;
            Some((ip, if ip.is_ipv4() { 32 } else { 128 }))
        }
    }
}

/// Inclusive IPv4 ranges covering `bypass` (IPv4 entries only).
fn v4_ranges(bypass: &[String]) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    for b in bypass {
        if let Some((IpAddr::V4(a), p)) = parse_cidr(b) {
            if p > 32 {
                continue;
            }
            let mask: u32 = if p == 0 { 0 } else { u32::MAX << (32 - p as u32) };
            let start = u32::from(a) & mask;
            out.push((start, start | !mask));
        }
    }
    out
}

/// Everything in 0.0.0.0 – 255.255.255.255 that is *not* inside `allowed` (inclusive ranges, any order).
fn complement(allowed: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut a: Vec<(u32, u32)> = allowed.to_vec();
    a.sort();
    let mut out = Vec::new();
    let mut next: u64 = 0; // first address not yet covered
    for (s, e) in a {
        if (s as u64) > next {
            out.push((next as u32, s - 1));
        }
        next = next.max(e as u64 + 1);
    }
    if next <= u32::MAX as u64 {
        out.push((next as u32, u32::MAX));
    }
    out
}

/// Local addresses that stay reachable while the kill switch is on: this host, the LAN (DHCP, router,
/// printers), link-local, multicast and broadcast.
fn lan_ranges() -> Vec<(u32, u32)> {
    let r = |a: [u8; 4], p: u32| {
        let s = u32::from(Ipv4Addr::from(a));
        (s, s | (u32::MAX >> p))
    };
    vec![r([0, 0, 0, 0], 8), r([10, 0, 0, 0], 8), r([127, 0, 0, 0], 8), r([169, 254, 0, 0], 16), r([172, 16, 0, 0], 12), r([192, 168, 0, 0], 16), (0xE000_0000, u32::MAX)]
}

// ------------------------------------------------------------------------------------------- Linux

#[cfg(target_os = "linux")]
mod os {
    use super::*;
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    const TABLE: &str = "xvpn_ks";
    const CHAIN: &str = "XVPN_KS";

    fn run(bin: &str, args: &[&str]) -> bool {
        Command::new(bin).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
    }

    pub fn v6_block(on: bool) {
        for p in ["::/1", "8000::/1"] {
            let _ = run("ip", &["-6", "route", if on { "add" } else { "del" }, "blackhole", p]);
        }
    }

    /// Bare address for host routes (`1.2.3.4/32` -> `1.2.3.4`), prefix kept otherwise.
    fn items(bypass: &[String]) -> (Vec<String>, Vec<String>) {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for b in bypass {
            let Some((ip, p)) = parse_cidr(b) else { continue };
            let host = (ip.is_ipv4() && p == 32) || (ip.is_ipv6() && p == 128);
            let s = if host { ip.to_string() } else { format!("{ip}/{p}") };
            if ip.is_ipv4() {
                v4.push(s)
            } else {
                v6.push(s)
            }
        }
        (v4, v6)
    }

    const LAN4: [&str; 6] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255"];
    const LAN6: [&str; 2] = ["fe80::/10", "ff00::/8"];

    fn nft(tun: &str, v4: &[String], v6: &[String]) -> Result<(), String> {
        let mut a4: Vec<String> = LAN4.iter().map(|s| s.to_string()).collect();
        a4.extend(v4.iter().cloned());
        let mut a6: Vec<String> = LAN6.iter().map(|s| s.to_string()).collect();
        a6.extend(v6.iter().cloned());
        let script = format!(
            "table inet {TABLE} {{\n  chain out {{\n    type filter hook output priority -10; policy accept;\n    oifname \"lo\" accept\n    oifname \"{tun}\" accept\n    ip daddr {{ {} }} accept\n    ip6 daddr {{ {} }} accept\n    udp sport 68 udp dport 67 accept\n    udp sport 546 udp dport 547 accept\n    drop\n  }}\n}}\n",
            a4.join(", "),
            a6.join(", ")
        );
        let _ = run("nft", &["delete", "table", "inet", TABLE]);
        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("nft: {e}"))?;
        if let Some(mut si) = child.stdin.take() {
            si.write_all(script.as_bytes()).map_err(|e| e.to_string())?;
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!("nft: {}", String::from_utf8_lossy(&out.stderr).trim().replace('\n', " ")))
        }
    }

    fn ipt(bin: &str, tun: &str, allow: &[String], dhcp: (&str, &str)) -> Result<(), String> {
        ipt_off(bin);
        if !run(bin, &["-N", CHAIN]) {
            return Err(format!("{bin}: can't create the chain"));
        }
        let mut rules: Vec<Vec<String>> = vec![
            vec!["-o".into(), "lo".into(), "-j".into(), "ACCEPT".into()],
            vec!["-o".into(), tun.into(), "-j".into(), "ACCEPT".into()],
            vec!["-p".into(), "udp".into(), "--sport".into(), dhcp.0.into(), "--dport".into(), dhcp.1.into(), "-j".into(), "ACCEPT".into()],
        ];
        for d in allow {
            rules.push(vec!["-d".into(), d.clone(), "-j".into(), "ACCEPT".into()]);
        }
        rules.push(vec!["-j".into(), "DROP".into()]);
        for r in rules {
            let mut args: Vec<&str> = vec!["-A", CHAIN];
            args.extend(r.iter().map(|s| s.as_str()));
            if !run(bin, &args) {
                ipt_off(bin);
                return Err(format!("{bin}: can't add a rule"));
            }
        }
        if !run(bin, &["-I", "OUTPUT", "1", "-j", CHAIN]) {
            ipt_off(bin);
            return Err(format!("{bin}: can't hook the chain"));
        }
        Ok(())
    }

    fn ipt_off(bin: &str) {
        for _ in 0..8 {
            if !run(bin, &["-D", "OUTPUT", "-j", CHAIN]) {
                break;
            }
        }
        let _ = run(bin, &["-F", CHAIN]);
        let _ = run(bin, &["-X", CHAIN]);
    }

    pub fn kill_switch_on(tun: &str, bypass: &[String]) -> Result<(), String> {
        let (v4, v6) = items(bypass);
        if run("nft", &["--version"]) {
            return nft(tun, &v4, &v6);
        }
        if run("iptables", &["--version"]) {
            let mut a4: Vec<String> = LAN4.iter().map(|s| s.to_string()).collect();
            a4.extend(v4);
            ipt("iptables", tun, &a4, ("68", "67"))?;
            if run("ip6tables", &["--version"]) {
                let mut a6: Vec<String> = LAN6.iter().map(|s| s.to_string()).collect();
                a6.extend(v6);
                ipt("ip6tables", tun, &a6, ("546", "547"))?;
            }
            return Ok(());
        }
        Err("kill switch needs nftables (nft) or iptables".into())
    }

    pub fn kill_switch_off() {
        let _ = run("nft", &["delete", "table", "inet", TABLE]);
        ipt_off("iptables");
        ipt_off("ip6tables");
    }
}

// ------------------------------------------------------------------------------------------- Windows

#[cfg(windows)]
mod os {
    use super::*;
    use std::{os::windows::process::CommandExt, process::Command};

    const GROUP: &str = "X-VPN";

    fn ps(script: &str) -> Result<String, String> {
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
            .creation_flags(0x0800_0000)
            .output()
            .map_err(|e| format!("PowerShell: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            let mut m = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if m.is_empty() {
                m = String::from_utf8_lossy(&out.stdout).trim().to_string();
            }
            Err(m.replace(['\r', '\n'], " "))
        }
    }

    /// Physical adapters that are up (Wintun and other virtual adapters aren't "physical").
    const PHYS: &str = "$a = @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { $_.Name }); if ($a.Count -eq 0) { exit 0 };";

    fn remove(name: &str) -> String {
        format!("Get-NetFirewallRule -DisplayName '{name}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule;")
    }

    /// IPv6 can't be tunnelled: block global / unique-local IPv6 on the physical adapters so apps use IPv4.
    /// Also blocks plain DNS (port 53) on the physical adapters so it can't leak around the tunnel.
    /// (Skipped when an IPv6 address must stay reachable outside the tunnel.)
    pub fn v6_block(on: bool, keep_v6: bool) {
        let mut s = String::from("$ErrorActionPreference='Stop'; ");
        s.push_str(&remove("X VPN IPv6 block"));
        s.push_str("Get-NetFirewallRule -DisplayName 'X VPN DNS block*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule;");
        if on {
            s.push_str(PHYS);
            if !keep_v6 {
                s.push_str(&format!(
                    "New-NetFirewallRule -DisplayName 'X VPN IPv6 block' -Group '{GROUP}' -Direction Outbound -Action Block -Profile Any -InterfaceAlias $a -RemoteAddress '2000::/3','fc00::/7' | Out-Null;"
                ));
            }
            // DNS leak protection: Windows asks the DNS server of every adapter at once and may take the answer
            // of the ISP (poisoned / block page). Only the tunnel's virtual DNS may answer.
            for p in ["UDP", "TCP"] {
                s.push_str(&format!(
                    "New-NetFirewallRule -DisplayName 'X VPN DNS block {p}' -Group '{GROUP}' -Direction Outbound -Action Block -Profile Any -InterfaceAlias $a -Protocol {p} -RemotePort 53 | Out-Null;"
                ));
            }
        }
        let _ = ps(&s);
    }

    pub fn kill_switch_on(_tun: &str, bypass: &[String]) -> Result<(), String> {
        let mut allowed = lan_ranges();
        allowed.extend(v4_ranges(bypass));
        let ranges: Vec<String> = complement(&allowed)
            .into_iter()
            .map(|(a, b)| if a == b { Ipv4Addr::from(a).to_string() } else { format!("{}-{}", Ipv4Addr::from(a), Ipv4Addr::from(b)) })
            .map(|r| format!("'{r}'"))
            .collect();
        if ranges.is_empty() {
            return Ok(());
        }
        let s = format!(
            "$ErrorActionPreference='Stop'; \
             if (@(Get-NetFirewallProfile -All | Where-Object {{ $_.Enabled -eq 'False' }}).Count -gt 0) {{ throw 'Windows Firewall is turned off' }}; \
             {rm}{PHYS} \
             New-NetFirewallRule -DisplayName 'X VPN kill switch' -Group '{GROUP}' -Direction Outbound -Action Block -Profile Any -InterfaceAlias $a -RemoteAddress {list} | Out-Null",
            rm = remove("X VPN kill switch"),
            list = ranges.join(",")
        );
        ps(&s).map(|_| ())
    }

    pub fn kill_switch_off() {
        let _ = ps(&format!(
            "Get-NetFirewallRule -Group '{GROUP}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"
        ));
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod os {
    pub fn v6_block(_: bool, _: bool) {}
    pub fn kill_switch_on(_: &str, _: &[String]) -> Result<(), String> {
        Err("kill switch isn't implemented on this system".into())
    }
    pub fn kill_switch_off() {}
}

// ------------------------------------------------------------------------------------------- public

pub struct Guard {
    bypass_has_v6: bool,
}

impl Guard {
    /// Blocks IPv6 right away (before tun2proxy changes the routes) and leaves the marker.
    pub fn new(bypass: &[String]) -> Guard {
        write_marker();
        let bypass_has_v6 = bypass.iter().any(|b| matches!(parse_cidr(b), Some((IpAddr::V6(_), _))));
        v6(true, bypass_has_v6);
        Guard { bypass_has_v6 }
    }

    /// Fail-closed rules. Call after the tunnel device and routes exist.
    pub fn arm_kill_switch(&mut self, tun: &str, bypass: &[String]) -> Result<(), String> {
        os::kill_switch_on(tun, bypass)
    }
}

#[cfg(target_os = "linux")]
fn v6(on: bool, _keep: bool) {
    os::v6_block(on)
}

#[cfg(not(target_os = "linux"))]
fn v6(on: bool, keep: bool) {
    os::v6_block(on, keep)
}

fn undo(keep_v6: bool) {
    os::kill_switch_off();
    v6(false, keep_v6);
    remove_marker();
}

impl Drop for Guard {
    fn drop(&mut self) {
        undo(self.bypass_has_v6);
    }
}

/// `x-vpn-helper --cleanup`: removes whatever a dead helper left behind.
pub fn cleanup() {
    undo(false);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complement_covers_the_rest() {
        let c = complement(&[(10, 20), (15, 30), (u32::MAX, u32::MAX)]);
        assert_eq!(c, vec![(0, 9), (31, u32::MAX - 1)]);
    }

    #[test]
    fn ranges_from_cidr() {
        let r = v4_ranges(&["77.111.247.23/32".to_string(), "10.0.0.0/8".to_string(), "::1/128".to_string()]);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].0, r[0].1);
        assert_eq!(r[1], (0x0A00_0000, 0x0AFF_FFFF));
    }
}
