# One-button Tor client (Rust / Dioxus)

UI ported from musicxs (colors, glass blur, floating dock, motion blur). Engine: **Tor** with bridges.

## MITM / domain fronting — merged v25 profile (new in this revision)

`assets/mitm-domainfronting.json` merges the three upstream Xray profiles
(`MITM-DomainFronting-oob`, `-fragA`, `-fragB`, creator @patterniha) into one file:

* every outbound and routing rule from all three is kept (fragA/fragB tags get a suffix),
* the `xvpn` section is the plain-JSON part the Rust engine reads. It is a **complete routing
  table**, not just the three handshakes:
  * `lists`: ~380 concrete domains expanded from the geosite/geoip aliases the configs use
    (`google`, `fastly` [reddit/CNN/GitHub/PyPI/…], `meta`, `x`, `cloudflare`,
    `direct` [.ir/private/AI-CN/speedtest/IP-detectors/…], `block` [ads/DoH]).
  * `dns_hosts`: the redirect IP sets (`dns.redirect`, `cloudflare.redirect`, `x.redirect`,
    `fastly.redirect`) from the configs' `dns.hosts`.
  * `routing.routes`: ordered rules that choose, **per host**, the action (`block`, `direct`,
    `repack`), the benign `sni` (`fromMitM` = the original host), the `dns` mode (`doh`,
    `system`, or a redirect alias) and the preferred fragmentation `shape`
    (`oob` / `fragA` / `fragB` / `race`). `list:X`, `domain:X`, `full:X` and `*` are supported.
  * `upstream`: timeouts, DNS TTL, buffer size and the three shapes themselves
    (ClientHello split lengths/delays from the profiles).

You can add sites without rebuilding: create `<config>/x-vpn/mitm/profile.json` with the same
schema (copy the `xvpn` object from the asset). A malformed file falls back to the embedded one.

`src/engine/mitm/mod.rs` now:

* **routes every connection** through that table: ads/DoH and port 853 are dropped, domestic /
  private / speedtest / IP-check / Chinese-AI domains go straight out with the system resolver,
  and the rest are repacked with the group's DNS + SNI + shape. So many more sites open than
  with the old single benign-SNI path.
  **Unlisted / restricted sites** use the catch-all route: resolve the real IP via DoH, present
  `example.com` as SNI with a fragmented ClientHello (`fragA`), and keep the real HTTP Host.
  If that fails, it retries with the real SNI, then against the Cloudflare/Fastly redirect IPs
  (with the real SNI), before returning 502.
* gives the route's preferred shape an 80 ms head start, then races all three; the first
  handshake wins and is remembered, so repeat connects don't pay for the race again.
  If every shape fails on the normal DNS path, it retries the CDN redirect IPs
  (`cloudflare.redirect`, then `fastly.redirect`) — the `noResponseFallbackDialerProxy`
  behaviour of the Xray configs.
* **caches DNS** for 300 s across all shapes (was: a fresh DoH/system lookup per request),
  turns on `TCP_NODELAY`, uses buffered HTTP header reads instead of one byte at a time, and
  **reuses one upstream HTTP/1.1 connection** for all keep-alive requests on a client TLS
  connection (with `Content-Length` / chunked framing and `1xx` handling). A stale pooled
  connection is retried once on a fresh one.
* emulates the profile's TCP write shaping with an `AsyncWrite` wrapper: the first write
  (ClientHello) is split into the configured packet sizes with the configured pauses.
  The real TCP urgent pointer (`oob_urgent`) is opt-in because it needs `SO_OOBINLINE`
  on the far end; without it `oob` keeps the 43-byte first write + 30 ms pause.
* uses `rcgen` 0.14 (the old 0.13 API did not compile) and shares one upstream TLS config
  instead of rebuilding it per request.

**Android CA (no root):** the first MITM connect writes `ca.crt` into the app's files dir and
opens Android's own certificate installer through `KeyChain.createInstallIntent()` with
`EXTRA_X509` — the user confirms in the system dialog. A Settings → Type = MITM button
("Install MITM certificate") opens it again. The CA is a **user** CA: browsers and apps whose
network security config opts into user CAs (`<certificates src="user"/>`) accept our leaf certs.
Android 7+ apps that don't opt in cannot be made to trust a user CA without root/device-owner
enrolment — that is a platform rule, not an app bug. For those apps the engine now detects a
rejected/absent HTTP request after the MITM handshake and **falls back to a plain TCP tunnel**
(replaying the captured ClientHello to the real host), so they connect normally instead of
breaking with a certificate error. They just don't get the benign-SNI disguise.

Tests: `cargo test --bin x-vpn` (8 passed here, including per-site route/SNI/DNS/shape checks).
`cargo check` is clean apart from two pre-existing unused-import warnings in `engine/relay`.

## Status (read this)

Written without a Rust toolchain or network access to compile: **never compiled, never run**. Expect compiler
errors on the first `cargo check` (also in `helper/`). The external APIs it relies on were checked against the
published sources: tun2proxy 0.8.7 (`Args` via clap `try_parse_from`, `general_run_async`), dx 0.7.10
(`WRY_ANDROID_KOTLIN_FILES_OUT_DIR` hook), wintun 0.14.1 (SHA-256 pinned in CI). Still unverified: `dx bundle`
flags, the universal-APK merge, the exact Expert Bundle layout (`tor/libTor.so`, `tor/pluggable_transports/*`,
Android names guessed from Tor Browser's build scripts), that `useLegacyPackaging` patching matches dx's
generated `build.gradle.kts`, and the TUN setup/teardown on real machines. The TUN code changes routes and DNS
as root: test it in a VM first.

## What changed in this revision (still never compiled — run `cargo check` first)

- **Tabs / UI**: both screens stay mounted and cross-fade; blur filters, backdrop-filter, box-shadow animations and the
  SVG motion-blur helper (`mb.js`) are gone.
- **Cancel**: tapping the button while "Connecting…" aborts the attempt (`engine::cancel`), kills every Tor / lyrebird it
  started and undoes anything half-applied.
- **Bridges, every connect**: sources (your `bridges.txt`, bridges that worked before, the downloaded list, bundle
  built-ins) → up to 160 obfs4 bridges tested with a *real obfs4 handshake* in parallel through one lyrebird (`ptprobe.rs`)
  → Tor started on the 3 fastest at once, first at 100 % wins (data dirs seeded with the cached consensus).
  Plain TCP probing is only the fallback (webtunnel / vanilla). The old "ask the Tor Project, wait 6 s" step and the
  25 s "retry last route first" step no longer delay the connect.
- **Bridge list URL**: `remote.rs` downloads the scriptzteam obfs4 list (+ a jsDelivr mirror) in the background on every
  connect, filters junk (private IPs, 8.8.8.8, bad certs) and caches it. Add your own https URLs to `sources.txt`.
- **Speed**: obfs4 `iat-mode` is forced to 0 on the client, Tor padding off, more pending circuits, state saved on a
  graceful stop, the engine runtime has 4–8 threads instead of 2 (tun2proxy runs on it).

## TUN test fix (Tor stuck on "Testing the tunnel…")

- Traffic stage: the four IP targets are tried **in parallel**, first HTTP answer wins (was one after another, 8 s
  each, which a cold Tor circuit regularly exceeded).
- Page stage (check page): 20 s budget; only an explicit "not Tor" answer is fatal, an unreachable page keeps the
  tunnel (traffic + names already passed).
- Whole self-test capped at 100 s; every stage ticks the status line once a second; details in `tun-test.log`.
- Tor entry guards kept outside the tunnel: up to 40 instead of 8.
- Windows system proxy: written as plain `127.0.0.1:<http>` and read back; a mismatch is reported.
- Home, top left (connected only): the engine in use, HTTP / SOCKS5 gateway ports, the engine's own SOCKS port,
  and the Share-on-LAN toggle.

## Faster Tor / Opera, "try with Tor"

- **Tor, every connect**: the route of the last successful connect (plus two known-good backup bridges) is started
  at once, in parallel with the full bridge search; the first Tor at 100 % wins and the other is killed. Repeat
  connects take a few seconds.
- **Tor, fail-over**: the fastest tested bridges go into one torrc in groups of three (first = primary, two as
  backups); Tor bootstraps through whichever answers first and switches by itself if it dies. TUN mode keeps all of
  them outside the tunnel (`Instance::bridges`). Two groups race per round.
- **Tor options**: `CircuitStreamTimeout 30` and `KeepalivePeriod 30` (checked with `--verify-config` like the
  other sets, the three checks now run in parallel).
- **Opera**: the API address search returns after the first good answer (was: wait for every resolver), up to four
  API addresses are tried at the same time, regions are discovered in parallel, relay buffers are 64 KiB.
- **Opera cannot find its servers** (API blocked / DNS poisoned): the page shows "Can't get Opera's servers … try
  with Tor…", Tor is started, registration + server discovery are repeated through it, then Tor is shut down and
  Opera connects to the servers directly (only Opera stays). If the servers can't be reached directly the connect
  fails with a message saying so. The 4-hourly credential renewal goes out directly.

## In-app update

At launch (and again after each successful connect) the app asks `api.github.com/repos/amirh00sain/x-vpn/releases/latest`
and compares the tag with its own `CARGO_PKG_VERSION`. Only when the release is newer, a download button appears at the
top right; tapping it downloads the file for this platform and installs it. Through Tor's SOCKS5 port when connected,
else directly.

- **Linux** - needs the AppImage (`$APPIMAGE`): `XVPN-x86_64.AppImage` replaces the running file, then the app restarts.
- **Windows** - `XVPN-portable.exe` is swapped in place and the app restarts; if the folder isn't writable the
  installer (`XVPN-setup.exe`) is downloaded and started instead.
- **Android** - `XVPN-universal.apk` is downloaded by `XVpn.downloadApk` and installed through `PackageInstaller`
  (`InstallReceiver` opens the system confirmation dialog; `REQUEST_INSTALL_PACKAGES` is added by `build.rs`).
  **The APK must be signed with the same key as the installed one**: add the repo secrets `ANDROID_KEYSTORE_B64`
  (`base64 -w0 release.jks`), `ANDROID_KEYSTORE_PASSWORD` and optionally `ANDROID_KEY_ALIAS` / `ANDROID_KEY_PASSWORD`.
  Without them CI signs with a throw-away key and Android refuses the update.

Release assets are matched by file-name suffix (`.AppImage`, `-portable.exe`, `-setup.exe`, `.apk`), so keep those names.

## Modes

**System proxy (desktop)** - Tor's SOCKS5 listener on 127.0.0.1 is set as the system proxy: Windows registry +
WinINet refresh, GNOME gsettings, KDE `kioslaverc`. The previous settings are saved to a marker file and restored
on disconnect and after a crash (`recover()` at startup). `.ir` bypass works here (`*.ir` exclusion).

**TUN (desktop)** - needs administrator rights, so it runs in a separate helper (`helper/`, tun2proxy inside):

1. connect as usual (Tor up, verified), without any tunnel yet;
2. work out Tor's own addresses: bridge IP / webtunnel+meek hosts, or the entry guards (ControlPort) when direct;
3. start the helper elevated (Linux: `pkexec`, the helper is first copied to root-owned
   `/usr/local/lib/x-vpn/`; Windows: UAC through PowerShell). It calls back over a loopback socket with a token;
4. it creates the TUN device, routes everything into it except those addresses, and answers DNS with tun2proxy's
   virtual DNS (names are resolved by the Tor exit, no DNS leak);
5. the app tests the tunnel end to end (`check.torproject.org` by name must say `IsTor:true`), else it tears down.

Closing the control socket (disconnect, or the app crashing) makes the helper restore routes/DNS and exit.

**Android** - `VpnService` (`android/XVpn.kt`) only creates the TUN interface; the whole app is excluded from
the VPN (`addDisallowedApplication`), so Tor and its transports keep their own path. The fd goes to tun2proxy in the
app process, which forwards to Tor's SOCKS5 listener. No system proxy is set anywhere: the proxy only listens.
`libTor.so`, `libLyrebird.so`, ... are injected into the APK by CI (`lib/<abi>/`) and executed from
`nativeLibraryDir`. No Moat API on Android (bridges: `bridges.txt`, the bundle's `pt_config.json`).

## Limits of TUN on desktop (by design, not bugs)

- **No Snowflake**: Tor's connections can only be kept out of the tunnel by destination IP; Snowflake talks to
  random WebRTC peers. TUN mode skips it (use system-proxy mode, or obfs4/webtunnel bridges). Android has no such
  limit (whole-app exclusion).
- **webtunnel / meek**: the host is resolved before the tunnel starts and bypassed by IP. If the CDN returns other
  addresses later, or the bridge connection drops and is re-resolved through the tunnel, it can stall until you
  reconnect. obfs4 / plain bridges and direct (guards) don't have this problem.
- **IPv6** is not tunnelled: Linux black-holes it while TUN is up (`ip -6 route add blackhole`), Windows does not
  (possible leak). UDP other than DNS is dropped (Tor has no UDP), so QUIC falls back to TCP.
- `.ir` bypass is system-proxy only.
- If the helper is killed with SIGKILL / power loss, Linux can keep a bind-mounted `/etc/resolv.conf` and the IPv6
  black-hole routes until reboot (`sudo umount /etc/resolv.conf`, `sudo ip -6 route flush type blackhole`).
- Android: if the user revokes the VPN from system settings the app isn't told (no state callback yet).

## Build

CI downloads Tor Expert Bundle `TOR_BUNDLE` (16.0.3, tor 0.4.9.17 when written) from dist.torproject.org and
embeds it. Checksums/signatures of that download are **not** verified yet. Locally:

```bash
# desktop with TUN: cargo build --release --manifest-path helper/Cargo.toml, then run with
# X_VPN_HELPER=helper/target/release/x-vpn-helper (or copy it next to the exe)
cargo install dioxus-cli --version 0.7.10 --locked
dx serve --platform desktop --features demo        # UI preview, routes nothing
# real engine, without embedding: put the unpacked bundle somewhere and
X_VPN_TOR_DIR=/path/to/bundle dx serve --platform desktop
# embedding: save the .tar.gz as sidecar/tor-bundle.tar.gz, then add --features embed-tor
```

Your own bridges: `<config>/x-vpn/bridges.txt`, one per line (from bridges.torproject.org, Tor Browser, Orbot).

## Not done

- Meek-fronted access to the circumvention API (Tor Browser does this); here it is direct, or through Tor after connecting.
- Download-speed measurement and bridge switching: only time-to-first-stream and NEWNYM.
- Hyprland etc.: no `gsettings`, so system-proxy mode only reports the SOCKS5 address (use TUN there).
- macOS, a polkit policy for a nicer prompt, TUN kill-switch / state callbacks.

## Layout

```
src/main.rs            UI: App (dock), HomeTab, SettingsTab, Row
src/engine/mod.rs      Prefs, Status, connect/disconnect/recover, own tokio runtime, desktop + Android flows
src/engine/session.rs  route search (bridges, race, snowflake/meek), verify through SOCKS
src/engine/sysproxy.rs system proxy with save/restore (Windows / GNOME / KDE)
src/engine/tun.rs      desktop TUN: bypass list, helper control socket, end-to-end test
src/engine/helper.rs   stage + elevate the helper (pkexec / UAC)
src/engine/tun_android.rs  TUN fd -> tun2proxy
helper/                elevated tun2proxy runner (own crate, embedded by CI)
android/XVpn.kt    VpnService + consent activity; build.rs injects it into dx's Gradle project
src/engine/tor.rs      find binaries, torrc, spawn tor, bootstrap %, ControlPort NEWNYM
src/engine/bundle.rs   unpack embedded Expert Bundle, read pt_config.json bridges
src/engine/moat.rs     circumvention API client (direct or via Tor)
src/engine/bridges.rs  bridge parsing + parallel probe
src/engine/socks.rs    tiny SOCKS5 client for the post-connect check
src/engine/store.rs    config dir, data dirs, last route, bridge sources
bridges/builtin.txt    optional extra built-in bridges (empty template)
```
