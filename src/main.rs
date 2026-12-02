use dioxus::prelude::*;
use std::sync::atomic::{AtomicU64, Ordering};

mod applog;
mod engine;
#[cfg(feature = "desktop")]
mod ipc;
mod platform;

use engine::{AScan, AetherProto, AutoRow, AutoState, Kind, Prefs, Reg, Release, ScanBest, Status};

// The stylesheet is compiled into the executable. `asset!()` would put it in an `assets/` folder next to the
// exe, and the portable exe / AppImage copy only the binary, which left the app completely unstyled.
const MAIN_CSS: &str = include_str!("../assets/main.css");

/// Wheel-to-horizontal (eased) and mouse drag for the `#locs` row, plus `xvLocCenter()` to glide to the active chip.
const LOCS_JS: &str = r#"(function(){
if(window.__xvLocs)return;window.__xvLocs=1;
var tgt=null,raf=0,drag=null,moved=false;
function row(){return document.getElementById('locs')}
function clamp(e,v){return Math.max(0,Math.min(e.scrollWidth-e.clientWidth,v))}
function step(){var e=row();if(!e||tgt===null){raf=0;return}
 var d=tgt-e.scrollLeft;if(Math.abs(d)<.4){e.scrollLeft=tgt;tgt=null;raf=0;return}
 e.scrollLeft+=d*.16;raf=requestAnimationFrame(step)}
function go(e,v){tgt=clamp(e,v);if(!raf)raf=requestAnimationFrame(step)}
document.addEventListener('wheel',function(ev){var e=ev.target.closest&&ev.target.closest('#locs');if(!e||ev.ctrlKey)return;
 if(e.scrollWidth<=e.clientWidth)return;ev.preventDefault();
 var k=ev.deltaMode===1?34:ev.deltaMode===2?e.clientWidth:1;
 var d=(Math.abs(ev.deltaX)>Math.abs(ev.deltaY)?ev.deltaX:ev.deltaY)*k;
 go(e,(tgt===null?e.scrollLeft:tgt)+d)},{passive:false});
document.addEventListener('pointerdown',function(ev){if(ev.pointerType!=='mouse'||ev.button!==0)return;
 var e=ev.target.closest&&ev.target.closest('#locs');if(!e)return;
 drag={e:e,x:ev.clientX,l:e.scrollLeft};moved=false;tgt=null});
document.addEventListener('pointermove',function(ev){if(!drag)return;var d=ev.clientX-drag.x;
 if(Math.abs(d)>5){moved=true;drag.e.classList.add('drag')}
 if(moved)drag.e.scrollLeft=clamp(drag.e,drag.l-d)});
function end(){if(!drag)return;drag.e.classList.remove('drag');drag=null}
document.addEventListener('pointerup',end);document.addEventListener('pointercancel',end);
document.addEventListener('click',function(ev){if(moved){ev.stopPropagation();ev.preventDefault();moved=false}},true);
window.xvLocCenter=function(){var e=row();if(!e)return;var a=e.querySelector('.loc.on');if(!a)return;
 go(e,a.offsetLeft-(e.clientWidth-a.offsetWidth)/2)};
setTimeout(function(){window.xvLocCenter&&window.xvLocCenter()},60);
})()"#;

/// Light / dark theme. `xvThemeToggle()` flips it and remembers the choice.
/// No View Transitions on purpose: `document.startViewTransition` snapshots the whole window into big textures
/// and crashes WebKitGTK / some WebView2 builds (and lags badly full screen). Instead only the colour tokens
/// cross-fade for a very short time (class `tt`, see main.css), which is cheap and crash-free.
const THEME_JS: &str = r#"(function(){
if(window.xvThemeToggle)return;
var root=document.documentElement,busy=false;
function set(t){root.setAttribute('data-theme',t);try{localStorage.setItem('xvtheme',t)}catch(e){}}
try{var s=localStorage.getItem('xvtheme');if(s==='light'||s==='dark')root.setAttribute('data-theme',s);else root.setAttribute('data-theme','dark')}catch(e){root.setAttribute('data-theme','dark')}
window.xvThemeToggle=function(){
 if(busy)return;busy=true;
 var t=root.getAttribute('data-theme')==='light'?'dark':'light';
 var calm=false;try{calm=matchMedia('(prefers-reduced-motion:reduce)').matches}catch(e){}
 if(!calm)root.classList.add('tt');
 requestAnimationFrame(function(){
  set(t);
  setTimeout(function(){root.classList.remove('tt');busy=false},calm?0:380);
 });
};
})()"#;

/// The tray icon (32x32 RGBA, from icons/32x32.png).
#[cfg(feature = "desktop")]
const TRAY_RGBA: &[u8] = include_bytes!("../icons/tray32.rgba");

// Icons (Material "settings", Simple Icons Telegram / GitHub, musicxs "home")
const I_HOME: &str = "M3 11.5 12 4l9 7.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z";
const I_GEAR: &str = "M19.14 12.94c.04-.3.06-.61.06-.94 0-.32-.02-.64-.07-.94l2.03-1.58a.49.49 0 0 0 .12-.61l-1.92-3.32a.488.488 0 0 0-.59-.22l-2.39.96c-.5-.38-1.03-.7-1.62-.94l-.36-2.54a.484.484 0 0 0-.48-.41h-3.84c-.24 0-.43.17-.47.41l-.36 2.54c-.59.24-1.13.57-1.62.94l-2.39-.96c-.22-.08-.47 0-.59.22L2.74 8.87c-.12.21-.08.47.12.61l2.03 1.58c-.05.3-.09.63-.09.94s.02.64.07.94l-2.03 1.58a.49.49 0 0 0-.12.61l1.92 3.32c.12.22.37.29.59.22l2.39-.96c.5.38 1.03.7 1.62.94l.36 2.54c.05.24.24.41.48.41h3.84c.24 0 .44-.17.47-.41l.36-2.54c.59-.24 1.13-.56 1.62-.94l2.39.96c.22.08.47 0 .59-.22l1.92-3.32c.12-.22.07-.47-.12-.61l-2.01-1.58zM12 15.6c-1.98 0-3.6-1.62-3.6-3.6s1.62-3.6 3.6-3.6 3.6 1.62 3.6 3.6-1.62 3.6-3.6 3.6z";
const I_LOG: &str = "M20 4H4a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2zm0 14H4V8h16v10zm-2-1h-6v-2h6v2zM7.5 17l-1.41-1.41L8.67 13l-2.58-2.59L7.5 9l4 4-4 4z";
const I_SCAN: &str = "M15.5 14h-.79l-.28-.27A6.47 6.47 0 0 0 16 9.5 6.5 6.5 0 1 0 9.5 16c1.61 0 3.09-.59 4.23-1.57l.27.28v.79l5 4.99L20.49 19l-4.99-5zm-6 0C7.01 14 5 11.99 5 9.5S7.01 5 9.5 5 14 7.01 14 9.5 11.99 14 9.5 14z";
const I_SUPPORT: &str = "M12 1c-4.97 0-9 4.03-9 9v7c0 1.66 1.34 3 3 3h3v-8H5v-2c0-3.87 3.13-7 7-7s7 3.13 7 7v2h-4v8h4v1h-7v2h6c1.66 0 3-1.34 3-3V10c0-4.97-4.03-9-9-9z";
const I_TG: &str = "M11.944 0A12 12 0 0 0 0 12a12 12 0 0 0 12 12 12 12 0 0 0 12-12A12 12 0 0 0 12 0a12 12 0 0 0-.056 0zm4.962 7.224c.1-.002.321.023.465.14a.506.506 0 0 1 .171.325c.016.093.036.306.02.472-.18 1.898-.962 6.502-1.36 8.627-.168.9-.499 1.201-.82 1.23-.696.065-1.225-.46-1.9-.902-1.056-.693-1.653-1.124-2.678-1.8-1.185-.78-.417-1.21.258-1.91.177-.184 3.247-2.977 3.307-3.23.007-.032.014-.15-.056-.212s-.174-.041-.249-.024c-.106.024-1.793 1.14-5.061 3.345-.48.33-.913.49-1.302.48-.428-.008-1.252-.241-1.865-.44-.752-.245-1.349-.374-1.297-.789.027-.216.325-.437.893-.663 3.498-1.524 5.83-2.529 6.998-3.014 3.332-1.386 4.025-1.627 4.476-1.635z";
const I_GH: &str = "M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12";

const TG_URL: &str = "https://t.me/amirh00sain";
const GH_URL: &str = "https://github.com/amirh00sain";
const SUPPORT_URL: &str = "https://t.me/spider_vpn1";

#[derive(Clone, PartialEq)]
enum Msg {
    None,
    Info(String),
    Err(String),
}

/// In-app update: `None` = latest version (no button), `Ready` = a newer release exists (button shown),
/// `Busy` = downloading / installing.
#[derive(Clone, PartialEq)]
enum Upd {
    None,
    Ready(Release),
    Busy,
}

/// Scan tab state.
#[derive(Clone, PartialEq)]
enum ScanUi {
    Idle,
    Busy(String),
    Done(String),
    Err(String),
}

/// Public IP shown under the connect button.
#[derive(Clone, PartialEq)]
enum IpUi {
    None,
    Loading,
    Ok(String),
    Fail,
}

/// Bumped for every IP lookup, so a lookup of an earlier connection can't overwrite a newer one.
static IP_GEN: AtomicU64 = AtomicU64::new(0);

/// "1.2 MB/s" from bytes per second.
fn rate(bps: u64) -> String {
    let b = bps as f64;
    if b < 1024.0 {
        format!("{bps} B/s")
    } else if b < 1024.0 * 1024.0 {
        format!("{:.1} KB/s", b / 1024.0)
    } else {
        format!("{:.2} MB/s", b / 1024.0 / 1024.0)
    }
}

/// Reads the public IP through the engine (a few tries: the first circuit can be slow).
fn fetch_ip(ctx: Ctx) {
    let Ctx { status, mut ip, .. } = ctx;
    let gen = IP_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    ip.set(IpUi::Loading);
    spawn(async move {
        for _ in 0..3 {
            let res = engine::public_ip().await;
            if IP_GEN.load(Ordering::SeqCst) != gen || *status.peek() != Status::On {
                return;
            }
            if let Ok(s) = res {
                ip.set(IpUi::Ok(s));
                return;
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
        if IP_GEN.load(Ordering::SeqCst) == gen {
            ip.set(IpUi::Fail);
        }
    });
}

/// Bumped when a scan is cancelled, so the cancelled task stays silent.
static SCAN_GEN: AtomicU64 = AtomicU64::new(0);

/// Shared UI state (all `Signal`s are `Copy`).
#[derive(Clone, Copy)]
struct Ctx {
    status: Signal<Status>,
    msg: Signal<Msg>,
    progress: Signal<String>,
    prefs: Signal<Prefs>,
    upd: Signal<Upd>,
    upd_note: Signal<String>,
    scan: Signal<ScanUi>,
    scan_best: Signal<Option<ScanBest>>,
    /// Scan sub-tabs: 0 WireGuard, 1 MASQUE, 2 Tor (`scan` / `scan_best` above are the Tor ones).
    scan_wg: Signal<ScanUi>,
    scan_mq: Signal<ScanUi>,
    best_wg: Signal<Option<ScanBest>>,
    best_mq: Signal<Option<ScanBest>>,
    stab: Signal<usize>,
    /// Aether registration state (Settings pills).
    reg: Signal<Reg>,
    /// Auto type: the methods that are being tested / are ready.
    auto: Signal<Vec<AutoRow>>,
    ip: Signal<IpUi>,
    /// (upload, download) in bytes per second
    speed: Signal<(u64, u64)>,
    /// Saved settings are loaded (commands from the tray / command line wait for it).
    ready: Signal<bool>,
    /// The Log tab's entries (copied from `applog` while the Log setting is on).
    logs: Signal<Vec<applog::Entry>>,
}

/// AppImage only: the CI step "Make the AppImage distro-independent" rewrites the absolute `/usr`
/// paths inside the bundled libwebkit2gtk to relative ones (`././`), so WebKit finds its helper
/// processes (WebKitNetworkProcess, ...) inside the AppImage no matter where the host distro keeps
/// them. Relative paths resolve against the cwd, so start in `<AppDir>/usr`.
#[cfg(all(feature = "desktop", target_os = "linux"))]
fn enter_appdir() {
    let Ok(exe) = std::env::current_exe() else { return };
    let Some(bin) = exe.parent() else { return };
    let Some(usr) = bin.parent() else { return };
    if bin.file_name().is_some_and(|n| n == "bin")
        && usr.join("lib/x86_64-linux-gnu/webkit2gtk-4.1/WebKitNetworkProcess").exists()
    {
        let _ = std::env::set_current_dir(usr);
    }
}

fn main() {
    #[cfg(all(feature = "desktop", target_os = "linux"))]
    enter_appdir();
    #[cfg(feature = "desktop")]
    {
        // A copy is already running (tray / launcher action / second click): hand it the command and leave.
        let cmd = ipc::command_from_args();
        if ipc::forward(&cmd) {
            return;
        }
        // Nothing is running, so there is nothing to disconnect or quit.
        if cmd == "disconnect" || cmd == "quit" {
            return;
        }
        ipc::push_list(&cmd);
    }
    #[cfg(feature = "desktop")]
    {
        use dioxus::desktop::{Config, LogicalSize, WindowBuilder, WindowCloseBehaviour};
        dioxus::LaunchBuilder::desktop()
            .with_cfg(
                // Closing the window hides it; while the VPN is on the app keeps running (tray icon). With the VPN off
                // a hidden window means the app is done, see `use_desktop`.
                Config::new().with_menu(None).with_close_behaviour(WindowCloseBehaviour::WindowHides).with_window(
                    WindowBuilder::new()
                        .with_title("X VPN")
                        .with_inner_size(LogicalSize::new(440.0, 780.0))
                        .with_min_inner_size(LogicalSize::new(360.0, 600.0)),
                ),
            )
            .launch(App);
    }
    #[cfg(not(feature = "desktop"))]
    dioxus::launch(App);
}

/// Bumped every time a running connect is cancelled, so the cancelled task knows to stay silent.
static CANCEL_GEN: AtomicU64 = AtomicU64::new(0);

/// Connect / disconnect. While connecting, a tap cancels the attempt.
fn toggle(ctx: Ctx) {
    let Ctx { mut status, mut msg, mut progress, prefs, scan, scan_wg, scan_mq, .. } = ctx;
    let busy = |s: &ScanUi| matches!(s, ScanUi::Busy(_));
    if status() == Status::Off && (busy(&scan.peek()) || busy(&scan_wg.peek()) || busy(&scan_mq.peek())) {
        msg.set(Msg::Err("A scan is running. Wait for it, or tap Cancel in the Scan tab.".into()));
        return;
    }
    match status() {
        Status::Connecting => {
            CANCEL_GEN.fetch_add(1, Ordering::SeqCst);
            spawn(async move {
                progress.set("Stopping…".to_string());
                engine::cancel().await;
                msg.set(Msg::None);
                status.set(Status::Off);
            });
        }
        Status::On => {
            spawn(async move {
                engine::disconnect().await;
                msg.set(Msg::None);
                status.set(Status::Off);
            });
        }
        Status::Off => {
            status.set(Status::Connecting);
            msg.set(Msg::None);
            let p = prefs();
            let gen = CANCEL_GEN.load(Ordering::SeqCst);
            spawn(async move {
                let say = move |s: String| {
                    let mut pr = progress;
                    pr.set(s);
                };
                let res = engine::connect(p, &say).await;
                // Cancelled meanwhile: cancel() already reset the UI, don't touch it.
                if CANCEL_GEN.load(Ordering::SeqCst) != gen {
                    return;
                }
                match res {
                    Ok(note) => {
                        msg.set(Msg::Info(note));
                        status.set(Status::On);
                        check_update(ctx);
                    }
                    Err(e) if e == engine::CANCELLED => {}
                    Err(e) => {
                        msg.set(Msg::Err(e));
                        status.set(Status::Off);
                    }
                }
            });
        }
    }
}

/// The Aether selector on Home. Picking another transport saves it; while connected, the tunnel is restarted with it.
fn set_aether_mode(ctx: Ctx, m: AetherProto) {
    let Ctx { mut prefs, mut status, mut msg, .. } = ctx;
    if status() == Status::Connecting {
        return;
    }
    let mut n = prefs();
    if n.aether_proto == m {
        return;
    }
    n.aether_proto = m;
    prefs.set(n);
    save(n);
    if status() == Status::On {
        spawn(async move {
            engine::disconnect().await;
            msg.set(Msg::None);
            status.set(Status::Off);
            toggle(ctx);
        });
    }
}

/// One command from the tray menu, the command line or a second launch (see ipc.rs).
#[cfg(feature = "desktop")]
fn run_cmd(ctx: Ctx, cmd: &str) {
    let mut prefs = ctx.prefs;
    let status = *ctx.status.peek();
    match cmd {
        "show" => {
            let w = dioxus::desktop::window();
            w.set_visible(true);
            w.set_minimized(false);
            w.set_focus();
        }
        "connect" => {
            if status == Status::Off {
                toggle(ctx);
            }
        }
        "disconnect" => {
            if status != Status::Off {
                toggle(ctx);
            }
        }
        "toggle" => toggle(ctx),
        "quit" => {
            spawn(async move {
                match status {
                    Status::Connecting => engine::cancel().await,
                    Status::On => engine::disconnect().await,
                    Status::Off => {}
                }
                ipc::cleanup();
                std::process::exit(0);
            });
        }
        c => {
            if let Some(k) = c.strip_prefix("type:").and_then(Kind::parse) {
                let mut n = prefs();
                n.kind = k;
                prefs.set(n);
                save(n);
            }
        }
    }
}

/// Linux: is a StatusNotifier host running (Waybar's `tray` module, KDE, GNOME's AppIndicator extension, ...)?
/// `None` = can't tell (no gdbus / dbus-send / busctl). Hyprland has no tray of its own, so without a bar that
/// provides one the icon has nowhere to go; the window then hides with nothing to bring it back (see `use_desktop`).
#[cfg(all(feature = "desktop", target_os = "linux"))]
fn tray_host() -> Option<bool> {
    use std::process::{Command, Stdio};
    const NAME: &str = "org.kde.StatusNotifierWatcher";
    let run = |prog: &str, args: &[&str]| -> Option<String> {
        let o = Command::new(prog).args(args).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
        o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
    };
    if let Some(o) = run(
        "gdbus",
        &["call", "--session", "--dest", "org.freedesktop.DBus", "--object-path", "/org/freedesktop/DBus", "--method", "org.freedesktop.DBus.NameHasOwner", NAME],
    ) {
        return Some(o.contains("true"));
    }
    let arg = format!("string:{NAME}");
    if let Some(o) = run(
        "dbus-send",
        &["--session", "--print-reply", "--dest=org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus.NameHasOwner", &arg],
    ) {
        return Some(o.contains("true"));
    }
    run("busctl", &["--user", "--no-legend", "list"]).map(|o| o.contains(NAME))
}

/// Assume a tray exists until `tray_host` says otherwise.
#[cfg(all(feature = "desktop", target_os = "linux"))]
static TRAY_HOST: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// The window was hidden while connected but no tray can bring it back: say how to get it back (best effort).
#[cfg(all(feature = "desktop", target_os = "linux"))]
fn hint_no_tray() {
    let _ = std::process::Command::new("notify-send")
        .args([
            "-a",
            "X VPN",
            "X VPN is still running",
            "No system tray found. Run `x-vpn` to show the window, `x-vpn --toggle` to connect / disconnect, `x-vpn --quit` to quit.",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

/// Desktop only: tray icon (Show / Connect / Disconnect / Type / Quit), the single-instance command socket, and the
/// background rule: the window only hides when closed, and once the VPN is off a hidden app ends.
#[cfg(feature = "desktop")]
fn use_desktop(ctx: Ctx) {
    use dioxus::desktop::{
        muda::{Menu, MenuItem, PredefinedMenuItem, Submenu},
        trayicon::{init_tray_icon, DioxusTrayIcon},
        use_tray_menu_event_handler,
    };

    // The tray menu. If the system has no tray support (missing appindicator library) this stays `None` and the app
    // simply works without it; starting the app again still brings the window back.
    let _tray = use_hook(|| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let item = |id: &str, text: &str| MenuItem::with_id(id, text, true, None);
            let menu = Menu::new();
            let types = Submenu::new("Type", true);
            for k in Kind::ALL.into_iter().filter(|k| *k != Kind::Direct) {
                let _ = types.append(&item(&format!("type:{}", k.name().to_ascii_lowercase()), k.name()));
            }
            let _ = menu.append(&item("show", "Open X VPN"));
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&item("connect", "Connect"));
            let _ = menu.append(&item("disconnect", "Disconnect"));
            let _ = menu.append(&types);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&item("quit", "Quit"));
            let icon = DioxusTrayIcon::from_rgba(TRAY_RGBA.to_vec(), 32, 32).ok();
            std::rc::Rc::new(init_tray_icon(menu, icon))
        }))
        .map_err(|_| eprintln!("x-vpn: no tray icon (libayatana-appindicator3 / libappindicator3 can't be loaded)"))
        .ok()
    });
    use_tray_menu_event_handler(move |ev| ipc::push(ev.id.0.clone()));

    use_future(move || async move {
        ipc::serve().await;
    });

    // Commands (wait until the saved settings are in, so "type:" and "connect" act on the real preferences).
    use_future(move || async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            if !*ctx.ready.peek() {
                continue;
            }
            while let Some(c) = ipc::pop() {
                run_cmd(ctx, &c);
            }
        }
    });

    // Closing the window only hides it. Connected: keep running in the background. VPN off + hidden: nothing left to do.
    // Without a tray host (Hyprland without a bar's tray module) nothing could bring a hidden window back, so a
    // notification says how; the tray host is re-checked every few seconds (a bar started later is picked up, the
    // appindicator library attaches to it by itself).
    use_future(move || async move {
        let mut tick = 0u32;
        let mut was_visible = true;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            tick += 1;
            #[cfg(target_os = "linux")]
            if tick % 5 == 1 {
                if let Ok(Some(h)) = tokio::task::spawn_blocking(tray_host).await {
                    TRAY_HOST.store(h, std::sync::atomic::Ordering::Relaxed);
                }
            }
            if !*ctx.ready.peek() {
                continue;
            }
            let visible = dioxus::desktop::window().is_visible();
            let status = *ctx.status.peek();
            if status == Status::Off && !visible {
                ipc::cleanup();
                std::process::exit(0);
            }
            #[cfg(target_os = "linux")]
            if was_visible && !visible && status != Status::Off && !TRAY_HOST.load(std::sync::atomic::Ordering::Relaxed) {
                hint_no_tray();
            }
            was_visible = visible;
        }
    });
}

#[cfg(not(feature = "desktop"))]
fn use_desktop(_: Ctx) {}

fn slot(ctx: Ctx, i: usize) -> (Signal<ScanUi>, Signal<Option<ScanBest>>) {
    match i {
        0 => (ctx.scan_wg, ctx.best_wg),
        1 => (ctx.scan_mq, ctx.best_mq),
        _ => (ctx.scan, ctx.scan_best),
    }
}

/// Scan tab button of sub-tab `i` (0 WireGuard, 1 MASQUE, 2 Tor): one tap scans and saves the fastest endpoint /
/// bridge; a tap while it runs cancels. Only one scan runs at a time.
fn start_scan(ctx: Ctx, i: usize) {
    let status = ctx.status;
    let (mut scan, mut best) = slot(ctx, i);
    if matches!(*scan.peek(), ScanUi::Busy(_)) {
        SCAN_GEN.fetch_add(1, Ordering::SeqCst);
        spawn(async move {
            engine::scan_cancel().await;
            scan.set(ScanUi::Idle);
        });
        return;
    }
    if (0..3).any(|k| matches!(*slot(ctx, k).0.peek(), ScanUi::Busy(_))) {
        scan.set(ScanUi::Err("Another scan is running. Wait for it or cancel it first.".into()));
        return;
    }
    if *status.peek() != Status::Off {
        scan.set(ScanUi::Err("Disconnect first: the scan has to use your normal connection.".into()));
        return;
    }
    let gen = SCAN_GEN.load(Ordering::SeqCst);
    scan.set(ScanUi::Busy("Preparing…".into()));
    spawn(async move {
        let say = move |s: String| {
            if SCAN_GEN.load(Ordering::SeqCst) == gen {
                let mut sc = scan;
                sc.set(ScanUi::Busy(s));
            }
        };
        let res = match i {
            2 => engine::scan(&say).await.map(|s| (s.best, format!("{} tested · {} answered", s.tested, s.alive))),
            0 => engine::scan_aether(AScan::Wg, &say).await,
            _ => engine::scan_aether(AScan::Masque, &say).await,
        };
        if SCAN_GEN.load(Ordering::SeqCst) != gen {
            return;
        }
        match res {
            Ok((b, note)) => {
                best.set(Some(b));
                scan.set(ScanUi::Done(note));
            }
            Err(e) if e == engine::CANCELLED => scan.set(ScanUi::Idle),
            Err(e) => scan.set(ScanUi::Err(e)),
        }
    });
}

/// Asks GitHub for the newest release. Shows the update button only if it is newer than this build.
/// Runs at launch and again after a successful connect (GitHub may be unreachable until Tor is up).
fn check_update(ctx: Ctx) {
    let Ctx { mut upd, .. } = ctx;
    spawn(async move {
        if matches!(*upd.peek(), Upd::Busy) {
            return;
        }
        match engine::update_check().await {
            Ok(Some(rel)) => {
                if !matches!(*upd.peek(), Upd::Busy) {
                    upd.set(Upd::Ready(rel));
                }
            }
            Ok(None) => {
                if !matches!(*upd.peek(), Upd::Busy) {
                    upd.set(Upd::None);
                }
            }
            Err(_) => {}
        }
    });
}

/// The download button was tapped: download + install. On desktop the app restarts itself when it is done.
fn start_update(ctx: Ctx) {
    let Ctx { mut upd, mut msg, mut upd_note, .. } = ctx;
    let Upd::Ready(rel) = (*upd.peek()).clone() else { return };
    upd.set(Upd::Busy);
    msg.set(Msg::None);
    upd_note.set("Starting the update…".to_string());
    spawn(async move {
        let say = move |s: String| {
            let mut n = upd_note;
            n.set(s);
        };
        match engine::update_install(rel.clone(), &say).await {
            Ok(note) => upd_note.set(note),
            Err(e) => {
                upd_note.set(String::new());
                msg.set(Msg::Err(format!("Update failed: {e}")));
            }
        }
        upd.set(Upd::Ready(rel));
    });
}

fn save(p: Prefs) {
    let _ = document::eval(&format!("localStorage.setItem('ovpn','{}')", p.encode()));
}

#[component]
fn App() -> Element {
    let mut tab = use_signal(|| 0usize);
    let ctx = use_context_provider(|| Ctx {
        status: Signal::new(Status::Off),
        msg: Signal::new(Msg::None),
        progress: Signal::new(String::new()),
        prefs: Signal::new(Prefs::default()),
        upd: Signal::new(Upd::None),
        upd_note: Signal::new(String::new()),
        scan: Signal::new(ScanUi::Idle),
        scan_best: Signal::new(None),
        scan_wg: Signal::new(ScanUi::Idle),
        scan_mq: Signal::new(ScanUi::Idle),
        best_wg: Signal::new(None),
        best_mq: Signal::new(None),
        stab: Signal::new(2),
        reg: Signal::new(Reg::default()),
        auto: Signal::new(Vec::new()),
        ip: Signal::new(IpUi::None),
        speed: Signal::new((0, 0)),
        ready: Signal::new(false),
        logs: Signal::new(Vec::new()),
    });

    // Load saved prefs, then honour "connect on launch".
    use_future(move || async move {
        engine::recover(); // undo a system proxy left behind by a crashed run
        // the webview knows the time zone: the Log tab shows local time
        let mut tz = document::eval("dioxus.send(String(new Date().getTimezoneOffset()))");
        if let Ok(m) = tz.recv::<String>().await {
            if let Ok(m) = m.parse::<i64>() {
                applog::set_utc_offset_minutes(-m);
            }
        }
        applog::info("app", format!("X VPN {} started", env!("CARGO_PKG_VERSION")));
        let mut ev = document::eval("dioxus.send(localStorage.getItem('ovpn')||'')");
        if let Ok(s) = ev.recv::<String>().await {
            if let Some(p) = Prefs::decode(&s) {
                let mut prefs = ctx.prefs;
                prefs.set(p);
            }
        }
        let mut best = ctx.scan_best;
        best.set(engine::scan_saved());
        let (mut bw, mut bm, mut reg) = (ctx.best_wg, ctx.best_mq, ctx.reg);
        bw.set(engine::scan_saved_aether(AScan::Wg));
        bm.set(engine::scan_saved_aether(AScan::Masque));
        // first launch: register Aether (MASQUE, WireGuard) and Psiphon in the background
        engine::aether_prepare(None);
        reg.set(engine::aether_status());
        check_update(ctx);
        if ctx.prefs.peek().auto_connect {
            toggle(ctx);
        }
        let mut ready = ctx.ready;
        ready.set(true);
    });

    // Light / dark theme: apply the saved one, and define the toggle.
    use_future(move || async move {
        let _ = document::eval(THEME_JS);
    });

    use_desktop(ctx);

    // The location row: mouse wheel scrolls it sideways (eased), a mouse can drag it, touch is native.
    use_future(move || async move {
        let _ = document::eval(LOCS_JS);
    });

    // While connected, notice an engine that died on its own (the kill switch keeps traffic blocked).
    use_future(move || async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            if *ctx.status.peek() == Status::On {
                if let Some(m) = engine::health(*ctx.prefs.peek()) {
                    let (mut status, mut msg) = (ctx.status, ctx.msg);
                    msg.set(Msg::Err(m));
                    status.set(Status::Off);
                }
            }
        }
    });

    // Once a second while connected: speed from the traffic meter's byte counters; the IP lookup starts when the
    // connection comes up.
    use_future(move || async move {
        let mut last = (0u64, 0u64);
        let mut was_on = false;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            let on = *ctx.status.peek() == Status::On;
            let (mut speed, mut ip) = (ctx.speed, ctx.ip);
            if on {
                let cur = engine::traffic();
                if !was_on {
                    was_on = true;
                    last = cur;
                    speed.set((0, 0));
                    fetch_ip(ctx);
                } else {
                    speed.set((cur.0.saturating_sub(last.0), cur.1.saturating_sub(last.1)));
                    last = cur;
                }
            } else if was_on {
                was_on = false;
                IP_GEN.fetch_add(1, Ordering::SeqCst);
                speed.set((0, 0));
                ip.set(IpUi::None);
            }
        }
    });

    // The Log tab: copy the log buffer into the UI whenever it changed (only while the Log setting is on).
    use_future(move || async move {
        let mut seen = u64::MAX;
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            let mut logs = ctx.logs;
            if !ctx.prefs.peek().log {
                if seen != u64::MAX {
                    seen = u64::MAX;
                    logs.set(Vec::new());
                }
                continue;
            }
            let v = applog::version();
            if v != seen {
                seen = v;
                logs.set(applog::snapshot());
            }
        }
    });

    // Registration pills (Settings) and the Auto list (Home, while an Auto connect is running).
    use_future(move || async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(700)).await;
            let (mut reg, mut auto) = (ctx.reg, ctx.auto);
            let r = engine::aether_status();
            if *reg.peek() != r {
                reg.set(r);
            }
            let rows = if *ctx.status.peek() == Status::Connecting { engine::auto_rows() } else { Vec::new() };
            if *auto.peek() != rows {
                auto.set(rows);
            }
        }
    });

    let app_class = format!(
        "app{}{}",
        if (ctx.status)() == Status::On { " on" } else { "" },
        if tab() == 0 { " t0" } else { "" }
    );
    let scanner = (ctx.prefs)().scanner;
    let log_on = (ctx.prefs)().log;
    // Tab ids: 0 Home, 1 Scan, 2 Settings, 3 Log. On screen the order is Log · Home · Scan · Settings, and Log and
    // Scan only exist while their Settings toggles are on; the highlight follows the position in that order.
    let order: Vec<usize> = [log_on.then_some(3), Some(0), scanner.then_some(1), Some(2)].into_iter().flatten().collect();
    let pos = order.iter().position(|t| *t == tab()).unwrap_or(0);
    let tabs_class = match order.len() {
        2 => "tabs",
        3 => "tabs t3",
        _ => "tabs t4",
    };

    rsx! {
        style { dangerous_inner_html: MAIN_CSS }
        div { class: "{app_class}",
            div { class: "glow r" }
            div { class: "glow g" }
            // Update button (top right): only there while a newer release exists.
            match (ctx.upd)() {
                Upd::None => rsx! {},
                Upd::Ready(r) => rsx! {
                    button { class: "upd", aria_label: "Update to version {r.version}", title: "Update to {r.version}",
                        onclick: move |_| start_update(ctx),
                        svg { class: "dl", view_box: "0 0 24 24",
                            path { d: "M12 4v11" }
                            path { d: "M7.5 11 12 15.5 16.5 11" }
                            path { d: "M5 19.5h14" }
                        }
                    }
                },
                Upd::Busy => rsx! {
                    button { class: "upd busy", aria_label: "Updating", disabled: true,
                        svg { class: "dl", view_box: "0 0 24 24",
                            path { d: "M12 4v11" }
                            path { d: "M7.5 11 12 15.5 16.5 11" }
                            path { d: "M5 19.5h14" }
                        }
                    }
                },
            }
            // Theme (top right of Home): light = blue and white, dark = black. Animated, see THEME_JS.
            button { class: if tab() == 0 { "themeb" } else { "themeb hide" }, aria_label: "Change theme", title: "Light / dark",
                onclick: move |e: MouseEvent| {
                    let _ = e;
                    let _ = document::eval("window.xvThemeToggle&&window.xvThemeToggle()");
                },
                svg { class: "ic mn", view_box: "0 0 24 24", path { d: "M20.5 14.2A8.5 8.5 0 0 1 9.8 3.5a.6.6 0 0 0-.8-.7A9.5 9.5 0 1 0 21.2 15a.6.6 0 0 0-.7-.8z" } }
                svg { class: "ic sn", view_box: "0 0 24 24",
                    circle { cx: "12", cy: "12", r: "4.2" }
                    path { d: "M12 2.5v2.4M12 19.1v2.4M2.5 12h2.4M19.1 12h2.4M5.3 5.3 7 7M17 17l1.7 1.7M18.7 5.3 17 7M7 17l-1.7 1.7" }
                }
            }
            // Proxy ports + "Share on LAN": top left of Home, only while connected.
            if (ctx.status)() == Status::On && tab() == 0 {
                NetButton {}
            }
            // Both screens stay mounted and are only faded (opacity/transform, composited): switching tabs
            // no longer rebuilds the DOM or replays entrance animations, which is what made it stutter.
            div { class: if tab() == 0 { "screen on" } else { "screen" }, HomeTab {} }
            // The Scan screen and its tab only exist while "Turn on scanner" is on (Settings).
            if scanner {
                div { class: if tab() == 1 { "screen on" } else { "screen" }, ScanTab {} }
            }
            div { class: if tab() == 2 { "screen on" } else { "screen" }, SettingsTab {} }
            // The Log screen and its tab only exist while "Log" is on (Settings).
            if log_on {
                div { class: if tab() == 3 { "screen on" } else { "screen" }, LogTab {} }
            }

            RelayAlert {}
            div { class: "dock",
                div { class: "{tabs_class}", style: "--i:{pos}",
                    div { class: "hl" }
                    if log_on {
                        button { class: if tab() == 3 { "on" } else { "" }, onclick: move |_| tab.set(3),
                            svg { class: "ic", view_box: "0 0 24 24", path { d: I_LOG } }
                            "Log"
                        }
                    }
                    button { class: if tab() == 0 { "on" } else { "" }, onclick: move |_| tab.set(0),
                        svg { class: "ic", view_box: "0 0 24 24", path { d: I_HOME } }
                        "Home"
                    }
                    if scanner {
                        button { class: if tab() == 1 { "on" } else { "" }, onclick: move |_| tab.set(1),
                            svg { class: "ic", view_box: "0 0 24 24", path { d: I_SCAN } }
                            "Scan"
                        }
                    }
                    button { class: if tab() == 2 { "on" } else { "" }, onclick: move |_| tab.set(2),
                        svg { class: "ic", view_box: "0 0 24 24", path { d: I_GEAR } }
                        "Settings"
                    }
                }
            }
        }
    }
}

/// Switches the connected engine to location `i` of `locs`. The chip turns green at once; the IP under the
/// button is read again once the engine has moved.
fn pick_loc(ctx: Ctx, mut sel: Signal<String>, locs: Signal<Vec<engine::Loc>>, i: usize) {
    let Some(l) = locs.peek().get(i).cloned() else { return };
    if *sel.peek() == l.id {
        return;
    }
    sel.set(l.id.clone());
    spawn(async move {
        engine::select_location(l.id).await;
        fetch_ip(ctx);
    });
}

/// Above the connect button while connected: the locations of the engine in use (VeePN, Opera, Firefox), one chip
/// each with a pin icon. Scrolls sideways (finger, mouse wheel, drag); the active chip is kept centred.
#[component]
fn LocRow() -> Element {
    let ctx: Ctx = use_context();
    let locs = use_signal(|| engine::locations().0);
    let sel = use_signal(|| engine::locations().1);
    use_effect(move || {
        let _ = sel();
        let _ = document::eval("window.xvLocCenter&&window.xvLocCenter()");
    });
    let list = locs();
    if list.len() < 2 {
        return rsx! {};
    }
    rsx! {
        div { class: "locs rise", id: "locs", style: "--d:1", role: "listbox", aria_label: "Locations",
            for (i, l) in list.iter().enumerate() {
                button { key: "{l.id}", class: if sel() == l.id { "loc on" } else { "loc" }, role: "option",
                    onclick: move |_| pick_loc(ctx, sel, locs, i),
                    svg { view_box: "0 0 24 24",
                        path { d: "M12 21s-7-6.1-7-11.2a7 7 0 0 1 14 0C19 14.9 12 21 12 21z" }
                        circle { cx: "12", cy: "9.8", r: "2.5" }
                    }
                    span { "{l.name}" }
                }
            }
        }
    }
}

#[component]
fn HomeTab() -> Element {
    let ctx: Ctx = use_context();
    let status = (ctx.status)();
    let msg = (ctx.msg)();
    let progress = (ctx.progress)();
    let upd_note = (ctx.upd_note)();
    let ip = (ctx.ip)();
    let (up_bps, down_bps) = (ctx.speed)();
    let (dl, ul) = (rate(down_bps), rate(up_bps));
    let auto_rows = (ctx.auto)();
    // The exit IP is hidden until the eye next to it is tapped.
    let mut ip_hidden = use_signal(|| true);
    // Read prefs with `()` (not `peek()`) so this component subscribes to it and re-renders when the mode changes.
    let cur_prefs = (ctx.prefs)();
    let aether_mode = if cur_prefs.kind == Kind::Aether { Some(cur_prefs.aether_proto) } else { None };

    let orb = match status {
        Status::Off => "orb",
        Status::Connecting => "orb busy",
        Status::On => "orb on",
    };
    let (title, sub): (&str, String) = match status {
        Status::Off => ("Not connected", "Tap to connect".into()),
        Status::Connecting => (
            "Connecting…",
            if progress.is_empty() { "Finding a route".into() } else { progress },
        ),
        Status::On => ("Connected", String::new()),
    };

    rsx! {
        div { class: "home",
            if status == Status::On { LocRow {} }
            button { class: "{orb} rise", aria_label: "Connect", onclick: move |_| toggle(ctx),
                svg { class: "pw", view_box: "0 0 24 24",
                    path { d: "M12 3v9" }
                    path { d: "M6.3 6.8a8 8 0 1 0 11.4 0" }
                }
            }
            div { class: "st rise", style: "--d:1",
                b {
                    if status == Status::On { span { class: "ldot" } }
                    "{title}"
                }
                match (&msg, status) {
                    (Msg::Err(e), _) => rsx! { small { class: "err", "{e}" } },
                    (Msg::Info(i), Status::On) => rsx! { small { "{i}" } },
                    _ => rsx! { small { "{sub}" } },
                }
                if status == Status::Connecting { small { class: "hint", "Tap the button to cancel" } }
                if let Some(cur) = aether_mode {
                    div { class: if status == Status::Connecting { "amode dis" } else { "amode" }, role: "radiogroup",
                        for m in AetherProto::ALL {
                            button { key: "{m.name()}", class: if cur == m { "on" } else { "" }, role: "radio",
                                onclick: move |_| set_aether_mode(ctx, m), "{m.name()}" }
                        }
                    }
                    if status != Status::On { small { class: "hint", "{cur.blurb()}" } }
                }
                if !upd_note.is_empty() { small { class: "hint upn", "{upd_note}" } }
            }
            // Auto type: every method that is up (or still being tested), with ping and speed. Tap one to use it.
            if status == Status::Connecting && !auto_rows.is_empty() {
                div { class: "alist rise", style: "--d:2",
                    for r in auto_rows {
                        match r.state.clone() {
                            AutoState::Ready { ping_ms, bps, detail } => rsx! {
                                button { key: "{r.kind.name()}", class: "arow ok", onclick: move |_| engine::auto_choose(r.kind),
                                    div { class: "t", b { "{r.kind.name()}" } small { "{detail}" } }
                                    div { class: "m",
                                        span { if ping_ms > 0 { "{ping_ms} ms" } else { "— ms" } }
                                        span { if bps > 0 { "{rate(bps)}" } else { "— /s" } }
                                    }
                                }
                            },
                            AutoState::Testing(t) => rsx! {
                                div { key: "{r.kind.name()}", class: "arow wait",
                                    div { class: "t", b { "{r.kind.name()}" } small { "{t}" } }
                                    span { class: "spin" }
                                }
                            },
                            AutoState::Failed(e) => rsx! {
                                div { key: "{r.kind.name()}", class: "arow bad",
                                    div { class: "t", b { "{r.kind.name()}" } small { "{e}" } }
                                }
                            },
                        }
                    }
                }
            }
            // Under the button while connected: public IP, then download / upload speed.
            if status == Status::On {
                div { class: "stats rise", style: "--d:2",
                    div { class: "chip ipc",
                        svg { view_box: "0 0 24 24",
                            circle { cx: "12", cy: "12", r: "9" }
                            path { d: "M3 12h18" }
                            path { d: "M12 3c2.6 2.8 3.9 5.8 3.9 9s-1.3 6.2-3.9 9c-2.6-2.8-3.9-5.8-3.9-9S9.4 5.8 12 3z" }
                        }
                        match &ip {
                            IpUi::Ok(s) => rsx! {
                                span { class: if ip_hidden() { "ipv hid" } else { "ipv" }, if ip_hidden() { "••• ••• ••• •••" } else { "{s}" } }
                                button { class: "eye", aria_label: if ip_hidden() { "Show IP" } else { "Hide IP" }, title: if ip_hidden() { "Show IP" } else { "Hide IP" },
                                    onclick: move |_| { let v = ip_hidden(); ip_hidden.set(!v); },
                                    svg { view_box: "0 0 24 24",
                                        path { d: "M2 12s3.6-6.5 10-6.5S22 12 22 12s-3.6 6.5-10 6.5S2 12 2 12z" }
                                        circle { cx: "12", cy: "12", r: "3" }
                                        if ip_hidden() { path { d: "M4 4l16 16" } }
                                    }
                                }
                            },
                            IpUi::Fail => rsx! { span { class: "mut", "IP unavailable" } },
                            _ => rsx! { span { class: "mut", "Getting IP…" } },
                        }
                    }
                    div { class: "chip dn",
                        svg { view_box: "0 0 24 24",
                            path { d: "M12 4v11" }
                            path { d: "M7.5 11 12 15.5 16.5 11" }
                            path { d: "M5 19.5h14" }
                        }
                        span { "{dl}" }
                    }
                    div { class: "chip up",
                        svg { view_box: "0 0 24 24",
                            path { d: "M12 20V9" }
                            path { d: "M7.5 13 12 8.5 16.5 13" }
                            path { d: "M5 4.5h14" }
                        }
                        span { "{ul}" }
                    }
                }
            }
        }
    }
}

/// Log tab: the in-app log (see applog.rs) with level chips, search, pause, copy and clear.
#[component]
fn LogTab() -> Element {
    let ctx: Ctx = use_context();
    let logs = (ctx.logs)();
    // 0 = everything, 1 = warnings and errors, 2 = errors only
    let mut min = use_signal(|| 0u8);
    let mut query = use_signal(String::new);
    let mut paused = use_signal(|| false);
    let mut frozen = use_signal(Vec::<applog::Entry>::new);
    let mut copied = use_signal(|| false);

    let base: Vec<applog::Entry> = if paused() { frozen() } else { logs };
    let warns = base.iter().filter(|e| matches!(e.level, applog::Level::Warn | applog::Level::Error)).count();
    let errs = base.iter().filter(|e| e.level == applog::Level::Error).count();
    let q = query().to_lowercase();
    let shown: Vec<applog::Entry> = base
        .iter()
        .filter(|e| match min() {
            1 => matches!(e.level, applog::Level::Warn | applog::Level::Error),
            2 => e.level == applog::Level::Error,
            _ => true,
        })
        .filter(|e| q.is_empty() || e.msg.to_lowercase().contains(&q) || e.src.contains(q.as_str()))
        .cloned()
        .collect();
    let total = base.len();
    // only the newest rows are drawn; Copy still takes everything that matches
    let skip = shown.len().saturating_sub(500);
    let rows: Vec<applog::Entry> = shown.iter().skip(skip).cloned().collect();

    // follow the newest line, unless the reader scrolled up (or paused)
    use_effect(move || {
        let _ = (ctx.logs)();
        if !*paused.peek() {
            let _ = document::eval(
                "var e=document.getElementById('logl');if(e){if(!e.dataset.i||e.scrollHeight-e.scrollTop-e.clientHeight<90){e.scrollTop=e.scrollHeight;e.dataset.i='1'}}",
            );
        }
    });

    let copy_all = {
        let shown = shown.clone();
        move |_| {
            let t = serde_json::to_string(&applog::text(&shown)).unwrap_or_default();
            let _ = document::eval(&format!(
                "(function(t){{try{{navigator.clipboard.writeText(t)}}catch(e){{var a=document.createElement('textarea');a.value=t;document.body.appendChild(a);a.select();document.execCommand('copy');a.remove()}}}})({t})"
            ));
            copied.set(true);
            spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(1400)).await;
                copied.set(false);
            });
        }
    };

    rsx! {
        div { class: "logv",
            div { class: "loghd rise",
                h1 { "Log" }
                small { class: "logn", if paused() { "Paused · {total} lines" } else { "{total} lines" } }
            }
            div { class: "logbar rise", style: "--d:1",
                div { class: "logsearch",
                    svg { class: "ic", view_box: "0 0 24 24", path { d: I_SCAN } }
                    input { r#type: "text", placeholder: "Search", value: "{query()}", spellcheck: false,
                        oninput: move |e| query.set(e.value()) }
                }
                button { class: if paused() { "logbtn on" } else { "logbtn" }, aria_label: "Pause", title: "Pause / follow",
                    onclick: move |_| {
                        if paused() {
                            paused.set(false);
                        } else {
                            frozen.set((ctx.logs)());
                            paused.set(true);
                        }
                    },
                    svg { class: "ic", view_box: "0 0 24 24",
                        if paused() { path { d: "M8 5v14l11-7z" } } else { path { d: "M6 5h4v14H6zm8 0h4v14h-4z" } }
                    }
                }
                button { class: if copied() { "logbtn on" } else { "logbtn" }, aria_label: "Copy", title: "Copy what is shown", onclick: copy_all,
                    svg { class: "ic", view_box: "0 0 24 24",
                        if copied() { path { d: "M9 16.2 4.8 12l-1.4 1.4L9 19 21 7l-1.4-1.4z" } }
                        else { path { d: "M16 1H4a2 2 0 0 0-2 2v14h2V3h12V1zm3 4H8a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2zm0 16H8V7h11v14z" } }
                    }
                }
                button { class: "logbtn", aria_label: "Clear", title: "Clear the log",
                    onclick: move |_| {
                        applog::clear();
                        frozen.set(Vec::new());
                        let mut l = ctx.logs;
                        l.set(Vec::new());
                    },
                    svg { class: "ic", view_box: "0 0 24 24", path { d: "M6 19a2 2 0 0 0 2 2h8a2 2 0 0 0 2-2V7H6v12zM19 4h-3.5l-1-1h-5l-1 1H5v2h14V4z" } }
                }
            }
            div { class: "logchips rise", style: "--d:2",
                button { class: if min() == 0 { "on" } else { "" }, onclick: move |_| min.set(0), "All " b { "{total}" } }
                button { class: if min() == 1 { "on w" } else { "w" }, onclick: move |_| min.set(1), "Warnings " b { "{warns}" } }
                button { class: if min() == 2 { "on e" } else { "e" }, onclick: move |_| min.set(2), "Errors " b { "{errs}" } }
            }
            div { class: "logl", id: "logl",
                if rows.is_empty() {
                    div { class: "logempty",
                        svg { class: "ic", view_box: "0 0 24 24", path { d: I_LOG } }
                        if total == 0 {
                            b { "No log yet" }
                            small { "Connect or run a scan: every step shows up here." }
                        } else {
                            b { "Nothing matches" }
                            small { "Change the search or the filter." }
                        }
                    }
                }
                for e in rows {
                    div { key: "{e.id}", class: "lr {e.level.css()}",
                        span { class: "lt", "{applog::clock(e.ts)}" }
                        i { class: "ld" }
                        div { class: "lm", span { class: "ls", "{e.src}" } "{e.msg}" }
                    }
                }
            }
        }
    }
}

/// Scan tab: three sub-tabs (WireGuard, MASQUE, Tor), each with one button that scans by itself and saves the fastest.
#[component]
fn ScanTab() -> Element {
    let ctx: Ctx = use_context();
    let mut stab = ctx.stab;
    let i = stab();
    let (scan_sig, best_sig) = slot(ctx, i);
    let (scan, best) = (scan_sig(), best_sig());
    let (name, what) = match i {
        0 => ("WireGuard scanner", "WireGuard endpoints"),
        1 => ("MASQUE scanner", "MASQUE gateways"),
        _ => ("Bridge scanner", "Tor bridges"),
    };

    let orb = match &scan {
        ScanUi::Busy(_) => "orb busy",
        ScanUi::Done(_) => "orb on",
        _ => "orb",
    };
    let saved = best.as_ref().map(|b| format!("{} · {} · {}", b.transport, b.addr, if b.ms > 0 { format!("{} ms", b.ms) } else { "—".into() })).unwrap_or_default();
    let (title, sub, hint, is_err): (&str, String, String, bool) = match &scan {
        ScanUi::Idle => (
            name,
            if saved.is_empty() { format!("Tap to test all {what}") } else { format!("Saved: {saved}") },
            if saved.is_empty() { String::new() } else { "Tap to scan again".into() },
            false,
        ),
        ScanUi::Busy(s) => ("Scanning…", s.clone(), "Tap the button to cancel".into(), false),
        ScanUi::Done(stats) => ("Fastest saved", saved.clone(), stats.clone(), false),
        ScanUi::Err(e) => ("Scan failed", e.clone(), "Tap to try again".into(), true),
    };

    rsx! {
        div { class: "seg", style: "--i:{i}",
            div { class: "hl" }
            for (n, label) in [(0usize, "WireGuard"), (1, "MASQUE"), (2, "Tor")] {
                button { key: "{label}", class: if i == n { "on" } else { "" }, onclick: move |_| stab.set(n), "{label}" }
            }
        }
        div { class: "home",
            button { class: "{orb} rise", aria_label: "Scan", onclick: move |_| start_scan(ctx, i),
                svg { class: "pw", view_box: "0 0 24 24",
                    circle { cx: "11", cy: "11", r: "6.5" }
                    path { d: "M20 20l-4.4-4.4" }
                }
            }
            div { class: "st rise", style: "--d:1",
                b { "{title}" }
                if is_err { small { class: "err", "{sub}" } } else { small { "{sub}" } }
                if !hint.is_empty() { small { class: "hint", "{hint}" } }
            }
        }
    }
}

#[component]
fn Row(
    title: &'static str,
    sub: &'static str,
    on: bool,
    #[props(default = false)] disabled: bool,
    onclick: EventHandler<MouseEvent>,
) -> Element {
    rsx! {
        button { class: if disabled { "li dis" } else { "li" }, onclick: move |e| onclick.call(e),
            div { class: "t", b { "{title}" } small { "{sub}" } }
            div { class: if on { "sw on" } else { "sw" }, i {} }
        }
    }
}

#[component]
fn SettingsTab() -> Element {
    let ctx: Ctx = use_context();
    let mut prefs = ctx.prefs;
    let p = prefs();

    let mut open = use_signal(|| false);
    let p_reg = (ctx.reg)();
    rsx! {
        div { class: "scroll",
            div { class: "col",
                // Registration state, top centre: green = ready, red = not registered yet (pulses while it runs).
                div { class: "regs rise",
                    span { class: pill(p_reg.masque, p_reg.busy), i {} "MASQUE" }
                    span { class: pill(p_reg.wg, p_reg.busy), i {} "WARP" }
                }
                h1 { class: "rise", "Settings" }
                // Engine type: glass drop-down. The group isn't clipped, so the menu can overlap what's below.
                div { class: if open() { "grp sel open rise" } else { "grp sel rise" }, style: "--d:1",
                    button { class: "li", onclick: move |_| { let v = open(); open.set(!v); },
                        div { class: "t", b { "Type" } small { "Which engine carries your traffic" } }
                        div { class: "val", "{p.kind.name()}"
                            svg { class: "chev", view_box: "0 0 24 24", path { d: "M6 9l6 6 6-6" } }
                        }
                    }
                    if open() {
                        div { class: "scrim", onclick: move |_| open.set(false) }
                        div { class: "gmenu", role: "listbox",
                            for k in Kind::ALL.into_iter().filter(|k| *k != Kind::Direct || p.relay != engine::relay::Mode::Mine) {
                                button { key: "{k.name()}", class: if p.kind == k { "gopt on" } else { "gopt" }, role: "option",
                                    onclick: move |_| { let mut n = prefs(); n.kind = k; prefs.set(n); save(n); open.set(false); },
                                    div { class: "t", b { "{k.name()}" } small { "{k.blurb()}" } }
                                    svg { class: "tick", view_box: "0 0 24 24", path { d: "M5 12.5l4.5 4.5L19 7.5" } }
                                }
                            }
                        }
                    }
                }
                if p.kind == Kind::Psiphon { PsiphonBox {} }
                if p.kind == Kind::Firefox { FirefoxBox {} }
                if p.kind == Kind::Mitm { CaBox {} }
                AdvancedBox {}
                div { class: "grp rise", style: "--d:2",
                    Row { title: "Bypass .ir sites", sub: "Iranian websites connect directly (system proxy mode only)", on: p.bypass_ir,
                        onclick: move |_| { let mut n = prefs(); n.bypass_ir = !n.bypass_ir; prefs.set(n); save(n); } }
                    Row { title: "Connect via Tor", sub: "If Opera, VeePN, Firefox or Psiphon can't connect directly, start Tor to reach them (Psiphon then runs through Tor)", on: p.tor_fallback,
                        onclick: move |_| { let mut n = prefs(); n.tor_fallback = !n.tor_fallback; prefs.set(n); save(n); } }
                    if p.relay != engine::relay::Mode::Mine {
                        small { class: "nwarn", "You don't need this with a relay: the relay already carries the app to the servers, so it was turned off for you. You can still turn it on." }
                    }
                    Row { title: "Turn on scanner", sub: "Adds a Scan tab (WireGuard, MASQUE, Tor) that finds and saves the fastest endpoint. Connect (Tor, Aether) then uses it", on: p.scanner,
                        onclick: move |_| { let mut n = prefs(); n.scanner = !n.scanner; prefs.set(n); save(n); } }
                    Row { title: "Log", sub: "Adds a Log tab (left of Home) that shows what the app is doing: connect steps, scans, errors", on: p.log,
                        onclick: move |_| { let mut n = prefs(); n.log = !n.log; prefs.set(n); save(n); } }
                    Row { title: "Connect on launch", sub: "Start the VPN when the app opens", on: p.auto_connect,
                        onclick: move |_| { let mut n = prefs(); n.auto_connect = !n.auto_connect; prefs.set(n); save(n); } }
                }
                div { class: "slinks rise", style: "--d:3",
                    a { class: "tg", href: TG_URL, aria_label: "Telegram",
                        onclick: move |e| { e.prevent_default(); platform::open_url(TG_URL); },
                        svg { class: "ic", view_box: "0 0 24 24", path { d: I_TG } }
                    }
                    a { class: "gh", href: GH_URL, aria_label: "GitHub",
                        onclick: move |e| { e.prevent_default(); platform::open_url(GH_URL); },
                        svg { class: "ic", view_box: "0 0 24 24", path { d: I_GH } }
                    }
                    // Support: a full-width row under Telegram and GitHub (as wide as the two together)
                    a { class: "sup", href: SUPPORT_URL, aria_label: "Support",
                        onclick: move |e| { e.prevent_default(); platform::open_url(SUPPORT_URL); },
                        svg { class: "ic", view_box: "0 0 24 24", path { d: I_SUPPORT } }
                        span { "Support" }
                    }
                }
                div { class: "ver rise", style: "--d:4", "X VPN v{engine::current_version()}" }
                ResetButton {}
                DeviceId {}
            }
        }
    }
}

/// Top-left button (only while connected): opens a glass panel with the "Share on LAN" toggle and the
/// local proxy ports (HTTP and SOCKS5). Tap a port to copy it.
#[component]
fn NetButton() -> Element {
    let ctx: Ctx = use_context();
    let mut open = use_signal(|| false);
    let mut ver = use_signal(|| 0u32);
    let copied = use_signal(String::new);
    let mut prefs = ctx.prefs;
    let mut msg = ctx.msg;
    let _ = ver(); // re-read the ports after switching LAN sharing
    let info = engine::proxies();
    let lan = prefs().share_lan;
    let host = info.as_ref().filter(|i| i.lan).and_then(|i| i.lan_ip.clone()).unwrap_or_else(|| "127.0.0.1".to_string());
    // The engine that is connected right now (not the saved setting) and its own SOCKS5 port.
    let kind = engine::live_kind().unwrap_or(prefs().kind);
    let engine_port = engine::engine_port();

    rsx! {
        button { class: if open() { "netb open" } else { "netb" }, aria_label: "Proxy ports and sharing", title: "Proxy ports",
            onclick: move |_| { let v = open(); open.set(!v); },
            svg { class: "ic", view_box: "0 0 24 24",
                circle { cx: "6", cy: "12", r: "2.6" }
                circle { cx: "18", cy: "6", r: "2.6" }
                circle { cx: "18", cy: "18", r: "2.6" }
                path { d: "M8.3 10.8l7.4-3.6M8.3 13.2l7.4 3.6" }
            }
        }
        if open() {
            div { class: "scrim", onclick: move |_| open.set(false) }
            div { class: "npanel",
                button { class: "li",
                    onclick: move |_| {
                        let mut n = prefs();
                        n.share_lan = !n.share_lan;
                        prefs.set(n);
                        save(n);
                        spawn(async move {
                            if let Err(e) = engine::set_share_lan(n.share_lan).await {
                                msg.set(Msg::Err(e));
                            }
                            let v = ver();
                            ver.set(v + 1);
                        });
                    },
                    div { class: "t",
                        b { "Share on LAN" }
                        small { if lan { "Other devices on your network can use the proxy" } else { "Only this device can use the proxy" } }
                    }
                    div { class: if lan { "sw on" } else { "sw" }, i {} }
                }
                match info {
                    Some(i) => rsx! {
                        small { class: "nwarn", "{kind.name()} · active proxy ports" }
                        PortRow { label: "HTTP", addr: format!("{host}:{}", i.http), copied }
                        PortRow { label: "SOCKS5", addr: format!("{host}:{}", i.socks), copied }
                        if let Some(p) = engine_port {
                            PortRow { label: kind.name(), addr: format!("127.0.0.1:{p}"), copied }
                        }
                        if i.lan {
                            small { class: "nwarn",
                                if i.lan_ip.is_some() { "No password: anyone on this network can use it." } else { "No password. Couldn't detect this device's LAN address." }
                            }
                        }
                    },
                    None => rsx! { small { class: "nwarn", "Not connected" } },
                }
            }
        }
    }
}

#[component]
fn PortRow(label: &'static str, addr: String, mut copied: Signal<String>) -> Element {
    let a = addr.clone();
    rsx! {
        button { class: "pr",
            onclick: move |_| {
                let _ = document::eval(&format!("navigator.clipboard&&navigator.clipboard.writeText('{a}')"));
                copied.set(a.clone());
            },
            span { class: "k", "{label}" }
            span { class: "v", "{addr}" }
            span { class: "cp", if copied() == addr { "Copied" } else { "Copy" } }
        }
    }
}

fn pill(ok: bool, busy: bool) -> &'static str {
    match (ok, busy) {
        (true, _) => "pill ok",
        (false, true) => "pill bad busy",
        (false, false) => "pill bad",
    }
}

/// Settings -> MITM CA (Android). The first MITM connect opens the installer once; this button opens it again.
/// It is a system dialog, so the user — not the app — decides to trust the certificate.
#[component]
fn CaBox() -> Element {
    let mut note = use_signal(String::new);
    rsx! {
        div { class: "grp rise", style: "--d:2",
            button { class: "li", title: "Install the CA with Android's own dialog (no root)",
                onclick: move |_| {
                    note.set(match engine::mitm_install_ca() {
                        Ok(()) => "Android's certificate installer is opening — confirm it there.".into(),
                        Err(e) => e,
                    });
                },
                div { class: "t", b { "Install MITM certificate" }
                    small { "Android only · user confirmation · works in apps that trust user CAs" } }
                svg { class: "chev", view_box: "0 0 24 24", path { d: "M9 18l6-6-6-6" } }
            }
            if !note().is_empty() { small { class: "nwarn", "{note()}" } }
        }
    }
}

/// Settings -> Firefox accordion (closed by default). The sign-in is the same state machine Arman VPN uses:
/// email + password, then whatever FxA asks for — an emailed code, an authenticator code, an unblock code, a
/// confirmation link, or an image CAPTCHA shown right here. Leaving it signed out keeps the built-in account.
#[component]
fn FirefoxBox() -> Element {
    let mut open = use_signal(|| false);
    let mut signed_in = use_signal(engine::firefox_signed_in_email);
    let mut view = use_signal(engine::firefox_signin_state);
    let mut email = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut answer = use_signal(String::new);
    let mut err = use_signal(String::new);

    // FxA can ask for a code / CAPTCHA at any moment; keep the dialog in sync with the background sign-in.
    use_future(move || async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            let v = engine::firefox_signin_state();
            if let Some(ref s) = v {
                if s.step == engine::SignInStep::Done {
                    signed_in.set(engine::firefox_signed_in_email());
                }
            }
            if *view.peek() != v {
                view.set(v);
            }
        }
    });

    let sub = match signed_in() {
        Some(e) => format!("Signed in as {e}"),
        None => "Using the app's default account — sign in to use your own".to_string(),
    };

    rsx! {
        div { class: if open() { "grp acc open rise" } else { "grp acc rise" }, style: "--d:2",
            button { class: "li", onclick: move |_| { let v = open(); open.set(!v); },
                div { class: "t", b { "Firefox" } small { "{sub}" } }
                div { class: "val", svg { class: "chev", view_box: "0 0 24 24", path { d: "M6 9l6 6 6-6" } } }
            }
            if open() {
                div { class: "accb",
                    match view() {
                        None => rsx! {
                            match signed_in() {
                                Some(e) => rsx! {
                                    small { "Connecting with Firefox uses {e}'s account instead of the default one." }
                                    button { class: "add", onclick: move |_| {
                                        engine::firefox_sign_out();
                                        engine::firefox_signin_clear();
                                        signed_in.set(None);
                                        view.set(None);
                                    }, "Sign out, use the default account" }
                                },
                                None => rsx! {
                                    div { class: "addrow",
                                        input { r#type: "text", placeholder: "Firefox Account email", value: "{email}",
                                            oninput: move |e| email.set(e.value()) }
                                    }
                                    div { class: "addrow",
                                        input { r#type: "password", placeholder: "Password", value: "{password}",
                                            oninput: move |e| password.set(e.value()) }
                                        button { class: "add", onclick: move |_| {
                                            let (em, pw) = (email(), password());
                                            if em.trim().is_empty() || pw.is_empty() { err.set("Enter an email and password".into()); return; }
                                            match engine::firefox_signin_start(em, pw) {
                                                Ok(_) => err.set(String::new()),
                                                Err(e) => err.set(e),
                                            }
                                        }, "Sign in" }
                                    }
                                    button { class: "add", onclick: move |_| {
                                        match engine::firefox_signin_browser() {
                                            Ok(_) => err.set(String::new()),
                                            Err(e) => err.set(e),
                                        }
                                    }, "Sign in with browser (codes and CAPTCHA on the page)" }
                                    a { href: "https://accounts.firefox.com/signup",
                                        onclick: move |e| { e.prevent_default(); platform::open_url("https://accounts.firefox.com/signup"); },
                                        small { "Don't have a Firefox Account? Create one" }
                                    }
                                },
                            }
                        },
                        Some(v) => rsx! {
                            match v.step {
                                engine::SignInStep::Working => rsx! {
                                    small { "{v.message}" }
                                    button { class: "add", onclick: move |_| { engine::firefox_signin_cancel(); }, "Cancel" }
                                },
                                engine::SignInStep::NeedEmailCode
                                | engine::SignInStep::NeedTotp
                                | engine::SignInStep::NeedUnblockCode
                                | engine::SignInStep::NeedCaptcha
                                | engine::SignInStep::NeedEmailLink => rsx! {
                                    small { "{v.message}" }
                                    if !v.error.is_empty() { small { class: "nwarn", style: "color:var(--red)", "{v.error}" } }
                                    if v.captcha.starts_with("data:image/") {
                                        img {
                                            class: "captcha",
                                            src: "{v.captcha}",
                                            alt: "CAPTCHA",
                                            style: "display:block;max-width:100%;border-radius:8px;margin:6px 0",
                                        }
                                    }
                                    if v.step != engine::SignInStep::NeedEmailLink {
                                        div { class: "addrow",
                                            input {
                                                r#type: "text",
                                                placeholder: match v.step {
                                                    engine::SignInStep::NeedCaptcha => "Characters in the image",
                                                    engine::SignInStep::NeedTotp => "Authenticator code",
                                                    engine::SignInStep::NeedUnblockCode => "Unblock code",
                                                    _ => "Confirmation code",
                                                },
                                                value: "{answer}",
                                                oninput: move |e| answer.set(e.value()),
                                            }
                                        }
                                    }
                                    div { class: "addrow",
                                        button { class: "add", onclick: move |_| {
                                            let value = if v.step == engine::SignInStep::NeedEmailLink { "ok".to_string() } else { answer() };
                                            if value.trim().is_empty() { err.set("Enter the answer".into()); return; }
                                            match engine::firefox_signin_answer(value) {
                                                Ok(()) => { answer.set(String::new()); err.set(String::new()); }
                                                Err(e) => err.set(e),
                                            }
                                        },
                                        if v.step == engine::SignInStep::NeedEmailLink { "I opened the link" } else { "Continue" }
                                        }
                                        button { class: "add", onclick: move |_| { engine::firefox_signin_cancel(); }, "Cancel" }
                                    }
                                },
                                engine::SignInStep::Done => rsx! {
                                    small { "Account added — connecting with {v.email} from now on." }
                                    button { class: "add", onclick: move |_| {
                                        engine::firefox_sign_out();
                                        engine::firefox_signin_clear();
                                        signed_in.set(None);
                                        view.set(None);
                                    }, "Sign out, use the default account" }
                                },
                                engine::SignInStep::Failed => rsx! {
                                    small { class: "nwarn", style: "color:var(--red)", "{v.error}" }
                                    div { class: "addrow",
                                        button { class: "add", onclick: move |_| { engine::firefox_signin_clear(); view.set(None); }, "Try again" }
                                        button { class: "add", onclick: move |_| {
                                            match engine::firefox_signin_browser() {
                                                Ok(_) => err.set(String::new()),
                                                Err(e) => err.set(e),
                                            }
                                        }, "Sign in with browser" }
                                    }
                                },
                                engine::SignInStep::Cancelled => rsx! {
                                    small { "Sign-in cancelled." }
                                    div { class: "addrow",
                                        button { class: "add", onclick: move |_| { engine::firefox_signin_clear(); view.set(None); }, "Sign in again" }
                                    }
                                },
                            }
                        },
                    }
                    if !err().is_empty() { small { class: "nwarn", style: "color:var(--red)", "{err}" } }
                }
            }
        }
    }
}

/// Settings -> Psiphon accordion (closed by default): SNI names and edge IPs for domain fronting. They are saved
/// and handed only to Psiphon's CDN fronting scan.
#[component]
fn PsiphonBox() -> Element {
    let mut open = use_signal(|| false);
    let mut front = use_signal(engine::psiphon_front);
    let mut sni_in = use_signal(String::new);
    let mut ip_in = use_signal(String::new);
    let mut err = use_signal(String::new);
    let f = front();

    rsx! {
        div { class: if open() { "grp acc open rise" } else { "grp acc rise" }, style: "--d:2",
            button { class: "li", onclick: move |_| { let v = open(); open.set(!v); },
                div { class: "t", b { "Psiphon" } small { "Domain fronting: SNI names and IPs" } }
                div { class: "val",
                    svg { class: "chev", view_box: "0 0 24 24", path { d: "M6 9l6 6 6-6" } }
                }
            }
            if open() {
                div { class: "accb",
                    div { class: "addrow",
                        input { r#type: "text", placeholder: "SNI, e.g. cdn.example.com", value: "{sni_in}",
                            oninput: move |e| sni_in.set(e.value()) }
                        button { class: "add", onclick: move |_| {
                            let v = sni_in().trim().to_string();
                            if !engine::valid_front_sni(&v) { err.set("Not a valid domain name".into()); return; }
                            let mut n = front();
                            if !n.snis.contains(&v) { n.snis.push(v); engine::set_psiphon_front(&n); front.set(n); }
                            sni_in.set(String::new()); err.set(String::new());
                        }, "Add" }
                    }
                    div { class: "chips",
                        for (k, v) in f.snis.iter().cloned().enumerate() {
                            button { key: "s{k}", class: "chip2", title: "Remove",
                                onclick: move |_| { let mut n = front(); if k < n.snis.len() { n.snis.remove(k); } engine::set_psiphon_front(&n); front.set(n); },
                                "{v}  ×" }
                        }
                    }
                    div { class: "addrow",
                        input { r#type: "text", placeholder: "IP, e.g. 104.16.0.1", value: "{ip_in}",
                            oninput: move |e| ip_in.set(e.value()) }
                        button { class: "add", onclick: move |_| {
                            let v = ip_in().trim().to_string();
                            if !engine::valid_front_ip(&v) { err.set("Not a valid IP address".into()); return; }
                            let mut n = front();
                            if !n.ips.contains(&v) { n.ips.push(v); engine::set_psiphon_front(&n); front.set(n); }
                            ip_in.set(String::new()); err.set(String::new());
                        }, "Add" }
                    }
                    div { class: "chips",
                        for (k, v) in f.ips.iter().cloned().enumerate() {
                            button { key: "i{k}", class: "chip2", title: "Remove",
                                onclick: move |_| { let mut n = front(); if k < n.ips.len() { n.ips.remove(k); } engine::set_psiphon_front(&n); front.set(n); },
                                "{v}  ×" }
                        }
                    }
                    if !err().is_empty() { small { class: "nwarn", style: "color:var(--red)", "{err}" } }
                    small { class: "nwarn", "Used only for Psiphon's domain fronting (CDN edges). Empty = Psiphon's built-in lists." }
                }
            }
        }
    }
}


/// Settings -> Advanced accordion (closed by default). For now it holds **Relay**: pick where the app's traffic
/// leaves from - My network (normal) or a relay of your own on Railway / Vercel / Cloudflare Workers. A token is
/// all it takes: the app starts Tor, deploys the relay through it, and from then on every engine runs through it
/// (the update check excepted). See engine/relay/.
#[component]
fn AdvancedBox() -> Element {
    use engine::relay::{self, deploy, Mode};
    let ctx: Ctx = use_context();
    let prefs = ctx.prefs;
    let mut open = use_signal(|| false);
    let mut menu = use_signal(|| false);
    let mut token = use_signal(String::new);
    let mut err = use_signal(String::new);
    let mut dep = use_signal(deploy::view);
    let mut ver = use_signal(|| 0u32);
    let mut host_in = use_signal(String::new);
    let mut port_in = use_signal(String::new);
    let mut cbusy = use_signal(|| false);
    let mut cinfo = use_signal(relay::custom_info);
    let mut trash = use_signal(|| false);
    let mut after_del = use_signal(|| false);

    // The deploy runs in the background; keep the steps in sync with it.
    use_future(move || async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            let v = deploy::view();
            // after the bin: when the platform's copy is deleted, go back to My network
            if *after_del.peek() && !v.running {
                after_del.set(false);
                if v.error.is_empty() {
                    relay_pick(prefs, menu, err, relay::Mode::Mine);
                }
            }
            if *dep.peek() != v {
                dep.set(v);
            }
        }
    });

    let _ = ver();
    let mode = prefs().relay;
    let info = relay::info(mode);
    let v = dep();
    let mine = mode == Mode::Mine;
    let sub = if mine {
        "Relay: My network".to_string()
    } else if info.domain.is_empty() {
        format!("Relay: {} · not deployed", mode.name())
    } else {
        format!("Relay: {} · {}", mode.name(), info.domain)
    };
    let shown = v.mode == Some(mode) && !v.steps.is_empty();
    let can_remove = !mine && !info.domain.is_empty() && !v.running;
    let sub_short = if mine { "Where the app's traffic leaves from".to_string() } else if info.domain.is_empty() { "Not deployed yet".to_string() } else { info.domain.clone() };

    rsx! {
        div { class: if open() { "grp acc open rise" } else { "grp acc rise" }, style: "--d:2",
            button { class: "li", onclick: move |_| { let o = open(); open.set(!o); },
                div { class: "t", b { "Advanced" } small { "{sub}" } }
                div { class: "val", svg { class: "chev", view_box: "0 0 24 24", path { d: "M6 9l6 6 6-6" } } }
            }
            if open() {
                div { class: "accb",
                    // the Relay option; tapping it opens a compact list right under it (in the flow, so it can't be
                    // clipped or run off a small phone screen), and the bin on the right deletes the relay
                    div { class: "grp rsel", style: "margin-top:10px",
                        div { class: "rrow",
                            button { class: "li", onclick: move |_| { let o = menu(); menu.set(!o); },
                                div { class: "t", b { "Relay" } small { "{sub_short}" } }
                                div { class: if menu() { "val up" } else { "val" }, "{mode.name()}"
                                    svg { class: "chev", view_box: "0 0 24 24", path { d: "M6 9l6 6 6-6" } }
                                }
                            }
                            if can_remove {
                                button { class: if trash() { "trash armed" } else { "trash" }, aria_label: "Delete relay",
                                    title: if trash() { "Tap again to delete" } else { "Delete relay" },
                                    onclick: move |_| {
                                        if !trash() {
                                            trash.set(true);
                                            spawn(async move {
                                                tokio::time::sleep(std::time::Duration::from_millis(3000)).await;
                                                trash.set(false);
                                            });
                                            return;
                                        }
                                        trash.set(false);
                                        if mode == Mode::Custom {
                                            relay::custom_forget();
                                            cinfo.set(None);
                                            relay_pick(prefs, menu, err, Mode::Mine);
                                        } else {
                                            match deploy::remove_job(mode) {
                                                // back to My network once the platform's copy is gone
                                                Ok(()) => { err.set(String::new()); after_del.set(true); }
                                                Err(e) => err.set(e),
                                            }
                                        }
                                    },
                                    svg { view_box: "0 0 24 24",
                                        path { d: "M4 7h16" }
                                        path { d: "M9 7V4.5h6V7" }
                                        path { d: "M6.5 7l.9 12.5h9.2L17.5 7" }
                                        path { d: "M10 11v5M14 11v5" }
                                    }
                                }
                            }
                        }
                        if menu() {
                            div { class: "rmenu", role: "listbox",
                                for m in Mode::ALL {
                                    button { key: "{m.name()}", class: if mode == m { "ropt on" } else { "ropt" }, role: "option",
                                        onclick: move |_| relay_pick(prefs, menu, err, m),
                                        div { class: "t", b { "{m.name()}" } small { "{m.short()}" } }
                                        svg { class: "tick", view_box: "0 0 24 24", path { d: "M5 12.5l4.5 4.5L19 7.5" } }
                                    }
                                }
                            }
                        }
                    }
                    if mode == Mode::Custom {
                        match cinfo() {
                            Some((h, pt, pr)) => rsx! {
                                small { class: "nwarn", style: "padding-left:0", "Using {h}:{pt} as {pr}. Every connect tries all protocols again." }
                            },
                            None => rsx! {
                                small { class: "nwarn", style: "padding-left:0", "Enter your proxy. SOCKS5, SOCKS4, HTTP and HTTPS are all tried and the one that answers is used." }
                            },
                        }
                        div { class: "addrow",
                            input { r#type: "text", placeholder: "Address, e.g. 203.0.113.5", value: "{host_in}", spellcheck: false,
                                oninput: move |e| host_in.set(e.value()) }
                            input { r#type: "text", placeholder: "Port", value: "{port_in}", style: "max-width:84px", spellcheck: false,
                                oninput: move |e| port_in.set(e.value()) }
                        }
                        div { class: "addrow",
                            button { class: "add wide", disabled: cbusy(), onclick: move |_| {
                                let h = host_in();
                                let pt = port_in().trim().parse::<u16>().unwrap_or(0);
                                if h.trim().is_empty() || pt == 0 { err.set("Enter the address and a port (1-65535)".into()); return; }
                                cbusy.set(true);
                                err.set(String::new());
                                spawn(async move {
                                    match relay::custom_add(h, pt).await {
                                        Ok(_) => { cinfo.set(relay::custom_info()); err.set(String::new()); }
                                        Err(e) => err.set(e),
                                    }
                                    cbusy.set(false);
                                });
                            }, if cbusy() { "Trying protocols…" } else { "Test and add" } }
                            if cinfo().is_some() {
                                button { class: "add wide alt", onclick: move |_| { relay::custom_forget(); cinfo.set(None); }, "Remove" }
                            }
                        }
                        if !err().is_empty() { small { class: "nwarn", style: "color:var(--red);padding-left:0", "{err}" } }
                    }
                    if !mine && mode != Mode::Custom {
                        if info.domain.is_empty() && !v.running {
                            small { class: "nwarn", style: "padding-left:0", "{mode.token_hint()}" }
                        }
                        if !v.running {
                            div { class: "addrow",
                                input { r#type: "password", placeholder: if info.has_token { "Token saved — paste a new one to replace it" } else { "Paste the token" },
                                    value: "{token}", spellcheck: false, oninput: move |e| token.set(e.value()) }
                                button { class: "add", onclick: move |_| {
                                    let t = token();
                                    if t.trim().is_empty() { err.set("Paste a token first".into()); return; }
                                    relay::set_token(mode, &t);
                                    token.set(String::new());
                                    // the token is in: Tor starts and the deploy begins
                                    match deploy::start_job(mode) {
                                        Ok(()) => err.set(String::new()),
                                        Err(e) => err.set(e),
                                    }
                                    let n = ver();
                                    ver.set(n + 1);
                                }, "Deploy" }
                            }
                            a { href: "{mode.token_url()}", onclick: move |e| { e.prevent_default(); platform::open_url(mode.token_url()); },
                                small { class: "nwarn", style: "padding-left:0", "Get a {mode.name()} token" } }
                        }
                        if shown {
                            div { class: "rsteps",
                                for (i, st) in v.steps.iter().enumerate() {
                                    div { key: "{i}", class: step_class(st.state),
                                        i {}
                                        b { "{st.label}" }
                                        small { "{st.msg}" }
                                    }
                                }
                            }
                            if !v.error.is_empty() { small { class: "nwarn", style: "color:var(--red);padding-left:0", "{v.error}" } }
                            if v.done && !v.running { small { class: "nwarn", style: "padding-left:0", "Ready. Connect, and everything goes through {mode.name()}." } }
                        }
                        if v.running {
                            button { class: "add wide", onclick: move |_| { deploy::cancel(); dep.set(deploy::view()); }, "Cancel" }
                        } else if info.has_token {
                            div { class: "addrow",
                                if !info.domain.is_empty() {
                                    button { class: "add wide", onclick: move |_| {
                                        match deploy::start_job(mode) { Ok(()) => err.set(String::new()), Err(e) => err.set(e) }
                                    }, "Deploy again" }
                                }
                                button { class: "add wide alt", onclick: move |_| { relay::clear_token(mode); deploy::clear_view(); dep.set(deploy::view()); let n = ver(); ver.set(n + 1); }, "Forget token" }
                            }
                        }
                        if !err().is_empty() { small { class: "nwarn", style: "color:var(--red);padding-left:0", "{err}" } }
                        small { class: "nwarn", style: "padding-left:0",
                            "Only this device can use the relay (see id, at the bottom of Settings). The update check never goes through it." }
                    }
                }
            }
        }
    }
}

fn step_class(s: engine::relay::StepState) -> &'static str {
    use engine::relay::StepState;
    match s {
        StepState::Wait => "rs",
        StepState::Run => "rs run",
        StepState::Ok => "rs ok",
        StepState::Fail => "rs bad",
    }
}

/// Picks a relay platform in the Advanced menu and saves it. A platform that already has a token but nothing
/// deployed yet starts its deploy right away.
fn relay_pick(mut prefs: Signal<Prefs>, mut menu: Signal<bool>, mut err: Signal<String>, m: engine::relay::Mode) {
    use engine::relay::{self, deploy, Mode};
    let mut n = prefs();
    n.relay = m;
    if m != Mode::Mine {
        n.tor_fallback = false; // not needed behind a relay (it can be turned back on in Settings)
    } else if n.kind == Kind::Direct {
        n.kind = Kind::Tor; // Direct only exists with a relay
    }
    prefs.set(n);
    save(n);
    menu.set(false);
    err.set(String::new());
    if m != Mode::Mine {
        let i = relay::info(m);
        if i.has_token && i.domain.is_empty() {
            if let Err(e) = deploy::start_job(m) {
                err.set(e);
            }
        }
    }
}

/// Bottom of Settings: this device's id. The relays you deploy answer only this id. Tap to copy.
#[component]
fn DeviceId() -> Element {
    let id = use_hook(engine::relay::device_id);
    let mut copied = use_signal(|| false);
    let c = id.clone();
    rsx! {
        button { class: "devid rise", style: "--d:5", title: "Copy",
            onclick: move |_| {
                let _ = document::eval(&format!("navigator.clipboard&&navigator.clipboard.writeText('{c}')"));
                copied.set(true);
                spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(1400)).await;
                    copied.set(false);
                });
            },
            span { class: "k", "id" }
            span { class: "v", "{id}" }
            span { class: "cp", if copied() { "Copied" } else { "Copy" } }
        }
    }
}

/// "The relay isn't answering - switch to My network?" The app never switches by itself: it asks. Switching sets
/// the relay to My network (and puts "Connect via Tor" back on) and connects again.
#[component]
fn RelayAlert() -> Element {
    let ctx: Ctx = use_context();
    let mut text = use_signal(|| Option::<String>::None);
    use_future(move || async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
            let a = engine::relay::alert();
            if *text.peek() != a {
                text.set(a);
            }
        }
    });
    let Some(t) = text() else { return rsx! {} };
    rsx! {
        div { class: "scrim", onclick: move |_| { engine::relay::clear_alert(); text.set(None); } }
        div { class: "dlg", role: "alertdialog",
            b { "Relay isn't answering" }
            small { "{t}" }
            small { "Switch to My network and connect without the relay?" }
            div { class: "addrow",
                button { class: "add wide", onclick: move |_| {
                    engine::relay::clear_alert();
                    text.set(None);
                    let (mut prefs, mut status, mut msg) = (ctx.prefs, ctx.status, ctx.msg);
                    let mut n = prefs();
                    n.relay = engine::relay::Mode::Mine;
                    n.tor_fallback = true;
                    if n.kind == Kind::Direct { n.kind = Kind::Tor; }
                    prefs.set(n);
                    save(n);
                    spawn(async move {
                        match status() {
                            Status::Connecting => engine::cancel().await,
                            Status::On => engine::disconnect().await,
                            Status::Off => {}
                        }
                        msg.set(Msg::None);
                        status.set(Status::Off);
                        toggle(ctx);
                    });
                }, "Switch" }
                button { class: "add wide alt", onclick: move |_| { engine::relay::clear_alert(); text.set(None); }, "Keep waiting" }
            }
        }
    }
}

/// Bottom of Settings: puts every setting back to how a fresh install starts. Two taps (the first one arms it).
#[component]
fn ResetButton() -> Element {
    let ctx: Ctx = use_context();
    let mut armed = use_signal(|| false);
    let mut busy = use_signal(|| false);
    rsx! {
        button { class: if armed() { "resetb armed" } else { "resetb" }, disabled: busy(),
            onclick: move |_| {
                if !armed() {
                    armed.set(true);
                    spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(4000)).await;
                        armed.set(false);
                    });
                    return;
                }
                armed.set(false);
                busy.set(true);
                let (mut prefs, mut status, mut msg) = (ctx.prefs, ctx.status, ctx.msg);
                spawn(async move {
                    if status() == Status::Connecting { engine::cancel().await; }
                    engine::reset_all().await;
                    status.set(Status::Off);
                    msg.set(Msg::None);
                    let p = Prefs::default();
                    prefs.set(p);
                    let _ = document::eval("localStorage.removeItem('ovpn');localStorage.removeItem('xvtheme');document.documentElement.setAttribute('data-theme','dark')");
                    busy.set(false);
                });
            },
            if busy() { "Resetting…" } else if armed() { "Tap again: reset all settings" } else { "Reset all settings" }
        }
        small { class: "nwarn", style: "text-align:center", "Disconnects, then forgets preferences, relay tokens and deployments, the custom proxy, the Firefox sign-in and saved scans. The id stays." }
    }
}
