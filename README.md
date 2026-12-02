<div align="center">

<img src="docs/hero.svg" alt="X VPN" width="100%">

<br/>

**A one-button VPN client for Windows, Linux and Android.**
<br/>
Written in Rust. Six engines. It tests them all and keeps the fastest.

<br/>

![Rust](https://img.shields.io/badge/rust-2021-b7410e?style=flat-square&logo=rust&logoColor=white)
![Dioxus](https://img.shields.io/badge/dioxus-0.7-1d4ed8?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-22c55e?style=flat-square)
![Release](https://img.shields.io/github/v/release/amirh00sain/x-vpn?style=flat-square&color=38bdf8)
![Downloads](https://img.shields.io/github/downloads/amirh00sain/x-vpn/total?style=flat-square&color=0b1d3a)

[English](#english) &nbsp;·&nbsp; [فارسی](#فارسی)

</div>

---

<a id="english"></a>

# English

## What is this?

X VPN is a desktop and Android app with a single big button. Press it and the app finds a way out for you: it launches its engines, measures ping and speed on each, and connects through the one that performs best. If that route dies, it falls over to the next.

Every engine ends up as a plain SOCKS5 port on `127.0.0.1`. Everything else in the app (system proxy, speed meter, LAN sharing) sits on top of that port, so it works the same whichever engine you choose.

> **Heads up:** this is a young project. [`docs/NOTES.md`](docs/NOTES.md) lists what has been verified and what hasn't.

## Pick an engine

Settings → **Type**

| Engine | In one line |
|---|---|
| **Tor** | Tor with obfs4 / webtunnel / snowflake bridges. Candidate bridges are tested with a real handshake and the fastest three race to bootstrap. |
| **Opera** | Opera's free VPN, reimplemented in Rust. Discovers servers in every region, keeps the working ones, renews its login every 4 h. |
| **VeePN** | The free VeePN network. Logs in as a guest, probes every free location and uses the fastest. |
| **Aether** | Cloudflare WARP through [Aether](https://github.com/CluvexStudio/Aether), over WireGuard or MASQUE, with ECH, fragmenting and several fallback setups. |
| **Psiphon** | Psiphon's own network via `aether --psiphon-only`, trying CDN fronting and direct shapes in parallel. If none connects, it is retried through Tor. |
| **Firefox** | Mozilla's built-in VPN, through a Firefox Account (a built-in one is bundled; you can sign in with your own). |
| **Auto** | Starts all of the above side by side, lists ping and speed for each, drops anything that hasn't connected in 30 s, and picks the winner. Tap any row to override. |

## Install

Download from [**Releases**](https://github.com/amirh00sain/x-vpn/releases/latest):

| OS | File |
|---|---|
| Linux | `XVPN-x86_64.AppImage` |
| Windows | `XVPN-portable.exe` or `XVPN-setup.exe` |
| Android | `XVPN-universal.apk` |

Tor, Aether and Psiphon are packed inside, so there is nothing else to install. After that the app updates itself: when a newer release exists, a button appears in the top-right corner.

**Connect via Tor** (Settings, on by default): when Opera, VeePN or Firefox can't reach their servers directly, Tor is started just long enough to fetch them, then the app connects directly. Psiphon can't work that way, so with the switch on it is retried *through* Tor, which then stays up while Psiphon runs (slower). Turn the switch off to never start Tor for these types. Auto doesn't use Psiphon's Tor fallback, because it already races a Tor of its own.

## Relay (Settings → Advanced → Relay)

Carries **all of the app's traffic** through a small server of your own: *My network* (default, nothing changes), *Railway*, *Vercel* or *Worker Cloudflare*.

1. Pick a platform and paste its API token. The app starts Tor, deploys the relay through it, and checks it (Tor → Token → Deploy → Build → Verify).
2. Connect as usual. A local SOCKS5 port (`engine/relay/`) tunnels every connection over WebSocket to your relay, and every engine runs through it: Tor (`Socks5Proxy`), Opera, VeePN, Firefox, Aether and Psiphon, including their server tests ("ping") and discovery. Only the update check/download stays outside.
3. The relay answers one thing only: this device's **id** (bottom of Settings). Anything else gets a plain 404.

With a relay on (anything but *My network*): **Connect via Tor** is switched off automatically (the app tells you it isn't needed; you can still turn it on) and a new type, **Direct**, appears: it uses the relay itself as the way out, with no VPN engine in between.

**Custom** relay: enter the address and port of a proxy you already have. SOCKS5, SOCKS4, HTTP and HTTPS are tried side by side with a real request, and the first that works becomes the relay (password-protected proxies aren't supported yet).

If the relay stops answering (three missed checks, 20 s apart, or it can't be reached at connect), the app **asks** whether to switch to My network; it never switches or redeploys by itself. **Reset all settings** (bottom of Settings) clears everything except the id.

Limits: the relay is a TCP gateway, so UDP-based transports (WireGuard, MASQUE h3, Snowflake) can't use it. Vercel Functions have no real WebSocket support, so Vercel may not work or may cut connections. Tokens are stored in `relay.json` in the app folder.
`node src/engine/relay/server/selftest.js` tests the server code locally.

## Using it

**Home screen.** While connected you see your public IP (the exit address, not yours), live download and upload speed, and, for Opera, VeePN and Firefox, a row of location chips. Tap one to switch exit country on the spot. The sun/moon button flips between dark and light themes.

**Tray and window.** Closing the window hides it while the VPN is up. A second launch never opens a second copy; it just sends its command to the first.

**Command line.**

```bash
x-vpn                  # show the window
x-vpn --connect        # connect using the saved engine
x-vpn --disconnect
x-vpn --toggle
x-vpn --type tor|opera|veepn|aether|psiphon|firefox|auto [--connect]
x-vpn --quit
```

On bare compositors (Hyprland, Sway) the tray needs a bar that hosts StatusNotifierItems, e.g. `"tray"` in Waybar. Without one, bind the CLI instead: `bind = SUPER, V, exec, x-vpn --toggle`.

**Extras in Settings**

- **Share on LAN** exposes the local HTTP and SOCKS5 gateway to other devices on your network.
- **Scanner** adds a Scan tab that tests Tor bridges, WireGuard endpoints and MASQUE endpoints, then saves the fastest.
- **Log** adds a live, searchable, colour-coded log tab. It only lives in memory.
- **Firefox sign-in** handles email codes, authenticator codes, unblock codes, confirmation links and captchas. If Fastly blocks the direct route there is a *Sign in with browser* fallback (needs `webkit2gtk-4.1` on Linux).
- **MITM** (Type → MITM) uses the merged `assets/mitm-domainfronting.json` profile: ~380 domains in ordered routes pick, per site, DNS (DoH / system / Cloudflare-Fastly-X redirect IPs), SNI and the `oob`/`fragA`/`fragB` fragment shape; unlisted sites get a real IP via DoH, `example.com` SNI and a fragmented ClientHello (then real-SNI / CDN fallbacks); the fastest shape is remembered and connections are reused. Add sites via `<config>/x-vpn/mitm/profile.json` without rebuilding. On Android the CA is installed through the system dialog (no root); apps that don't trust user CAs fall back to a plain tunnel. See [`docs/NOTES.md`](docs/NOTES.md).

## How it fits together

```mermaid
flowchart TB
    UI["Dioxus UI"] --> M["Engine manager"]
    M --> T["Tor"] & O["Opera"] & V["VeePN"] & A["Aether (WARP / Psiphon)"] & F["Firefox"]
    T & O & V & A & F --> S["SOCKS5 on 127.0.0.1"]
    S --> G["HTTP + SOCKS5 gateway"]
    G --> P["System proxy (desktop)"]
    G -.->|optional| L["Your LAN"]
    S --> D["VpnService + tun2proxy (Android)"]
```

On desktop the system proxy is the only mode (Windows registry, GNOME, KDE). Your previous proxy settings are saved first and restored on disconnect, and again at next start if the app crashed. On Android a `VpnService` builds the TUN device and `tun2proxy` forwards it to the engine; the app excludes itself so the engines keep their own path.

## Build it yourself

```bash
git clone https://github.com/amirh00sain/x-vpn.git && cd x-vpn
cargo install dioxus-cli --version 0.7.10 --locked

# UI preview only, nothing is routed
dx serve --platform desktop --features demo

# real engines, pointing at an unpacked Tor Expert Bundle
X_VPN_TOR_DIR=/path/to/bundle dx serve --platform desktop

# single-file release with everything embedded (what CI does)
dx bundle --platform linux --release --package-types appimage \
  --features embed-tor,embed-helper,embed-aether
```

| Feature | Effect |
|---|---|
| `demo` | Fake connection, for UI work |
| `embed-tor` | Bake in `sidecar/tor-bundle.tar.gz` |
| `embed-aether` | Bake in `sidecar/aether-bundle.tar.gz` |
| `embed-helper` | Bake in the elevated helper |

Own Tor bridges go in `<config>/x-vpn/bridges.txt`, one per line. For Android releases, set the repo secrets `ANDROID_KEYSTORE_B64`, `ANDROID_KEYSTORE_PASSWORD` (and optionally `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`); updates only install over an APK signed with the same key.

## Repo map

```
src/main.rs          UI (Home, Scan, Log, Settings)
src/engine/          one module per engine, plus auto, share, sysproxy, update
android/             VpnService and Kotlin glue
helper/              elevated tun2proxy helper (separate crate)
assets/ bridges/     CSS/JS, default Firefox account, built-in bridges
docs/                notes and README graphics
.github/workflows/   CI for AppImage, Windows, Android and releases
```

## Not done yet

- macOS
- Checksum / signature check of the downloaded Tor bundle
- Meek-fronted access to Tor's circumvention API
- Android: no callback when the user revokes the VPN in system settings

## License and thanks

MIT, see [LICENSE](./LICENSE). Pull requests and issues are welcome.

Built on [Dioxus](https://dioxuslabs.com), [Tor Expert Bundle](https://www.torproject.org), [Aether](https://github.com/CluvexStudio/Aether) (AGPL-3.0, run as a separate process) and [tun2proxy](https://github.com/tun2proxy/tun2proxy).

<div align="right"><a href="#english">⬆ back to top</a></div>

---

<a id="فارسی"></a>

<div dir="rtl" align="right">

# فارسی

## این برنامه چیست؟

X VPN یک برنامه دسکتاپ و اندروید با یک دکمه بزرگ است. روی آن بزنید تا برنامه خودش راه خروج را پیدا کند: موتورهایش را اجرا می‌کند، پینگ و سرعت هرکدام را اندازه می‌گیرد و از بهترین‌شان وصل می‌شود. اگر آن مسیر قطع شود، به مسیر بعدی می‌رود.

هر موتور در نهایت فقط یک پورت SOCKS5 روی `127.0.0.1` است. بقیه بخش‌های برنامه (پروکسی سیستم، سرعت‌سنج، اشتراک روی شبکه محلی) روی همین پورت سوار می‌شوند، پس با هر موتوری که انتخاب کنید یکسان کار می‌کنند.

> **توجه:** پروژه هنوز جوان است. فایل [`docs/NOTES.md`](docs/NOTES.md) نشان می‌دهد چه بخش‌هایی تست شده و چه بخش‌هایی نه.

## یک موتور انتخاب کنید

تنظیمات ← **Type**

| موتور | در یک جمله |
|---|---|
| **Tor** | Tor با بریج‌های obfs4 / webtunnel / snowflake. بریج‌های کاندیدا با هندشیک واقعی تست می‌شوند و سه‌تای سریع‌تر برای بوت‌استرپ رقابت می‌کنند. |
| **Opera** | VPN رایگان Opera که از نو با Rust نوشته شده. سرورهای همه مناطق را پیدا می‌کند، سالم‌ها را نگه می‌دارد و هر ۴ ساعت ورودش را تمدید می‌کند. |
| **VeePN** | شبکه رایگان VeePN. به‌عنوان مهمان وارد می‌شود، همه لوکیشن‌های رایگان را می‌سنجد و سریع‌ترین را برمی‌دارد. |
| **Aether** | Cloudflare WARP از طریق [Aether](https://github.com/CluvexStudio/Aether)، روی WireGuard یا MASQUE، با ECH، فرگمنت و چند حالت جایگزین. |
| **Psiphon** | شبکه خود Psiphon با `aether --psiphon-only`؛ حالت‌های CDN-fronting و مستقیم را همزمان امتحان می‌کند. اگر هیچ‌کدام وصل نشد، از طریق Tor دوباره امتحان می‌شود. |
| **Firefox** | VPN داخلی Mozilla از طریق حساب Firefox (یک حساب پیش‌فرض داخل برنامه هست و می‌توانید با حساب خودتان وارد شوید). |
| **Auto** | همه موارد بالا را کنار هم اجرا می‌کند، پینگ و سرعت هرکدام را نشان می‌دهد، هر چیزی که تا ۳۰ ثانیه وصل نشود کنار می‌رود و برنده انتخاب می‌شود. با لمس هر ردیف می‌توانید دستی عوضش کنید. |

## نصب

از صفحه [**Releases**](https://github.com/amirh00sain/x-vpn/releases/latest) دانلود کنید:

| سیستم‌عامل | فایل |
|---|---|
| لینوکس | `XVPN-x86_64.AppImage` |
| ویندوز | `XVPN-portable.exe` یا `XVPN-setup.exe` |
| اندروید | `XVPN-universal.apk` |

Tor، Aether و Psiphon داخل فایل هستند و چیز دیگری لازم نیست نصب کنید. بعد از آن برنامه خودش آپدیت می‌شود: وقتی نسخه جدیدتری باشد، یک دکمه بالا سمت راست ظاهر می‌شود.

**Connect via Tor** (تنظیمات، به‌صورت پیش‌فرض روشن): وقتی Opera، VeePN یا Firefox مستقیم به سرورهایشان نمی‌رسند، Tor فقط تا گرفتن سرورها بالا می‌آید و بعد برنامه مستقیم وصل می‌شود. Psiphon این‌طور کار نمی‌کند، پس با روشن بودن گزینه، Psiphon *از داخل* Tor دوباره امتحان می‌شود و Tor تا وقتی Psiphon هست روشن می‌ماند (کندتر). با خاموش کردن گزینه، برای این type‌ها هیچ‌وقت Tor استارت نمی‌شود. Auto از فالبک Tor برای Psiphon استفاده نمی‌کند، چون خودش یک Tor جدا دارد.

## استفاده

**صفحه اصلی.** وقتی وصل هستید، IP عمومی (آدرس خروجی، نه آدرس خودتان)، سرعت دانلود و آپلود لحظه‌ای و برای Opera و VeePN و Firefox یک ردیف چیپ لوکیشن می‌بینید. لمس هر چیپ، کشور خروجی را همان لحظه عوض می‌کند. دکمه خورشید/ماه بین تم تیره و روشن جابه‌جا می‌شود.

**تری و پنجره.** تا وقتی VPN روشن است، بستن پنجره فقط آن را مخفی می‌کند. اجرای دوباره برنامه نمونه دوم باز نمی‌کند و فقط دستورش را به نمونه اول می‌دهد.

**خط فرمان.**

</div>

```bash
x-vpn                  # show the window
x-vpn --connect        # connect using the saved engine
x-vpn --disconnect
x-vpn --toggle
x-vpn --type tor|opera|veepn|aether|psiphon|firefox|auto [--connect]
x-vpn --quit
```

<div dir="rtl" align="right">

روی کامپوزیتورهای ساده (Hyprland، Sway) آیکون تری به نواری نیاز دارد که StatusNotifierItem را میزبانی کند، مثلاً `"tray"` در Waybar. اگر چنین نواری ندارید، خط فرمان را بایند کنید: `bind = SUPER, V, exec, x-vpn --toggle`.

**امکانات اضافه در تنظیمات**

- **Share on LAN** گیت‌وی محلی HTTP و SOCKS5 را برای بقیه دستگاه‌های شبکه شما باز می‌کند.
- **Scanner** یک تب Scan اضافه می‌کند که بریج‌های Tor و اندپوینت‌های WireGuard و MASQUE را تست می‌کند و سریع‌ترین‌ها را ذخیره می‌کند.
- **Log** یک تب لاگ زنده، قابل جستجو و رنگی اضافه می‌کند که فقط در حافظه می‌ماند.
- **ورود به Firefox** کد ایمیل، کد احراز هویت، کد unblock، لینک تأیید و کپچا را پشتیبانی می‑کند. اگر Fastly مسیر مستقیم را ببندد، گزینه *Sign in with browser* هست (روی لینوکس به `webkit2gtk-4.1` نیاز دارد).
- **MITM** (Type → MITM) از پروفایل ترکیبی `assets/mitm-domainfronting.json` استفاده می‑کند: حدود ۳۸۰ دامنه در مسیرهای مرتب، برای هر سایت DNS (DoH / سیستم / IPهای ردایرکت Cloudflare‑Fastly‑X)، SNI و شکل تکه‑سازی `oob`/`fragA`/`fragB` را تعیین می‑کند؛ سایتهای خارج از لیست هم IP واقعی از DoH میگیرند، SNI آنها `example.com` میشود و ClientHelloشان تکه‑سازی میشود (سپس فالبک به SNI واقعی و IPهای CDN)؛ سریع‑ترین شکل ذخیره و اتصالات بازاستفاده می‑شوند. با `<config>/x-vpn/mitm/profile.json` می‑شود سایت‌های بیشتر اضافه کرد بدون rebuild. روی اندروید سرتیفیکیت با دیالوگ سیستم و بدون روت نصب می‑شود؛ برنامه‑هایی که CA کاربر را قبول ندارند به تونل ساده می‑روند. جزئیات در [`docs/NOTES.md`](docs/NOTES.md).

## ساختار کلی

</div>

```mermaid
flowchart TB
    UI["Dioxus UI"] --> M["Engine manager"]
    M --> T["Tor"] & O["Opera"] & V["VeePN"] & A["Aether (WARP / Psiphon)"] & F["Firefox"]
    T & O & V & A & F --> S["SOCKS5 on 127.0.0.1"]
    S --> G["HTTP + SOCKS5 gateway"]
    G --> P["System proxy (desktop)"]
    G -.->|optional| L["Your LAN"]
    S --> D["VpnService + tun2proxy (Android)"]
```

<div dir="rtl" align="right">

روی دسکتاپ پروکسی سیستم تنها حالت است (رجیستری ویندوز، GNOME، KDE). تنظیمات قبلی پروکسی شما اول ذخیره می‌شود و هنگام قطع اتصال بازگردانده می‌شود، و اگر برنامه کرش کند در اجرای بعدی. روی اندروید یک `VpnService` دستگاه TUN را می‌سازد و `tun2proxy` آن را به موتور فوروارد می‌کند؛ خود برنامه از VPN مستثنا می‌شود تا موتورها مسیر خودشان را داشته باشند.

## ساخت از سورس

</div>

```bash
git clone https://github.com/amirh00sain/x-vpn.git && cd x-vpn
cargo install dioxus-cli --version 0.7.10 --locked

# UI preview only, nothing is routed
dx serve --platform desktop --features demo

# real engines, pointing at an unpacked Tor Expert Bundle
X_VPN_TOR_DIR=/path/to/bundle dx serve --platform desktop

# single-file release with everything embedded (what CI does)
dx bundle --platform linux --release --package-types appimage \
  --features embed-tor,embed-helper,embed-aether
```

<div dir="rtl" align="right">

| فیچر | اثر |
|---|---|
| `demo` | اتصال ظاهری، برای کار روی رابط |
| `embed-tor` | جاسازی `sidecar/tor-bundle.tar.gz` |
| `embed-aether` | جاسازی `sidecar/aether-bundle.tar.gz` |
| `embed-helper` | جاسازی هلپر ارتقایافته |

بریج‌های Tor شخصی را در `<config>/x-vpn/bridges.txt` بگذارید، هر کدام در یک خط. برای ریلیز اندروید، سکرت‌های `ANDROID_KEYSTORE_B64` و `ANDROID_KEYSTORE_PASSWORD` (و در صورت نیاز `ANDROID_KEY_ALIAS` و `ANDROID_KEY_PASSWORD`) را در ریپو تنظیم کنید؛ آپدیت فقط روی APK‌ای نصب می‌شود که با همان کلید امضا شده باشد.

## نقشه ریپو

</div>

```
src/main.rs          UI (Home, Scan, Log, Settings)
src/engine/          one module per engine, plus auto, share, sysproxy, update
android/             VpnService and Kotlin glue
helper/              elevated tun2proxy helper (separate crate)
assets/ bridges/     CSS/JS, default Firefox account, built-in bridges
docs/                notes and README graphics
.github/workflows/   CI for AppImage, Windows, Android and releases
```

<div dir="rtl" align="right">

## هنوز انجام نشده

- macOS
- بررسی چک‌سام / امضای باندل دانلودشده Tor
- دسترسی Meek-fronted به API دور زدن سانسور Tor
- اندروید: وقتی کاربر VPN را از تنظیمات سیستم لغو کند، برنامه خبردار نمی‌شود

## لایسنس و سپاس

MIT، فایل [LICENSE](./LICENSE) را ببینید. Pull Request و Issue خوش‌آمد است.

روی [Dioxus](https://dioxuslabs.com)، [Tor Expert Bundle](https://www.torproject.org)، [Aether](https://github.com/CluvexStudio/Aether) (با لایسنس AGPL-3.0 و به‌صورت پروسه جدا اجرا می‌شود) و [tun2proxy](https://github.com/tun2proxy/tun2proxy) ساخته شده است.

<a href="#فارسی">⬆ بازگشت به بالا</a>

</div>
