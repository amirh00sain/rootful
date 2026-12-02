//! Firefox engine: Mozilla's free built-in VPN (a Firefox Account's 50 GB/month), carried over Fastly's
//! CONNECT proxies, the same way Firefox itself does it — minus Fastly's anti-bot challenge (see fxa.rs).
//!
//! `Instance::start` does everything on its own, like the Opera/VeePN engines:
//!   1. loads an account (the user's own, if they signed in here, else the app's built-in default),
//!   2. fetches the server list (Mozilla's Remote Settings, no account needed) and an OAuth-backed
//!      ProxyPass (Guardian),
//!   3. tests the servers in parallel and keeps the working ones, fastest first,
//!   4. listens on a random 127.0.0.1 SOCKS5 port; the pass is renewed in the background.

mod fxa;
mod guardian;
mod serverlist;

use super::Say;
use serde_json::Value;
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, RwLock,
    },
    time::{Duration, Instant, SystemTime},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_rustls::client::TlsStream;

const REFRESH_LEAD: Duration = Duration::from_secs(2 * 60); // renew the pass 2 minutes before it expires
const OAUTH_LEAD: Duration = Duration::from_secs(2 * 60);

// ------------------------------------------------------------------------------------------- account storage

/// One signed-in Firefox Account's OAuth credentials. `obtained` + `expires_in` decide when the access
/// token itself needs an OAuth refresh (the ProxyPass, much shorter-lived, is renewed separately).
#[derive(Clone)]
struct Account {
    email: String,
    access_token: String,
    refresh_token: String,
    obtained: SystemTime,
    expires_in: Duration,
}

impl Account {
    fn to_json(&self) -> Value {
        serde_json::json!({
            "email": self.email,
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "obtained": self.obtained.duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),
            "expires_in": self.expires_in.as_secs(),
        })
    }

    fn from_json(v: &Value) -> Option<Account> {
        Some(Account {
            email: v.get("email")?.as_str()?.to_string(),
            access_token: v.get("access_token")?.as_str()?.to_string(),
            refresh_token: v.get("refresh_token")?.as_str()?.to_string(),
            obtained: std::time::UNIX_EPOCH + Duration::from_secs(v.get("obtained")?.as_u64()?),
            expires_in: Duration::from_secs(v.get("expires_in")?.as_u64()?),
        })
    }

    fn access_token_valid(&self) -> bool {
        self.obtained + self.expires_in.saturating_sub(OAUTH_LEAD) > SystemTime::now()
    }
}

/// The account bundled with the app (embedded at build time from `assets/firefox_default.json`), used
/// until the person signs in with their own. Email is cosmetic: Guardian only looks at the access token.
const DEFAULT_ACCOUNT_JSON: &str = include_str!("../../../assets/firefox_default.json");

fn own_account_path(store_root: &Path) -> PathBuf {
    store_root.join("firefox_account.json")
}

fn default_cache_path(store_root: &Path) -> PathBuf {
    store_root.join("firefox_default_cache.json")
}

/// The account's own sign-in, if the person has signed in here; `None` means the default account is used.
pub fn signed_in_email(store_root: &Path) -> Option<String> {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(own_account_path(store_root)).ok()?).ok()?;
    v.get("email")?.as_str().map(str::to_string)
}

pub fn sign_out(store_root: &Path) {
    let _ = std::fs::remove_file(own_account_path(store_root));
}

/// The account's own sign-in if there is one, else the cached (possibly refreshed) default, else the
/// built-in default straight from the binary. `is_own` says which file a refreshed token should be
/// written back to.
fn load_account(store_root: &Path) -> (Account, bool) {
    if let Some(v) = std::fs::read_to_string(own_account_path(store_root)).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
        if let Some(a) = Account::from_json(&v) {
            return (a, true);
        }
    }
    if let Some(v) = std::fs::read_to_string(default_cache_path(store_root)).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok())
    {
        if let Some(a) = Account::from_json(&v) {
            return (a, false);
        }
    }
    let v: Value = serde_json::from_str(DEFAULT_ACCOUNT_JSON).expect("assets/firefox_default.json is valid JSON");
    let a = Account {
        email: v["email"].as_str().unwrap_or("default").to_string(),
        access_token: v["access_token"].as_str().unwrap_or_default().to_string(),
        refresh_token: v["refresh_token"].as_str().unwrap_or_default().to_string(),
        obtained: std::time::UNIX_EPOCH + Duration::from_secs(v["obtained"].as_u64().unwrap_or(0)),
        expires_in: Duration::from_secs(v["expires_in"].as_u64().unwrap_or(0)),
    };
    (a, false)
}

fn save_account(store_root: &Path, a: &Account, is_own: bool) {
    let path = if is_own { own_account_path(store_root) } else { default_cache_path(store_root) };
    let _ = std::fs::write(path, a.to_json().to_string());
}

// ------------------------------------------------------------------------------------- sign-in flow (Arman)
//
// The whole interactive sign-in is a background state machine, like Arman's `signin_flow.go`. Each time FxA
// needs something from the person it publishes a `need_*` step and waits for `answer()`. The UI polls
// `signin_state()` and shows the right prompt (including the image CAPTCHA, when Fastly asks for one).

/// Steps of a sign-in, the same vocabulary Arman's dashboard uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignInStep {
    Working,
    NeedEmailCode,
    NeedTotp,
    NeedUnblockCode,
    NeedCaptcha,
    NeedEmailLink,
    Done,
    Failed,
    Cancelled,
}

impl SignInStep {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Working => "working",
            Self::NeedEmailCode => "need_email_code",
            Self::NeedTotp => "need_totp",
            Self::NeedUnblockCode => "need_unblock_code",
            Self::NeedCaptcha => "need_captcha",
            Self::NeedEmailLink => "need_email_link",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
    pub fn needs_input(self) -> bool {
        matches!(self, Self::NeedEmailCode | Self::NeedTotp | Self::NeedUnblockCode | Self::NeedCaptcha | Self::NeedEmailLink)
    }
}

/// What the UI sees of a sign-in. Never contains the password or any token.
#[derive(Clone, Debug, PartialEq)]
pub struct SignInView {
    pub step: SignInStep,
    pub email: String,
    pub message: String,
    pub error: String,
    /// A stable identifier for the UI to translate (`wrong_code`, `blocked`, `network`, ...).
    pub error_code: String,
    /// A `data:image/...` URL, only during `NeedCaptcha`.
    pub captcha: String,
    /// Set once Mozilla accepted the email and password (only confirmations remain).
    pub password_accepted: bool,
}

const SIGNIN_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const MAX_ATTEMPTS: usize = 5;

struct SignInSession {
    state: tokio::sync::Mutex<SignInView>,
    input_tx: tokio::sync::mpsc::UnboundedSender<String>,
    input_rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<String>>,
    cancel: watch::Sender<bool>,
    started: Instant,
}

static SIGNIN: std::sync::Mutex<Option<Arc<SignInSession>>> = std::sync::Mutex::new(None);

fn current() -> Option<Arc<SignInSession>> {
    SIGNIN.lock().ok().and_then(|g| g.clone())
}

fn snapshot(s: &Arc<SignInSession>) -> SignInView {
    s.state.try_lock().map(|g| g.clone()).unwrap_or_else(|_| SignInView {
        step: SignInStep::Working,
        email: String::new(),
        message: String::new(),
        error: String::new(),
        error_code: String::new(),
        captcha: String::new(),
        password_accepted: false,
    })
}

fn set(s: &Arc<SignInSession>, step: SignInStep, message: &str, error: &str, error_code: &str, captcha: &str) {
    if let Ok(mut g) = s.state.try_lock() {
        g.step = step;
        g.message = message.to_string();
        g.error = error.to_string();
        g.error_code = error_code.to_string();
        g.captcha = captcha.to_string();
    }
}

/// Creates a sign-in session and publishes it to the UI.
fn new_session(email: &str, message: &str) -> Arc<SignInSession> {
    cancel_signin();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let (cancel_tx, _) = watch::channel(false);
    let s = Arc::new(SignInSession {
        state: tokio::sync::Mutex::new(SignInView {
            step: SignInStep::Working,
            email: email.to_string(),
            message: message.to_string(),
            error: String::new(),
            error_code: String::new(),
            captcha: String::new(),
            password_accepted: false,
        }),
        input_tx: tx,
        input_rx: tokio::sync::Mutex::new(rx),
        cancel: cancel_tx,
        started: Instant::now(),
    });
    if let Ok(mut g) = SIGNIN.lock() {
        *g = Some(s.clone());
    }
    s
}

/// Starts a sign-in in the background and returns its first view (`working`). Like Arman's direct sign-in it
/// handles everything FxA asks for; a blocked sign-in can still be finished with a CAPTCHA in the dialog.
pub fn start_login(store_root: &Path, email: &str, password: &str) -> Result<SignInView, String> {
    let email = fxa::normalize_email(email);
    if email.is_empty() || password.is_empty() {
        return Err("Enter an email and password".into());
    }
    let s = new_session(&email, "Signing in");
    let root = store_root.to_path_buf();
    let pw = password.to_string();
    let task = s.clone();
    super::rt().spawn(async move { run(task, root, email, pw).await });
    Ok(snapshot(&s))
}

/// Arman's browser sign-in: accounts.firefox.com is shown in a WebKit window as Firefox desktop's sync
/// sign-in, so any code or CAPTCHA is handled on the page itself. Only the session token is captured here;
/// the Rust side waits for FxA to confirm the session and then exchanges it for OAuth tokens.
pub fn start_browser_login(store_root: &Path) -> Result<SignInView, String> {
    let s = new_session("", "Opening Mozilla's secure sign-in window…");
    let root = store_root.to_path_buf();
    let task = s.clone();
    super::rt().spawn(async move { run_browser(task, root).await });
    Ok(snapshot(&s))
}

/// The current sign-in's view, if any. The UI polls this while the dialog is open.
pub fn signin_state() -> Option<SignInView> {
    current().as_ref().map(snapshot)
}

/// Delivers the person's answer (a code, CAPTCHA characters, or just "ok" for a confirmation link).
pub fn answer(value: String) -> Result<(), String> {
    let Some(s) = current() else { return Err("No sign-in is in progress".into()) };
    if !snapshot(&s).step.needs_input() {
        return Err("This sign-in is not waiting for input".into());
    }
    s.input_tx.send(value).map_err(|_| "This sign-in is no longer running".into())
}

/// Cancels the sign-in (the person closed the dialog, or pressed Cancel while FxA showed a CAPTCHA).
pub fn cancel_signin() {
    let old = SIGNIN.lock().ok().and_then(|mut g| g.take());
    if let Some(s) = old {
        let _ = s.cancel.send(true);
        set(&s, SignInStep::Cancelled, "Sign-in cancelled", "", "", "");
    }
}

/// Forgets the finished sign-in so the dialog goes back to the sign-in form.
pub fn clear_signin() {
    cancel_signin();
}

async fn cancelled(s: &Arc<SignInSession>) {
    let mut rx = s.cancel.subscribe();
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Publishes a `need_*` step and waits for `answer()`, the sign-in's 15-minute deadline, or a cancel.
async fn ask(s: &Arc<SignInSession>, step: SignInStep, message: String, error: &str, error_code: &str, captcha: &str) -> Result<String, FlowErr> {
    if *s.cancel.borrow() {
        return Err(FlowErr::Cancelled);
    }
    set(s, step, &message, error, error_code, captcha);
    let deadline = tokio::time::Instant::from_std(s.started + SIGNIN_TIMEOUT);
    let mut rx = s.input_rx.lock().await;
    let value = tokio::select! {
        v = rx.recv() => v.ok_or_else(|| FlowErr::Message("The sign-in dialog closed".into()))?,
        _ = tokio::time::sleep_until(deadline) => return Err(FlowErr::TimedOut),
        _ = cancelled(s) => return Err(FlowErr::Cancelled),
    };
    set(s, SignInStep::Working, "Checking", "", "", "");
    Ok(value)
}

#[derive(Debug)]
enum FlowErr {
    Fxa(fxa::FxaError),
    Cancelled,
    TimedOut,
    TooManyCodes,
    TokenBlocked(String),
    Message(String),
}

impl FlowErr {
    /// Stable code for the UI, as in Arman's `signInFailure`.
    fn code(&self) -> &'static str {
        match self {
            Self::Fxa(e) => match e.errno() {
                fxa::ERRNO_NO_ACCOUNT => "no_account",
                fxa::ERRNO_WRONG_PASSWORD => "wrong_password",
                fxa::ERRNO_THROTTLED => "too_many_attempts",
                fxa::ERRNO_NO_PASSWORD => "no_password",
                fxa::ERRNO_UNBLOCK_REJECTED | fxa::ERRNO_REQUEST_BLOCKED => "unblock_code_rejected",
                _ if e.status() == 429 => "too_many_attempts",
                _ if e.blocked() => "blocked",
                _ if e.status() == 408 || matches!(e, fxa::FxaError::Net(_)) => "network",
                _ => "",
            },
            Self::Cancelled => "",
            Self::TimedOut => "timed_out",
            Self::TooManyCodes => "too_many_codes",
            Self::TokenBlocked(_) => "token_blocked",
            Self::Message(_) => "",
        }
    }

    fn text(&self) -> String {
        match self {
            Self::Fxa(e) => match e.errno() {
                fxa::ERRNO_NO_ACCOUNT => "No Firefox Account exists for this email.".into(),
                fxa::ERRNO_WRONG_PASSWORD => "Incorrect password.".into(),
                fxa::ERRNO_THROTTLED => "Too many attempts. Wait a while and try again.".into(),
                fxa::ERRNO_NO_PASSWORD => "This account has no password: it was made with Google or Apple sign-in. Set one on accounts.firefox.com, then sign in with it.".into(),
                fxa::ERRNO_UNBLOCK_REJECTED | fxa::ERRNO_REQUEST_BLOCKED => "The unblock code was not accepted.".into(),
                _ if e.status() == 429 => "Too many attempts. Wait a while and try again.".into(),
                _ if e.blocked() => "Mozilla's security check refused this sign-in from here. Use 'Sign in with browser' below: codes and the CAPTCHA are handled on the page itself.".into(),
                _ => e.message(),
            },
            Self::Cancelled => "Sign-in cancelled".into(),
            Self::TimedOut => "The sign-in took too long. Start it again.".into(),
            Self::TooManyCodes => "Too many wrong codes. Start the sign-in again.".into(),
            Self::TokenBlocked(s) => format!("Mozilla did not complete the final step of adding the account: {s}"),
            Self::Message(s) => s.clone(),
        }
    }
}

fn wrong_code(e: &fxa::FxaError, totp: bool) -> bool {
    let _ = totp; // 152 is the TOTP errno; the sentinel covers servers that answer `success: false`.
    matches!(e, fxa::FxaError::TotpRejected) || [105, 152, 183].contains(&e.errno())
}

async fn run(s: Arc<SignInSession>, root: PathBuf, email: String, password: String) {
    // Subscribe before the first request: a challenge can ask for a CAPTCHA while FxA is answering it.
    let captcha_rx = fxa::subscribe_captcha();
    let bridge = s.clone();
    let captcha_task = tokio::spawn(async move { captcha_bridge(&bridge, captcha_rx).await });
    let result = flow(&s, &root, &email, &password).await;
    captcha_task.abort();
    match result {
        Ok(()) => set(&s, SignInStep::Done, "Account added", "", "", ""),
        Err(FlowErr::Cancelled) => set(&s, SignInStep::Cancelled, "Sign-in cancelled", "", "", ""),
        Err(e) => {
            let code = e.code();
            let text = e.text();
            set(&s, SignInStep::Failed, "The account was not added.", &text, code, "");
        }
    }
}

/// The WebKit host used by the browser sign-in. Embedded so an AppImage / portable exe stays one file.
#[cfg(not(target_os = "android"))]
const BROWSER_SIGNIN_PY: &str = include_str!("browser_signin.py");

/// Arman's browser sign-in: the page handles codes and CAPTCHAs; we only need its session token, then wait for
/// confirmation and mint the offline OAuth credentials. The window is closed as soon as the tokens exist.
async fn run_browser(s: Arc<SignInSession>, root: PathBuf) {
    let result = browser_flow(&s, &root).await;
    match result {
        Ok(email) => {
            if let Ok(mut g) = s.state.try_lock() {
                g.email = email;
            }
            set(&s, SignInStep::Done, "Account added", "", "", "");
        }
        Err(FlowErr::Cancelled) => set(&s, SignInStep::Cancelled, "Sign-in cancelled", "", "", ""),
        Err(e) => {
            let code = e.code();
            let text = e.text();
            set(&s, SignInStep::Failed, "The account was not added.", &text, code, "");
        }
    }
}

#[cfg(target_os = "android")]
async fn browser_flow(s: &Arc<SignInSession>, root: &Path) -> Result<String, FlowErr> {
    // No python3 / WebKitGTK on Android: the Kotlin FxaSignInActivity (a WebView) does the same job.
    crate::platform::android::fxa_open().map_err(|e| FlowErr::Message(format!("Can't open the sign-in window ({e})")))?;
    let started = Instant::now();
    let (email, session_token) = loop {
        if started.elapsed() >= Duration::from_secs(15 * 60) {
            let _ = crate::platform::android::fxa_close();
            return Err(FlowErr::TimedOut);
        }
        if let Ok(r) = crate::platform::android::fxa_result() {
            if !r.is_empty() {
                if let Ok(v) = serde_json::from_str::<Value>(&r) {
                    if let (Some(em), Some(tok)) = (v["email"].as_str(), v["sessionToken"].as_str()) {
                        break (em.to_string(), tok.to_string());
                    }
                }
            }
        }
        if matches!(crate::platform::android::fxa_closed(), Ok(true)) {
            return Err(FlowErr::Message("The sign-in window was closed before FxA handed over the session".into()));
        }
        tokio::select! {
            _ = sleep(Duration::from_millis(500)) => {}
            _ = cancelled(s) => {
                let _ = crate::platform::android::fxa_close();
                return Err(FlowErr::Cancelled);
            }
        }
    };
    let r = browser_finish(s, root, email, session_token).await;
    let _ = crate::platform::android::fxa_close();
    r
}

#[cfg(not(target_os = "android"))]
async fn browser_flow(s: &Arc<SignInSession>, root: &Path) -> Result<String, FlowErr> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

    let mut child = tokio::process::Command::new("python3")
        .arg("-c")
        .arg(BROWSER_SIGNIN_PY)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| FlowErr::Message(format!("Can't start the sign-in window ({e})")))?;
    let stdout = child.stdout.take().ok_or_else(|| FlowErr::Message("The sign-in window has no output".into()))?;
    let mut stderr = child.stderr.take().ok_or_else(|| FlowErr::Message("The sign-in window has no error output".into()))?;
    // Drain stderr in the background: WebKitGTK writes there, and a full pipe would block the page.
    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).trim().to_string()
    });

    let mut lines = BufReader::new(stdout).lines();
    let (email, session_token) = loop {
        let line = tokio::time::timeout(Duration::from_secs(15 * 60), lines.next_line())
            .await
            .map_err(|_| FlowErr::TimedOut)?
            .map_err(|e| FlowErr::Message(format!("Can't read the sign-in window: {e}")))?;
        let Some(line) = line else {
            let err = err_task.await.unwrap_or_default();
            return Err(FlowErr::Message(if err.contains("WebKitGTK") || err.contains("gi") || err.contains("Gtk") {
                format!("{err}\nInstall: sudo pacman -S webkit2gtk-4.1 python-gobject")
            } else if err.is_empty() {
                "The sign-in window was closed before FxA handed over the session".into()
            } else {
                err
            }));
        };
        if let Ok(v) = serde_json::from_str::<Value>(&line) {
            if let (Some(em), Some(tok)) = (v["email"].as_str(), v["sessionToken"].as_str()) {
                break (em.to_string(), tok.to_string());
            }
        }
    };

    let r = browser_finish(s, root, email, session_token).await;
    // Tokens are saved (or the sign-in failed): close the browser window.
    drop(child);
    err_task.abort();
    r
}

/// Shared by the desktop and Android windows: waits for FxA to confirm the session, mints the offline OAuth tokens, saves them.
async fn browser_finish(s: &Arc<SignInSession>, root: &Path, email: String, session_token: String) -> Result<String, FlowErr> {
    set(s, SignInStep::Working, "Waiting for the sign-in to be confirmed in the browser…", "", "", "");
    if let Ok(mut g) = s.state.try_lock() {
        g.email = email.clone();
        g.password_accepted = true;
    }
    let deadline = s.started + SIGNIN_TIMEOUT;
    loop {
        if Instant::now() >= deadline {
            return Err(FlowErr::TimedOut);
        }
        match fxa::session_verified(&session_token, None).await {
            Ok(true) => break,
            // The page may hand the token over before the person enters the emailed / authenticator code.
            Ok(false) => {}
            Err(e) if e.errno() != 0 => return Err(FlowErr::Fxa(e)),
            Err(e) if e.blocked() || e.status() == 406 => return Err(FlowErr::TokenBlocked(e.message())),
            Err(_) => {} // temporary failure: ask again in 3 seconds
        }
        tokio::select! {
            _ = sleep(Duration::from_secs(3)) => {}
            _ = cancelled(s) => return Err(FlowErr::Cancelled),
        }
    }

    set(s, SignInStep::Working, "Getting the account token", "", "", "");
    let mut token = fxa::oauth_token(&session_token, None).await;
    for _ in 0..9 {
        let unverified = matches!(&token, Err(e) if e.errno() == fxa::ERRNO_UNVERIFIED_ACCOUNT || e.errno() == fxa::ERRNO_UNVERIFIED_SESSION);
        if !unverified {
            break;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        token = fxa::oauth_token(&session_token, None).await;
    }
    let tok = match token {
        Ok(t) => t,
        Err(e) if e.blocked() || e.status() == 406 => return Err(FlowErr::TokenBlocked(e.message())),
        Err(e) => return Err(FlowErr::Fxa(e)),
    };
    let _ = fxa::destroy_session(&session_token, None).await;
    let account = Account {
        email: email.clone(),
        access_token: tok.access_token,
        refresh_token: tok.refresh_token,
        obtained: SystemTime::now(),
        expires_in: Duration::from_secs(tok.expires_in.max(0) as u64),
    };
    save_account(root, &account, true);
    Ok(email)
}

/// Forwards Fastly's image CAPTCHA to the sign-in dialog and returns the characters the person types.
async fn captcha_bridge(s: &Arc<SignInSession>, mut rx: tokio::sync::broadcast::Receiver<Arc<fxa::CaptchaQuestion>>) {
    while let Ok(q) = rx.recv().await {
        let answer = ask(
            s,
            SignInStep::NeedCaptcha,
            "Firefox Accounts asks for a CAPTCHA. Type the characters shown.".to_string(),
            "",
            "",
            &q.image,
        )
        .await;
        match answer {
            Ok(v) => q.reply(v),
            Err(_) => {
                q.reply(String::new());
                break;
            }
        }
    }
}

async fn flow(s: &Arc<SignInSession>, root: &Path, typed_email: &str, password: &str) -> Result<(), FlowErr> {
    set(s, SignInStep::Working, "Signing in", "", "", "");
    let mut email = typed_email.to_string();
    let mut result = Some(fxa::login(&email, password, None, None).await);
    email = match &result {
        Some(r) => fxa::signed_in_email(&email, r),
        None => email,
    };

    // errno 125: FxA considered the sign-in unusual and emailed an unblock code.
    let mut unblock_attempts = 0usize;
    let resp = loop {
        let r = result.take().expect("sign-in result");
        match r {
            Ok(r) => break r,
            Err(e) if e.errno() == fxa::ERRNO_REQUEST_BLOCKED && unblock_attempts < MAX_ATTEMPTS => {
                if unblock_attempts == 0 {
                    fxa::send_unblock_code(&email, None).await.map_err(FlowErr::Fxa)?;
                }
                let (error, code) = if unblock_attempts == 0 {
                    ("", "")
                } else {
                    ("That unblock code was not accepted. Check it against the latest email from Mozilla and try again.", "unblock_code_rejected")
                };
                let value = ask(
                    s,
                    SignInStep::NeedUnblockCode,
                    format!("Firefox Accounts blocked this sign-in as unusual and emailed an unblock code to {email}. Enter it."),
                    error,
                    code,
                    "",
                )
                .await?;
                let unblock = fxa::normalize_code(&value).to_uppercase();
                unblock_attempts += 1;
                // Keep the account's own spelling if FxA corrected the email's letter case.
                if let fxa::FxaError::Api(a) = &e {
                    if let Some(canon) = &a.email {
                        if !canon.is_empty() {
                            email = canon.clone();
                        }
                    }
                }
                result = Some(fxa::login(&email, password, Some(&unblock), None).await);
                email = match &result {
                    Some(r) => fxa::signed_in_email(&email, r),
                    None => email,
                };
            }
            Err(e) => return Err(FlowErr::Fxa(e)),
        }
    };
    let email = resp.email.clone();
    if let Ok(mut g) = s.state.try_lock() {
        g.email = email.clone();
        g.password_accepted = true;
    }

    // Confirmation: an emailed code, an authenticator code, or a confirmation link.
    if !resp.verified {
        match resp.verification_method.as_str() {
            "email" => {
                ask(
                    s,
                    SignInStep::NeedEmailLink,
                    format!("Open the confirmation link sent to {email}, then continue."),
                    "",
                    "",
                    "",
                )
                .await?;
            }
            "totp-2fa" => verify_code(s, SignInStep::NeedTotp, "Enter the code from your authenticator app.", &resp.session_token, true).await?,
            _ => verify_code(s, SignInStep::NeedEmailCode, &format!("Enter the verification code sent to {email}."), &resp.session_token, false).await?,
        }
    }

    // The final token exchange is the request most often blocked by Fastly; retry unverified answers briefly.
    set(s, SignInStep::Working, "Getting the account token", "", "", "");
    let mut token = fxa::oauth_token(&resp.session_token, None).await;
    for _ in 0..9 {
        let unverified = matches!(&token, Err(e) if e.errno() == fxa::ERRNO_UNVERIFIED_ACCOUNT || e.errno() == fxa::ERRNO_UNVERIFIED_SESSION);
        if !unverified {
            break;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        token = fxa::oauth_token(&resp.session_token, None).await;
    }
    let tok = match token {
        Ok(t) => t,
        Err(e) if e.blocked() || e.status() == 406 => return Err(FlowErr::TokenBlocked(e.message())),
        Err(e) => return Err(FlowErr::Fxa(e)),
    };

    // The session is not needed once OAuth tokens exist; left alive it shows up as "unknown" in connected services.
    let _ = fxa::destroy_session(&resp.session_token, None).await;
    let account = Account {
        email: email.clone(),
        access_token: tok.access_token,
        refresh_token: tok.refresh_token,
        obtained: SystemTime::now(),
        expires_in: Duration::from_secs(tok.expires_in.max(0) as u64),
    };
    save_account(root, &account, true);
    Ok(())
}

/// Up to five tries for a wrong emailed / authenticator code; temporary failures keep the same prompt open.
async fn verify_code(s: &Arc<SignInSession>, step: SignInStep, message: &str, session_token: &str, totp: bool) -> Result<(), FlowErr> {
    let mut error = "";
    let mut code = "";
    for _ in 0..MAX_ATTEMPTS {
        let value = ask(s, step, message.to_string(), error, code, "").await?;
        let value = fxa::normalize_code(&value);
        if value.is_empty() {
            error = "Enter the code from your email or authenticator app.";
            code = "";
            continue;
        }
        let result = if totp {
            fxa::verify_totp(session_token, &value, None).await
        } else {
            fxa::verify_session_code(session_token, &value, None).await
        };
        match result {
            Ok(()) => return Ok(()),
            Err(e) if wrong_code(&e, totp) => {
                if totp {
                    error = "Wrong code. Enter the code the authenticator app shows now.";
                    code = "wrong_totp";
                } else {
                    error = "Wrong or expired code. Use the code from the latest email from Mozilla; an older code stops working when a new one is sent.";
                    code = "wrong_code";
                }
            }
            Err(e) if e.errno() == fxa::ERRNO_INVALID_PARAMETER => {
                error = "Enter only the digits of the verification code and try again.";
                code = "";
            }
            Err(e) if (500..600).contains(&e.status()) => {
                error = "Mozilla could not verify the code right now. Try again.";
                code = "";
            }
            Err(e) => return Err(FlowErr::Fxa(e)),
        }
    }
    Err(FlowErr::TooManyCodes)
}

// ------------------------------------------------------------------------------------------- proxy pool

#[derive(Clone)]
struct Endpoint {
    label: String,
    host: String,
    port: u16,
}

fn basic_bearer(pass: &str) -> String {
    format!("Bearer {pass}")
}

async fn open_tls(ep: &Endpoint, upstream: Option<u16>) -> Result<TlsStream<TcpStream>, String> {
    let addr = tokio::net::lookup_host((ep.host.as_str(), ep.port))
        .await
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| format!("{}: no address", ep.host))?;
    let name = rustls::pki_types::ServerName::try_from(ep.host.clone()).map_err(|e| e.to_string())?;
    super::opera::tls::connect_via(upstream, addr, super::opera::tls::std_config(), name, 10).await
}

enum DialErr {
    Server(String),
    Auth(String),
    Target(String),
}

async fn connect_on(mut s: TlsStream<TcpStream>, auth: &str, host: &str, port: u16) -> Result<(TlsStream<TcpStream>, Vec<u8>), DialErr> {
    let target = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: {auth}\r\n\r\n");
    let ioe = |e: std::io::Error| DialErr::Server(e.to_string());
    s.write_all(req.as_bytes()).await.map_err(ioe)?;
    s.flush().await.map_err(ioe)?;

    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 8192 {
            return Err(DialErr::Server("oversized proxy answer".into()));
        }
        let n = timeout(Duration::from_secs(12), s.read(&mut chunk)).await.map_err(|_| DialErr::Target("proxy didn't answer the CONNECT".into()))?.map_err(ioe)?;
        if n == 0 {
            return Err(DialErr::Server("proxy closed the connection".into()));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_string();
    let code: u16 = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    match code {
        200 => Ok((s, buf[end..].to_vec())),
        401 | 403 => Err(DialErr::Auth(format!("the proxy refused the pass ({code})"))),
        c => Err(DialErr::Target(format!("proxy answered {c} for {target}"))),
    }
}

async fn probe(ep: &Endpoint, pass: &str) -> Result<Duration, String> {
    let t = Instant::now();
    let s = open_tls(ep, None).await?;
    let (mut s, _) = connect_on(s, &basic_bearer(pass), "cp.cloudflare.com", 80).await.map_err(|e| match e {
        DialErr::Server(m) | DialErr::Auth(m) | DialErr::Target(m) => m,
    })?;
    s.write_all(b"GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n").await.map_err(|e| e.to_string())?;
    let mut b = [0u8; 64];
    let n = s.read(&mut b).await.map_err(|e| e.to_string())?;
    let head = String::from_utf8_lossy(&b[..n]);
    if head.starts_with("HTTP/1.1 204") || head.starts_with("HTTP/1.0 204") || head.contains(" 204") {
        Ok(t.elapsed())
    } else {
        Err(format!("{} didn't carry traffic", ep.host))
    }
}

/// All endpoints tested in parallel (capped at 40 at once: a few hundred servers would otherwise open a few
/// hundred TLS handshakes simultaneously); returns the working ones, fastest first.
async fn rank(eps: Vec<Endpoint>, pass: &str) -> Vec<(Endpoint, Duration)> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(Endpoint, Result<Duration, String>)>();
    let n = eps.len();
    let mut set = tokio::task::JoinSet::new();
    for ep in eps {
        let (tx, pass) = (tx.clone(), pass.to_string());
        set.spawn(async move {
            let r = timeout(Duration::from_secs(14), probe(&ep, &pass)).await.unwrap_or_else(|_| Err("timed out".into()));
            let _ = tx.send((ep, r));
        });
        if set.len() >= 40 {
            set.join_next().await;
        }
    }
    drop(tx);
    let mut ok: Vec<(Endpoint, Duration)> = Vec::new();
    let hard = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut cut = hard;
    let mut seen = 0usize;
    while seen < n {
        match tokio::time::timeout_at(cut, rx.recv()).await {
            Ok(Some((ep, r))) => {
                seen += 1;
                if let Ok(d) = r {
                    ok.push((ep, d));
                    if cut == hard {
                        cut = (tokio::time::Instant::now() + Duration::from_millis(2500)).min(hard);
                    }
                }
            }
            _ => break,
        }
    }
    ok.sort_by_key(|(_, d)| *d);
    ok
}

struct Pool {
    eps: Vec<Endpoint>,
    cur: std::sync::atomic::AtomicUsize,
    pass: RwLock<String>,
    /// Fired when a server refuses the pass: the renew task fetches a fresh one.
    pass_failed: tokio::sync::Notify,
}

impl Pool {
    fn new(eps: Vec<Endpoint>, pass: String) -> Self {
        Self { eps, cur: std::sync::atomic::AtomicUsize::new(0), pass: RwLock::new(pass), pass_failed: tokio::sync::Notify::new() }
    }

    fn set_pass(&self, pass: String) {
        if let Ok(mut g) = self.pass.write() {
            *g = pass;
        }
    }

    fn current(&self) -> &Endpoint {
        &self.eps[self.cur.load(Ordering::Relaxed) % self.eps.len()]
    }

    /// One entry per city (`nl/ams`), fastest first.
    fn labels(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for e in &self.eps {
            if !out.contains(&e.label) {
                out.push(e.label.clone());
            }
        }
        out
    }

    fn select_label(&self, label: &str) {
        if let Some(i) = self.eps.iter().position(|e| e.label == label) {
            self.cur.store(i, Ordering::Relaxed);
        }
    }

    fn ips_hint(&self) -> Vec<String> {
        // Hostnames, not IPs: Fastly serves many names off shared anycast addresses, so the TUN bypass list
        // for this engine is built from DNS lookups done at connect time (see `Instance::launch`).
        self.eps.iter().map(|e| e.host.clone()).collect()
    }

    async fn dial(&self, host: &str, port: u16) -> Result<(TlsStream<TcpStream>, Vec<u8>), String> {
        let pass = self.pass.read().map(|g| g.clone()).unwrap_or_default();
        let auth = basic_bearer(&pass);
        let start = self.cur.load(Ordering::Relaxed);
        let mut last = String::from("no servers");
        for k in 0..self.eps.len().min(6) {
            let i = (start + k) % self.eps.len();
            let s = match open_tls(&self.eps[i], None).await {
                Ok(s) => s,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            match connect_on(s, &auth, host, port).await {
                Ok(r) => {
                    self.cur.store(i, Ordering::Relaxed);
                    return Ok(r);
                }
                Err(DialErr::Target(m)) => return Err(m),
                Err(DialErr::Auth(m)) => {
                    self.pass_failed.notify_one();
                    last = m;
                }
                Err(DialErr::Server(m)) => last = m,
            }
        }
        Err(last)
    }
}

fn reply(code: u8) -> [u8; 10] {
    [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

async fn handle(mut c: TcpStream, pool: Arc<Pool>, bypass_ir: bool) -> std::io::Result<()> {
    let _ = c.set_nodelay(true);
    let hs = Duration::from_secs(10);
    let to = |_| std::io::Error::new(std::io::ErrorKind::TimedOut, "socks handshake timed out");

    let mut h = [0u8; 2];
    timeout(hs, c.read_exact(&mut h)).await.map_err(to)??;
    if h[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; h[1] as usize];
    timeout(hs, c.read_exact(&mut methods)).await.map_err(to)??;
    if !methods.contains(&0) {
        c.write_all(&[5, 0xff]).await?;
        return Ok(());
    }
    c.write_all(&[5, 0]).await?;

    let mut r = [0u8; 4];
    timeout(hs, c.read_exact(&mut r)).await.map_err(to)??;
    if r[0] != 5 || r[1] != 1 {
        c.write_all(&reply(0x07)).await?;
        return Ok(());
    }
    let host = match r[3] {
        1 => {
            let mut a = [0u8; 4];
            timeout(hs, c.read_exact(&mut a)).await.map_err(to)??;
            IpAddr::from(a).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            timeout(hs, c.read_exact(&mut a)).await.map_err(to)??;
            IpAddr::from(a).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            timeout(hs, c.read_exact(&mut l)).await.map_err(to)??;
            let mut d = vec![0u8; l[0] as usize];
            timeout(hs, c.read_exact(&mut d)).await.map_err(to)??;
            String::from_utf8_lossy(&d).to_string()
        }
        _ => {
            c.write_all(&reply(0x08)).await?;
            return Ok(());
        }
    };
    let mut p = [0u8; 2];
    timeout(hs, c.read_exact(&mut p)).await.map_err(to)??;
    let port = u16::from_be_bytes(p);

    if bypass_ir && host.to_ascii_lowercase().ends_with(".ir") {
        return match timeout(Duration::from_secs(15), TcpStream::connect((host.as_str(), port))).await {
            Ok(Ok(mut up)) => {
                let _ = up.set_nodelay(true);
                c.write_all(&reply(0)).await?;
                let _ = tokio::io::copy_bidirectional_with_sizes(&mut c, &mut up, 64 * 1024, 64 * 1024).await;
                Ok(())
            }
            _ => c.write_all(&reply(0x04)).await,
        };
    }

    match pool.dial(&host, port).await {
        Ok((mut up, left)) => {
            c.write_all(&reply(0)).await?;
            if !left.is_empty() {
                c.write_all(&left).await?;
            }
            let _ = tokio::io::copy_bidirectional_with_sizes(&mut c, &mut up, 64 * 1024, 64 * 1024).await;
            Ok(())
        }
        Err(_) => c.write_all(&reply(0x05)).await,
    }
}

async fn serve(l: TcpListener, pool: Arc<Pool>, bypass_ir: bool, mut stop: watch::Receiver<bool>, alive: Arc<AtomicBool>) {
    loop {
        tokio::select! {
            a = l.accept() => match a {
                Ok((c, _)) => {
                    let pool = pool.clone();
                    let mut st = stop.clone();
                    tokio::spawn(async move {
                        tokio::select! {
                            _ = handle(c, pool, bypass_ir) => {}
                            _ = st.changed() => {}
                        }
                    });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            },
            _ = stop.changed() => break,
        }
    }
    alive.store(false, Ordering::Relaxed);
}

/// Renews the account's OAuth access token (if near expiry) and fetches a fresh ProxyPass, before the
/// current one expires or right away if a server just refused it.
async fn renew_loop(store_root: PathBuf, mut acc: Account, is_own: bool, pool: Arc<Pool>, mut expires_at: SystemTime, mut stop: watch::Receiver<bool>) {
    loop {
        let wait_for_expiry = expires_at.duration_since(SystemTime::now()).unwrap_or_default().saturating_sub(REFRESH_LEAD);
        tokio::select! {
            _ = sleep(wait_for_expiry) => {}
            _ = pool.pass_failed.notified() => {}
            _ = stop.changed() => return,
        }
        loop {
            if !acc.access_token_valid() {
                match fxa::refresh_token(&acc.refresh_token, None).await {
                    Ok(tok) => {
                        acc.access_token = tok.access_token;
                        acc.refresh_token = tok.refresh_token;
                        acc.obtained = SystemTime::now();
                        acc.expires_in = Duration::from_secs(tok.expires_in.max(0) as u64);
                        save_account(&store_root, &acc, is_own);
                    }
                    Err(e) => {
                        eprintln!("[xvpn] Firefox: OAuth refresh failed: {e}");
                        tokio::select! { _ = sleep(Duration::from_secs(30)) => {} _ = stop.changed() => return }
                        continue;
                    }
                }
            }
            match guardian::fetch_pass(&acc.access_token, None).await {
                Ok(p) => {
                    pool.set_pass(p.token);
                    expires_at = p.expires_at;
                    break;
                }
                Err(e) if e == "guardian_401" => {
                    acc.expires_in = Duration::ZERO; // force an OAuth refresh on the next loop
                    continue;
                }
                Err(e) if e == "guardian_403" => {
                    let _ = guardian::activate(&acc.access_token, None).await;
                    continue;
                }
                Err(e) => {
                    eprintln!("[xvpn] Firefox: renewing the proxy pass failed: {e}");
                    tokio::select! { _ = sleep(Duration::from_secs(30)) => {} _ = stop.changed() => return }
                }
            }
        }
    }
}

// ------------------------------------------------------------------------------------------- instance

pub struct Instance {
    pub socks_port: u16,
    pool: Arc<Pool>,
    bypass_cidrs: Vec<String>,
    alive: Arc<AtomicBool>,
    best: Duration,
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

/// Resolves every server hostname (Fastly serves many names off shared addresses, so this is done once
/// here rather than per-connection) plus the two control-plane hosts, as `ip/32` / `ip/128`.
async fn resolve_bypass_cidrs(server_hosts: &[String]) -> Vec<String> {
    let mut hosts: Vec<String> = server_hosts.to_vec();
    hosts.push(fxa::FXA_HOST.to_string());
    hosts.push(fxa::OAUTH_HOST.to_string());
    hosts.push("vpn.mozilla.org".to_string());
    hosts.push("firefox.settings.services.mozilla.com".to_string());
    let mut out: Vec<String> = Vec::new();
    for h in hosts {
        if let Ok(addrs) = tokio::net::lookup_host((h.as_str(), 443)).await {
            for a in addrs {
                let c = match a.ip() {
                    IpAddr::V4(v) => format!("{v}/32"),
                    IpAddr::V6(v) => format!("{v}/128"),
                };
                if !out.contains(&c) {
                    out.push(c);
                }
            }
        }
    }
    out
}

pub struct Prepared {
    account: Account,
    is_own: bool,
    pass: guardian::Pass,
    eps: Vec<Endpoint>,
}

/// Step 1: load the account, fetch the server list and a ProxyPass. `upstream`: a Tor SOCKS port to do
/// all of this through, when a direct attempt (`upstream: None`) fails — see `engine::start_firefox`.
pub async fn prepare(store_root: &Path, upstream: Option<u16>, say: Say<'_>) -> Result<Prepared, String> {
    let (mut account, is_own) = load_account(store_root);
    if !account.access_token_valid() {
        say("Refreshing the Firefox account…".into());
        let tok = fxa::refresh_token(&account.refresh_token, upstream).await.map_err(|e| format!("Can't refresh the Firefox account ({e})"))?;
        account.access_token = tok.access_token;
        account.refresh_token = tok.refresh_token;
        account.obtained = SystemTime::now();
        account.expires_in = Duration::from_secs(tok.expires_in.max(0) as u64);
        save_account(store_root, &account, is_own);
    }

    say("Finding Mozilla's servers…".into());
    let list = serverlist::fetch(upstream).await?;

    say("Getting a proxy pass…".into());
    let pass = match guardian::fetch_pass(&account.access_token, upstream).await {
        Ok(p) => p,
        Err(e) if e == "guardian_403" => {
            guardian::activate(&account.access_token, upstream).await?;
            guardian::fetch_pass(&account.access_token, upstream).await?
        }
        Err(e) => return Err(format!("Guardian didn't hand out a proxy pass ({e})")),
    };

    let eps: Vec<Endpoint> = list.into_iter().map(|e| Endpoint { label: e.label, host: e.host, port: e.port }).collect();
    Ok(Prepared { account, is_own, pass, eps })
}

impl Instance {
    /// Step 2: test every server (directly), keep the working ones fastest first, open the local SOCKS5 port.
    pub async fn launch(store_root: PathBuf, p: Prepared, bypass_ir: bool, say: Say<'_>) -> Result<Instance, String> {
        let Prepared { account, is_own, pass, eps } = p;
        say(format!("Testing {} servers…", eps.len()));
        let ranked = rank(eps, &pass.token).await;
        let Some((first, best)) = ranked.first().cloned() else {
            return Err("None of Mozilla's servers carried traffic".into());
        };
        say(format!("Fastest: {} ({} ms)", first.label, best.as_millis()));
        let expires_at = pass.expires_at;
        let pool = Arc::new(Pool::new(ranked.into_iter().map(|(e, _)| e).collect(), pass.token));

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|e| format!("Can't open the local proxy port ({e})"))?;
        let socks_port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let (stop_tx, stop_rx) = watch::channel(false);
        let alive = Arc::new(AtomicBool::new(true));
        let bypass_cidrs = resolve_bypass_cidrs(&pool.ips_hint()).await;

        let serve_task = tokio::spawn(serve(listener, pool.clone(), bypass_ir, stop_rx.clone(), alive.clone()));
        let renew_task = tokio::spawn(renew_loop(store_root, account, is_own, pool.clone(), expires_at, stop_rx));

        Ok(Instance { socks_port, pool, bypass_cidrs, alive, best, stop: stop_tx, tasks: vec![serve_task, renew_task] })
    }

    pub fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed) && self.tasks.iter().all(|t| !t.is_finished())
    }

    pub fn label(&self) -> String {
        format!("Firefox · {} · {} ms", self.pool.current().label, self.best.as_millis())
    }

    pub fn locations(&self) -> Vec<super::Loc> {
        self.pool.labels().into_iter().map(|l| super::Loc { name: super::place_name(&l), id: l }).collect()
    }

    pub fn current_location(&self) -> String {
        self.pool.current().label.clone()
    }

    pub fn select_location(&self, id: &str) {
        self.pool.select_label(id);
    }

    /// Everything the app must reach outside a TUN tunnel, resolved once at launch.
    pub fn bypass_cidrs(&self) -> Vec<String> {
        self.bypass_cidrs.clone()
    }

    pub async fn stop(self) {
        let _ = self.stop.send(true);
        for t in &self.tasks {
            t.abort();
        }
        sleep(Duration::from_millis(50)).await;
    }
}

/// End-to-end check through our own SOCKS port, reusing the Opera engine's: a plain HTTP 204 page by name.
pub async fn verify(port: u16) -> Result<Duration, String> {
    super::opera::verify(port).await
}
