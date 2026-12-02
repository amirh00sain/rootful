//! Firefox Accounts client: the sign-in flow used by Arman VPN — email + password, then whatever FxA asks for
//! (an emailed code, an authenticator code, an unblock code, a confirmation link or a Fastly image CAPTCHA) —
//! followed by the offline OAuth token that Guardian (Mozilla's VPN API) accepts.
//!
//! Same client ID and scope as Firefox's own built-in VPN, so the account shows up in "connected services" as
//! an ordinary VPN session.
//!
//! Fastly's client challenge (HTTP 406) is solved automatically: proof-of-work, PAT and browser metrics are
//! handled in-process; an image CAPTCHA is surfaced to the UI through `subscribe_captcha()` and answered by the
//! person instead of failing the sign-in.

use super::super::opera::tls;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use serde_json::Value;
use sha2::Sha256;
use std::{
    fmt,
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{broadcast, oneshot};

pub const FXA_HOST: &str = "api.accounts.firefox.com";
const FXA_BASE: &str = "https://api.accounts.firefox.com/v1";
/// Firefox's separate OAuth server: `POST /v1/token` is where a refresh token is exchanged for a new access token.
pub const OAUTH_HOST: &str = "oauth.accounts.firefox.com";
const CLIENT_ID: &str = "5882386c6d801776"; // Firefox's own built-in-VPN OAuth client id
const SCOPE: &str = "profile https://identity.mozilla.com/apps/vpn";
const PROTO: &str = "identity.mozilla.com/picl/v1/";

// FxA errnos used to drive the sign-in (same numbers Arman's core branches on).
pub const ERRNO_INVALID_PARAMETER: i64 = 107; // verificationMethod not accepted: retry a plain login
pub const ERRNO_REQUEST_BLOCKED: i64 = 125; // sign-in looks unusual: email an unblock code
pub const ERRNO_INCORRECT_EMAIL_CASE: i64 = 120; // password stretched with a different letter case
pub const ERRNO_UNVERIFIED_ACCOUNT: i64 = 104;
pub const ERRNO_UNVERIFIED_SESSION: i64 = 138;
pub const ERRNO_NO_ACCOUNT: i64 = 102;
pub const ERRNO_WRONG_PASSWORD: i64 = 103;
pub const ERRNO_THROTTLED: i64 = 114;
pub const ERRNO_NO_PASSWORD: i64 = 210; // account made with Google / Apple sign-in
pub const ERRNO_UNBLOCK_REJECTED: i64 = 127;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hkdf_expand(key: &[u8], salt: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let hk = hkdf::Hkdf::<Sha256>::new(Some(salt), key);
    let mut out = vec![0u8; len];
    hk.expand(info, &mut out).expect("hkdf length");
    out
}

/// `authPW`: PBKDF2(password) then HKDF-expanded, exactly as Firefox derives it before ever sending
/// anything resembling the plaintext password. The email must be the account's own spelling.
fn derive_auth_pw(email: &str, password: &str) -> [u8; 32] {
    let salt = format!("{PROTO}quickStretch:{email}");
    let mut stretched = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt.as_bytes(), 1000, &mut stretched);
    let out = hkdf_expand(&stretched, &[0u8], format!("{PROTO}authPW").as_bytes(), 32);
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}

/// HAWK id + key derived from a session token, for a given context (e.g. `"sessionToken"`).
fn derive_hawk(token_hex: &str, context: &str) -> Result<(String, Vec<u8>), FxaError> {
    let token = (0..token_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&token_hex[i..i + 2], 16).map_err(|e| FxaError::net(e.to_string())))
        .collect::<Result<Vec<u8>, _>>()?;
    let out = hkdf_expand(&token, &[], format!("{PROTO}{context}").as_bytes(), 96);
    Ok((hex(&out[..32]), out[32..64].to_vec()))
}

fn hawk_header(method: &str, url: &str, id: &str, key: &[u8], payload: &str) -> Result<String, FxaError> {
    let (path_and_query, host, port) = split_url(url)?;
    let nonce = {
        let mut b = [0u8; 6];
        getrandom::getrandom(&mut b).map_err(|e| FxaError::net(e.to_string()))?;
        hex(&b)
    };
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| FxaError::net(e.to_string()))?.as_secs();

    let payload_hash = if payload.is_empty() {
        String::new()
    } else {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(b"hawk.1.payload\napplication/json\n");
        h.update(payload.as_bytes());
        h.update(b"\n");
        hex(&h.finalize())
    };

    let normalized = format!(
        "hawk.1.header\n{ts}\n{nonce}\n{}\n{path_and_query}\n{host}\n{port}\n{payload_hash}\n\n",
        method.to_ascii_uppercase()
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|e| FxaError::net(e.to_string()))?;
    mac.update(normalized.as_bytes());
    let mac_str = hex(&mac.finalize().into_bytes());

    let mut header = format!(r#"Hawk id="{id}", ts="{ts}", nonce="{nonce}", mac="{mac_str}""#);
    if !payload_hash.is_empty() {
        header.push_str(&format!(r#", hash="{payload_hash}""#));
    }
    Ok(header)
}

fn split_url(url: &str) -> Result<(String, String, u16), FxaError> {
    let rest = url.strip_prefix("https://").ok_or_else(|| FxaError::net("only https:// urls are signed"))?;
    let (host, path) = rest.split_once('/').ok_or_else(|| FxaError::net("url has no path"))?;
    Ok((format!("/{path}"), host.to_string(), 443))
}

// --------------------------------------------------------------------------------------- typed API errors

/// A non-2xx response from FxA. The errno is what the sign-in flow branches on (same as Arman's
/// `fxaAPIError`); the message is shown to the person.
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: u16,
    pub errno: i64,
    pub message: String,
    /// The account's own email spelling, when the response names it (errno 120, unblock codes).
    pub email: Option<String>,
}

impl ApiError {
    fn new(status: u16, v: &Value) -> Self {
        let email = v.get("email").and_then(Value::as_str).or_else(|| v.get("info").and_then(Value::as_str)).map(str::to_string);
        Self {
            status,
            errno: v.get("errno").and_then(Value::as_i64).unwrap_or(0),
            message: v.get("message").and_then(Value::as_str).unwrap_or("").to_string(),
            email,
        }
    }
}

#[derive(Debug)]
pub enum FxaError {
    Api(ApiError),
    /// Transport / DNS / TLS / unexpected response.
    Net(String),
    /// Fastly's anti-bot filter refused the request (HTTP 406) even after solving the challenge.
    Blocked(String),
    /// The authenticator code was explicitly rejected (`success: false`).
    TotpRejected,
}

impl FxaError {
    pub fn net(s: impl Into<String>) -> Self {
        Self::Net(s.into())
    }
    pub fn errno(&self) -> i64 {
        match self {
            Self::Api(a) => a.errno,
            Self::TotpRejected => 152,
            _ => 0,
        }
    }
    pub fn status(&self) -> u16 {
        match self {
            Self::Api(a) => a.status,
            _ => 0,
        }
    }
    pub fn blocked(&self) -> bool {
        matches!(self, Self::Blocked(_))
    }
    pub fn message(&self) -> String {
        match self {
            Self::Api(a) if !a.message.is_empty() => a.message.clone(),
            Self::Api(a) => format!("FxA error (HTTP {}, errno {})", a.status, a.errno),
            Self::Net(s) | Self::Blocked(s) => s.clone(),
            Self::TotpRejected => "The authenticator code was not accepted".into(),
        }
    }
}

impl fmt::Display for FxaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}
impl std::error::Error for FxaError {}
// Lets the existing `Result<_, String>` call sites keep using `?`.
impl From<FxaError> for String {
    fn from(e: FxaError) -> String {
        e.to_string()
    }
}

fn api_err(status: u16, v: &Value) -> FxaError {
    FxaError::Api(ApiError::new(status, v))
}

// ----------------------------------------------------------------------------------------------- captcha

/// A CAPTCHA the in-process solver cannot answer. The UI receives the image (a `data:` URL) and sends the
/// characters back through `answer`.
pub struct CaptchaQuestion {
    pub image: String,
    /// Behind a mutex so the question itself can be cloned through the broadcast channel.
    answer: Arc<StdMutex<Option<oneshot::Sender<String>>>>,
}

impl CaptchaQuestion {
    pub fn reply(&self, value: String) {
        if let Some(tx) = self.answer.lock().ok().and_then(|mut g| g.take()) {
            let _ = tx.send(value);
        }
    }
}

fn captcha_bus() -> &'static broadcast::Sender<Arc<CaptchaQuestion>> {
    static BUS: std::sync::OnceLock<broadcast::Sender<Arc<CaptchaQuestion>>> = std::sync::OnceLock::new();
    BUS.get_or_init(|| broadcast::channel(4).0)
}

/// Subscribe to CAPTCHA questions; the sign-in dialog should keep one receiver while a sign-in runs.
pub fn subscribe_captcha() -> broadcast::Receiver<Arc<CaptchaQuestion>> {
    captcha_bus().subscribe()
}

async fn ask_captcha(image: String) -> Result<String, FxaError> {
    let (tx, rx) = oneshot::channel();
    let q = Arc::new(CaptchaQuestion { image, answer: Arc::new(StdMutex::new(Some(tx))) });
    if captcha_bus().send(q).is_err() {
        return Err(FxaError::net("Fastly asks for an image CAPTCHA, but the sign-in dialog isn't open"));
    }
    match tokio::time::timeout(Duration::from_secs(5 * 60), rx).await {
        Ok(Ok(answer)) => Ok(answer),
        Ok(Err(_)) => Err(FxaError::net("the CAPTCHA dialog closed before an answer was given")),
        Err(_) => Err(FxaError::net("no CAPTCHA answer was given in time")),
    }
}

// ------------------------------------------------------------------------------------------- HTTP helpers

/// What Firefox's built-in VPN sends. Fastly's bot filter in front of FxA answers HTTP 406 to requests without a
/// browser-looking User-Agent, and (seen live) to ones that offer only gzip; `identity` keeps the body readable.
const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0";

/// Cookies earned by solving Fastly's client challenge (`/_fs-ch-…`). They are valid for `*.firefox.com`, so one
/// jar serves the auth server, the OAuth server and the site. Process-wide on purpose: the cookie is bound to the
/// exit IP that solved it, and every FxA call of this process leaves through the same route.
static JAR: std::sync::Mutex<Vec<(String, String)>> = std::sync::Mutex::new(Vec::new());
/// Only one solve at a time (two would overwrite each other's cookies).
static SOLVE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn jar_header() -> Option<String> {
    let g = JAR.lock().ok()?;
    if g.is_empty() {
        return None;
    }
    Some(g.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; "))
}

fn jar_store(resp: &tls::Resp) {
    let Ok(mut g) = JAR.lock() else { return };
    for sc in resp.headers_all("set-cookie") {
        let pair = sc.split(';').next().unwrap_or("");
        if let Some((k, v)) = pair.split_once('=') {
            let (k, v) = (k.trim().to_string(), v.trim().to_string());
            if k.is_empty() {
                continue;
            }
            g.retain(|(n, _)| *n != k);
            if !v.is_empty() {
                g.push((k, v));
            }
        }
    }
}

/// One request to `host` over TLS (optionally through a local SOCKS port), with browser-like headers and the
/// challenge cookies. Returns the raw response.
async fn request(host: &str, method: &str, path: &str, extra: &[(&str, String)], body: &[u8], upstream: Option<u16>) -> Result<tls::Resp, FxaError> {
    let secs = if upstream.is_some() { 30 } else { 20 };
    let addr = resolve(host, upstream).await?;
    let mut s = tls::connect_via(upstream, addr, tls::std_config(), name(host)?, secs).await.map_err(|e| FxaError::net(e.to_string()))?;
    let mut headers: Vec<(&str, String)> = vec![
        ("User-Agent", UA.into()),
        ("Accept", "*/*".into()),
        ("Accept-Language", "en-US,en;q=0.5".into()),
        ("Accept-Encoding", "identity".into()),
    ];
    if let Some(c) = jar_header() {
        headers.push(("Cookie", c));
    }
    for (k, v) in extra {
        headers.retain(|(n, _)| !n.eq_ignore_ascii_case(k));
        headers.push((*k, v.clone()));
    }
    let r = tls::http(&mut s, host, method, path, &headers, body).await.map_err(|e| FxaError::net(e.to_string()))?;
    jar_store(&r);
    Ok(r)
}

fn is_challenge(body: &[u8]) -> bool {
    let t = String::from_utf8_lossy(body);
    t.contains("/_fs-ch-") && t.contains("Client Challenge")
}

/// One POST to a JSON endpoint of `host`, with an optional `Authorization` header (Bearer or Hawk).
/// `path` is the full path including `/v1`. `upstream`: a local Tor SOCKS port to dial through.
/// If Fastly answers with its client challenge (HTTP 406 / a challenge page) the challenge is solved (up to
/// five times, with a 90-second budget, like Arman) and the request is repeated.
async fn post_to(host: &str, path: &str, body: &Value, auth: Option<&str>, upstream: Option<u16>) -> Result<(u16, Value), FxaError> {
    let body_str = body.to_string();
    let mut extra: Vec<(&str, String)> = vec![("Content-Type", "application/json".into())];
    if let Some(a) = auth {
        extra.push(("Authorization", a.to_string()));
    }
    let mut solved = 0;
    loop {
        let resp = request(host, "POST", path, &extra, body_str.as_bytes(), upstream).await?;
        if (resp.status == 406 || is_challenge(&resp.body)) && solved < 5 {
            solved += 1;
            solve_challenge(upstream)
                .await
                .map_err(|e| FxaError::Blocked(format!("Mozilla's anti-bot check (HTTP {}) was not passed: {e}", resp.status)))?;
            continue;
        }
        let v: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
        return Ok((resp.status, v));
    }
}

/// One GET to `host`, with optional extra headers.
async fn get_to(host: &str, path: &str, extra: &[(&str, String)], upstream: Option<u16>) -> Result<(u16, Value), FxaError> {
    let resp = request(host, "GET", path, extra, &[], upstream).await?;
    let v: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
    Ok((resp.status, v))
}

// ---------------------------------------------------------------- Fastly client challenge
// Mozilla's FxA sits behind Fastly's "Client Challenge". It hands out a few tasks (proof of work, a private access
// token that a non-browser can't mint, browser metrics, sometimes an image CAPTCHA). The script is never executed.

const POW_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

fn pct(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// `/_fs-ch-xxxx` in a challenge page.
fn challenge_prefix(page: &str) -> Option<String> {
    let i = page.find("/_fs-ch-")?;
    let rest = &page[i..];
    let n = rest[8..].find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(rest.len() - 8);
    Some(rest[..8 + n].to_string())
}

/// Reads one JSON value off the front of `s`, returns it and what follows.
fn take_json(s: &str) -> Option<(Value, &str)> {
    let mut it = serde_json::Deserializer::from_str(s).into_iter::<Value>();
    let v = it.next()?.ok()?;
    let used = it.byte_offset();
    Some((v, s[used..].trim_start()))
}

/// The last `init([ …challenges… ], "token", "/_fs-ch-…")` call of the challenge script.
fn parse_challenge_init(script: &str, prefix: &str) -> Option<(Vec<Value>, String)> {
    let mut starts: Vec<usize> = Vec::new();
    let mut from = 0;
    while let Some(i) = script[from..].find("init(") {
        let at = from + i + 5;
        let rest = script[at..].trim_start();
        if rest.starts_with('[') {
            starts.push(script.len() - rest.len());
        }
        from = at;
    }
    for &st in starts.iter().rev() {
        let Some((chs, rest)) = take_json(&script[st..]) else { continue };
        let Some(rest) = rest.strip_prefix(',') else { continue };
        let Some((tok, rest)) = take_json(rest.trim_start()) else { continue };
        let Some(rest) = rest.strip_prefix(',') else { continue };
        let Some((pre, _)) = take_json(rest.trim_start()) else { continue };
        if pre.as_str() != Some(prefix) {
            continue;
        }
        let (Some(arr), Some(tok)) = (chs.as_array(), tok.as_str()) else { continue };
        if arr.is_empty() || tok.is_empty() || arr.iter().any(|c| c["ty"].as_str().unwrap_or("").is_empty()) {
            continue;
        }
        return Some((arr.clone(), tok.to_string()));
    }
    None
}

fn solve_pow(base: &str, target_hex: &str) -> Option<String> {
    use sha2::Digest;
    let target: Vec<u8> = (0..target_hex.len()).step_by(2).map(|i| u8::from_str_radix(target_hex.get(i..i + 2)?, 16).ok()).collect::<Option<Vec<u8>>>()?;
    if target.len() != 32 {
        return None;
    }
    let mut buf = base.as_bytes().to_vec();
    buf.extend_from_slice(b"..");
    let n = buf.len();
    for &a in POW_ALPHABET {
        for &b in POW_ALPHABET {
            buf[n - 2] = a;
            buf[n - 1] = b;
            if sha2::Sha256::digest(&buf).as_slice() == target.as_slice() {
                return Some(String::from_utf8_lossy(&buf[n - 2..]).into_owned());
            }
        }
    }
    None
}

async fn answer_challenge(host: &str, prefix: &str, token: &str, ch: &Value, upstream: Option<u16>) -> Result<Value, FxaError> {
    let d = &ch["data"];
    match ch["ty"].as_str().unwrap_or("") {
        "pow" => {
            let base = d["base"].as_str().unwrap_or("");
            let ans = solve_pow(base, d["hash"].as_str().unwrap_or("")).ok_or_else(|| FxaError::net("no proof-of-work solution"))?;
            Ok(serde_json::json!({ "ty": "pow", "base": base, "answer": ans, "hmac": d["hmac"], "expires": d["expires"] }))
        }
        "pat" => {
            let path = format!("{prefix}/pat?token={}", pct(token));
            let h = [("Accept", "text/plain".to_string()), ("Content-Type", "application/json".to_string()), ("Origin", format!("https://{host}"))];
            let r = request(host, "POST", &path, &h, &[], upstream).await?;
            // 400 / 401: this client can't mint a Private Access Token; an empty answer makes Fastly fall back to PoW.
            let auth = if r.status == 200 { serde_json::from_slice::<Value>(&r.body).ok().and_then(|v| v["auth"].as_str().map(String::from)).unwrap_or_default() } else if r.status == 400 || r.status == 401 { String::new() } else { return Err(FxaError::net(format!("PAT request: HTTP {}", r.status))) };
            Ok(serde_json::json!({ "ty": "pat", "auth": auth }))
        }
        "clientmetrics" => Ok(serde_json::json!({
            "ty": "clientmetrics", "webdriver": false,
            "bot_detection_result": { "bot_detected": false, "bot_kind": null },
            "browser_metrics": { "client_data": "{}", "error_trace": null },
            "detector_results": {}, "v": 2
        })),
        // Arman shows this image in the dashboard sign-in dialog and waits for the characters; so do we.
        "captcha" => {
            let image = d["image_b64"].as_str().unwrap_or("");
            if !image.starts_with("data:image/") {
                return Err(FxaError::net("unrecognized CAPTCHA challenge data"));
            }
            let answer = ask_captcha(image.to_string()).await?;
            Ok(serde_json::json!({ "ty": "captcha", "answer": answer.trim() }))
        }
        other => Err(FxaError::net(format!("unsupported challenge type {other:?}"))),
    }
}

async fn solve_on(host: &str, upstream: Option<u16>) -> Result<(), FxaError> {
    let page = request(host, "GET", "/", &[("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".into())], &[], upstream).await?;
    let page = String::from_utf8_lossy(&page.body).into_owned();
    if !(page.contains("/_fs-ch-") && page.contains("Client Challenge")) {
        return Err(FxaError::net("no challenge page"));
    }
    let prefix = challenge_prefix(&page).ok_or_else(|| FxaError::net("challenge asset prefix not found"))?;
    let sc = request(host, "GET", &format!("{prefix}/script.js?reload=true"), &[], &[], upstream).await?;
    if sc.status != 200 {
        return Err(FxaError::net(format!("challenge script: HTTP {}", sc.status)));
    }
    let script = String::from_utf8_lossy(&sc.body).into_owned();
    let (mut chs, mut token) = parse_challenge_init(&script, &prefix).ok_or_else(|| FxaError::net("challenge init call not found in script"))?;
    for _round in 0..8 {
        let mut answers = Vec::new();
        for ch in &chs {
            answers.push(answer_challenge(host, &prefix, &token, ch, upstream).await?);
        }
        let body = serde_json::json!({ "token": token, "data": answers }).to_string();
        let h = [("Content-Type", "application/json".to_string()), ("Accept", "application/json".to_string()), ("Origin", format!("https://{host}"))];
        let r = request(host, "POST", &format!("{prefix}/fst-post-back"), &h, body.as_bytes(), upstream).await?;
        if r.status != 200 {
            return Err(FxaError::net(format!("challenge post-back: HTTP {}", r.status)));
        }
        let v: Value = serde_json::from_slice(&r.body).map_err(|e| FxaError::net(format!("post-back answer: {e}")))?;
        if v["status"].as_str() == Some("success") {
            let again = request(host, "GET", "/", &[("Accept", "text/html".into())], &[], upstream).await?;
            return if is_challenge(&again.body) { Err(FxaError::net("the challenge cookie was not accepted (exit address changed?)")) } else { Ok(()) };
        }
        match (v["ch"].as_array(), v["tok"].as_str()) {
            (Some(c), Some(t)) if !c.is_empty() && !t.is_empty() => {
                chs = c.clone();
                token = t.to_string();
            }
            _ => return Err(FxaError::net("challenge post-back has no next round")),
        }
    }
    Err(FxaError::net("the challenge did not finish in 8 rounds"))
}

/// Solves Fastly's client challenge against the API host first, then the site host (the cookie is `Domain=firefox.com`,
/// and the API host often serves no challenge page at all). 90 seconds total, as in Arman's core.
async fn solve_challenge(upstream: Option<u16>) -> Result<(), FxaError> {
    let _one = SOLVE.lock().await;
    let work = async {
        let mut last = "no challenge page".to_string();
        for host in [FXA_HOST, "accounts.firefox.com"] {
            match tokio::time::timeout(Duration::from_secs(60), solve_on(host, upstream)).await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) => last = e.message(),
                Err(_) => last = "timed out".into(),
            }
        }
        Err(FxaError::net(last))
    };
    match tokio::time::timeout(Duration::from_secs(90), work).await {
        Ok(r) => r,
        Err(_) => Err(FxaError::net("the anti-bot challenge timed out")),
    }
}

// --------------------------------------------------------------------------------------------- normalization

/// Normalize a code a person typed or pasted (an emailed code, authenticator code or unblock code): Persian and
/// Arabic-Indic digits become ASCII digits, spaces and invisible characters are dropped.
pub fn normalize_code(code: &str) -> String {
    code.chars()
        .filter_map(|r| match r {
            '\u{06F0}'..='\u{06F9}' => Some((b'0' + (r as u32 - 0x06F0) as u8) as char),
            '\u{0660}'..='\u{0669}' => Some((b'0' + (r as u32 - 0x0660) as u8) as char),
            _ if r.is_whitespace() || r.is_control() || is_invisible(r) => None,
            _ => Some(r),
        })
        .collect()
}

/// Drops spaces and invisible characters; letter case is kept, because the email is part of the password's key
/// derivation.
pub fn normalize_email(email: &str) -> String {
    email.chars().filter(|r| !r.is_whitespace() && !is_invisible(*r)).collect()
}

fn is_invisible(r: char) -> bool {
    matches!(r, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}')
}

// ------------------------------------------------------------------------------------------------- endpoints

/// One POST to an FxA auth-server endpoint. `path` is relative to `/v1`; the `/v1` prefix is on the wire and is
/// also part of the HAWK signature.
async fn post(path: &str, body: &Value, auth: Option<&str>, upstream: Option<u16>) -> Result<(u16, Value), FxaError> {
    post_to(FXA_HOST, &format!("/v1{path}"), body, auth, upstream).await
}

/// Plain system DNS normally; with a Tor `upstream` the system resolver may itself be censored, so the
/// name is looked up over DNS-over-HTTPS through Tor instead (Cloudflare, by IP, same as the Opera engine).
async fn resolve(host: &str, upstream: Option<u16>) -> Result<std::net::SocketAddr, FxaError> {
    let Some(port) = upstream else {
        return tokio::net::lookup_host((host, 443))
            .await
            .map_err(|e| FxaError::net(e.to_string()))?
            .next()
            .ok_or_else(|| FxaError::net(format!("{host}: no address")));
    };
    let cf: std::net::IpAddr = "1.1.1.1".parse().unwrap();
    let mut s =
        tls::connect_via(Some(port), std::net::SocketAddr::new(cf, 443), tls::std_config(), name("cloudflare-dns.com")?, 25).await.map_err(|e| FxaError::net(e.to_string()))?;
    let path = format!("/dns-query?name={host}&type=A");
    let h = [("Accept", "application/dns-json".to_string())];
    let r = tls::http(&mut s, "cloudflare-dns.com", "GET", &path, &h, &[]).await.map_err(|e| FxaError::net(e.to_string()))?;
    let v: Value = serde_json::from_slice(&r.body).map_err(|e| FxaError::net(e.to_string()))?;
    let ip = v["Answer"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| a["type"].as_i64() == Some(1))
        .find_map(|a| a["data"].as_str())
        .ok_or_else(|| FxaError::net(format!("{host}: DNS-over-HTTPS returned no address")))?;
    Ok(std::net::SocketAddr::new(ip.parse().map_err(|_| FxaError::net("bad DoH answer"))?, 443))
}

fn name(host: &str) -> Result<rustls::pki_types::ServerName<'static>, FxaError> {
    rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| FxaError::net(e.to_string()))
}

pub struct LoginResult {
    pub session_token: String,
    pub verified: bool,
    /// `email-2fa`, `totp-2fa` or `email` (confirmation link), as reported by FxA.
    pub verification_method: String,
    /// The account's own spelling (errno 120 is handled here, like Firefox does).
    pub email: String,
}

/// `POST /account/login` with the whole Arman flow's retry logic:
///   * `verificationMethod: email-2fa` (plain login retry on errno 107),
///   * an optional uppercase unblock code for errno 125,
///   * `originalLoginEmail` when FxA names a different letter case (errno 120).
pub async fn login(email: &str, password: &str, unblock_code: Option<&str>, upstream: Option<u16>) -> Result<LoginResult, FxaError> {
    let typed = normalize_email(email);
    let mut email = typed.clone();
    let mut original = String::new();
    let mut plain = false;
    let mut case_retried = false;
    loop {
        let auth_pw = derive_auth_pw(&email, password);
        let mut body = serde_json::json!({ "email": email, "authPW": hex(&auth_pw) });
        if !plain {
            body["verificationMethod"] = Value::from("email-2fa");
        }
        if !original.is_empty() {
            body["originalLoginEmail"] = Value::from(original.clone());
        }
        if let Some(code) = unblock_code {
            if !code.is_empty() {
                body["unblockCode"] = Value::from(code);
            }
        }
        let (status, v) = post("/account/login", &body, None, upstream).await?;
        if status == 200 {
            return Ok(LoginResult {
                session_token: v["sessionToken"].as_str().unwrap_or_default().to_string(),
                verified: v["verified"].as_bool().unwrap_or(false),
                verification_method: v["verificationMethod"].as_str().unwrap_or_default().to_string(),
                email: email.clone(),
            });
        }
        let err = api_err(status, &v);
        let errno = err.errno();
        if errno == ERRNO_INCORRECT_EMAIL_CASE && !case_retried {
            let canon = match &err {
                FxaError::Api(a) => a.email.clone(),
                _ => None,
            };
            if let Some(canon) = canon {
                if canon != email {
                    original = email.clone();
                    email = canon;
                    case_retried = true;
                    continue;
                }
            }
        }
        if errno == ERRNO_INVALID_PARAMETER && !plain {
            plain = true;
            continue;
        }
        return Err(err);
    }
}

/// The account's own email spelling, whether login succeeded or failed with a case correction.
pub fn signed_in_email(typed: &str, result: &Result<LoginResult, FxaError>) -> String {
    match result {
        Ok(r) if !r.email.is_empty() => r.email.clone(),
        Err(FxaError::Api(a)) => a.email.clone().unwrap_or_else(|| typed.to_string()),
        _ => typed.to_string(),
    }
}

/// `POST /account/login/send_unblock_code`: asks FxA to email an unblock code for an unusual sign-in.
pub async fn send_unblock_code(email: &str, upstream: Option<u16>) -> Result<(), FxaError> {
    let body = serde_json::json!({ "email": email });
    let (status, v) = post("/account/login/send_unblock_code", &body, None, upstream).await?;
    if status != 200 {
        return Err(api_err(status, &v));
    }
    Ok(())
}

fn session_hawk(session_token: &str) -> Result<(String, Vec<u8>), FxaError> {
    derive_hawk(session_token, "sessionToken")
}

fn hawk_auth(method: &str, path: &str, session_token: &str, payload: &str) -> Result<String, FxaError> {
    let (id, key) = session_hawk(session_token)?;
    hawk_header(method, &format!("{FXA_BASE}{path}"), &id, &key, payload)
}

/// `POST /session/verify_code`: the code FxA emailed after `login`.
pub async fn verify_session_code(session_token: &str, code: &str, upstream: Option<u16>) -> Result<(), FxaError> {
    let body = serde_json::json!({ "code": normalize_code(code) });
    let auth = hawk_auth("POST", "/session/verify_code", session_token, &body.to_string())?;
    let (status, v) = post("/session/verify_code", &body, Some(&auth), upstream).await?;
    if status != 200 {
        return Err(api_err(status, &v));
    }
    Ok(())
}

/// `POST /session/verify/totp`: a code from the account's authenticator app.
pub async fn verify_totp(session_token: &str, code: &str, upstream: Option<u16>) -> Result<(), FxaError> {
    let body = serde_json::json!({ "code": normalize_code(code) });
    let auth = hawk_auth("POST", "/session/verify/totp", session_token, &body.to_string())?;
    let (status, v) = post("/session/verify/totp", &body, Some(&auth), upstream).await?;
    if status != 200 {
        return Err(api_err(status, &v));
    }
    if v.get("success").and_then(Value::as_bool) == Some(false) {
        return Err(FxaError::TotpRejected);
    }
    Ok(())
}

/// `GET /recovery_email/status`: whether the session is confirmed. Used by browser sign-ins and as a fallback
/// when the login response is ambiguous.
pub async fn session_verified(session_token: &str, upstream: Option<u16>) -> Result<bool, FxaError> {
    let auth = hawk_auth("GET", "/recovery_email/status", session_token, "")?;
    let (status, v) = get_to(FXA_HOST, "/v1/recovery_email/status", &[("Authorization", auth)], upstream).await?;
    if status != 200 {
        return Err(api_err(status, &v));
    }
    v.get("verified").and_then(Value::as_bool).ok_or_else(|| FxaError::net("unexpected session status response"))
}

/// `POST /session/destroy`: the session token isn't needed once OAuth tokens exist; left alive it appears as an
/// extra "unknown" entry in the account's connected services.
pub async fn destroy_session(session_token: &str, upstream: Option<u16>) -> Result<(), FxaError> {
    let auth = hawk_auth("POST", "/session/destroy", session_token, "{}")?;
    let (status, v) = post("/session/destroy", &serde_json::json!({}), Some(&auth), upstream).await?;
    if status != 200 {
        return Err(api_err(status, &v));
    }
    Ok(())
}

pub struct TokenResult {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: i64,
}

/// `POST /oauth/token` with the session's HAWK credential: issues the offline OAuth token Guardian accepts.
pub async fn oauth_token(session_token: &str, upstream: Option<u16>) -> Result<TokenResult, FxaError> {
    let body = serde_json::json!({
        "client_id": CLIENT_ID,
        "grant_type": "fxa-credentials",
        "scope": SCOPE,
        "access_type": "offline",
    });
    let auth = hawk_auth("POST", "/oauth/token", session_token, &body.to_string())?;
    let (status, v) = post("/oauth/token", &body, Some(&auth), upstream).await?;
    if status != 200 {
        return Err(api_err(status, &v));
    }
    let access_token = v["access_token"].as_str().unwrap_or_default().to_string();
    let refresh_token = v["refresh_token"].as_str().unwrap_or_default().to_string();
    if access_token.is_empty() || refresh_token.is_empty() {
        return Err(FxaError::net("OAuth sign-in response is missing account tokens"));
    }
    Ok(TokenResult { access_token, refresh_token, expires_in: v["expires_in"].as_i64().unwrap_or(43200) })
}

/// `POST /oauth/token` with `grant_type=refresh_token`: mints a fresh access token. FxA may omit a new
/// refresh token, in which case the old one is still good.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pasted_codes_are_normalized_like_armans_core() {
        assert_eq!(normalize_code(" ۱۲۳ ۴ "), "1234");
        assert_eq!(normalize_code("۱۲۳"), "123");
        assert_eq!(normalize_code("اص۶\u{200c}"), "اص6");
        assert_eq!(normalize_email(" a\u{200b}b@Example.com "), "ab@Example.com");
    }

    #[test]
    fn typed_api_errors_keep_their_errno_and_email() {
        let e = FxaError::Api(ApiError { status: 400, errno: 120, message: "Incorrect email case".into(), email: Some("User@Example.com".into()) });
        assert_eq!(e.errno(), 120);
        assert_eq!(e.status(), 400);
        assert_eq!(signed_in_email("user@example.com", &Err(e)), "User@Example.com");
        assert_eq!(FxaError::TotpRejected.errno(), 152);
    }
}

pub async fn refresh_token(refresh_token: &str, upstream: Option<u16>) -> Result<TokenResult, FxaError> {
    let body = serde_json::json!({
        "client_id": CLIENT_ID,
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "scope": SCOPE,
    });
    // Firefox's OAuth server first. Only if that one can't be reached or refuses does the auth server's own
    // /v1/oauth/token get a try; that route wants a session HAWK, so its "401 errno 110 invalid token in request
    // signature" says nothing about the real problem. The first error is the one worth showing.
    let (status, v) = match post_to(OAUTH_HOST, "/v1/token", &body, None, upstream).await {
        Ok((200, v)) => (200, v),
        first => {
            let first_err = match &first {
                Ok((s, v)) => api_err(*s, v),
                Err(e) => FxaError::net(e.message()),
            };
            match post("/oauth/token", &body, None, upstream).await {
                Ok((200, v)) => (200, v),
                Ok((s, v)) if s != 401 && s != 406 => return Err(api_err(s, &v)),
                _ => return Err(first_err),
            }
        }
    };
    if status != 200 {
        return Err(api_err(status, &v));
    }
    let access_token = v["access_token"].as_str().unwrap_or_default().to_string();
    let got_refresh = v["refresh_token"].as_str().unwrap_or_default().to_string();
    if access_token.is_empty() {
        return Err(FxaError::net("OAuth refresh response is missing an access token"));
    }
    Ok(TokenResult {
        access_token,
        refresh_token: if got_refresh.is_empty() { refresh_token.to_string() } else { got_refresh },
        expires_in: v["expires_in"].as_i64().unwrap_or(43200),
    })
}
