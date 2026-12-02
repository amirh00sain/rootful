//! Deploys the relay server on Railway, Vercel or Cloudflare Workers, through Tor.
//!
//! The platforms' APIs are blocked or sanction-filtered in many places, so every call goes through a Tor that is
//! started just for this and stopped afterwards (the same pattern as "Connect via Tor" for Opera / VeePN). The
//! server code (server/node.js, server/worker.js) holds only the SHA-256 of this device's id: it answers that
//! id and nothing else.
//!
//! Ported from the xr PANEL relay deployers (xrpanel `src/relays.js`): Vercel and Railway keep their API
//! sequence; Netlify is dropped (its proxy is HTTP-only, no TCP/WebSocket gateway is possible there) and Cloudflare
//! Workers takes its place; the stock-nginx forwarder became a small gateway that opens TCP connections.

use super::{cfg, net, ws, Mode};
use base64::Engine as _;
use serde_json::{json, Value};
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::time::sleep;

const NODE_JS: &str = include_str!("server/node.js");
const WORKER_JS: &str = include_str!("server/worker.js");
const MARK: &str = "xr-relay-ok";

fn b64(s: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
}

fn node_code(idh: &str) -> String {
    NODE_JS.replace("__ID_HASH__", idh)
}

fn worker_code(idh: &str) -> String {
    WORKER_JS.replace("__ID_HASH__", idh)
}

fn suffix() -> String {
    let mut b = [0u8; 3];
    let _ = getrandom::getrandom(&mut b);
    cfg::hex(&b)
}

// ---------------------------------------------------------------- progress the Settings page shows

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StepState {
    Wait,
    Run,
    Ok,
    Fail,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Step {
    pub label: &'static str,
    pub state: StepState,
    pub msg: String,
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct View {
    pub mode: Option<Mode>,
    pub running: bool,
    pub done: bool,
    pub error: String,
    pub steps: Vec<Step>,
}

const TOR: usize = 0;
const TOKEN: usize = 1;
const DEPLOY: usize = 2;
const BUILD: usize = 3;
const VERIFY: usize = 4;

static VIEW: Mutex<Option<View>> = Mutex::new(None);
static JOB: Mutex<Option<tokio::task::AbortHandle>> = Mutex::new(None);

pub fn view() -> View {
    VIEW.lock().ok().and_then(|g| g.clone()).unwrap_or_default()
}

pub fn clear_view() {
    if let Ok(mut g) = VIEW.lock() {
        if !g.as_ref().map_or(false, |v| v.running) {
            *g = None;
        }
    }
}

fn reset(mode: Mode, removing: bool) {
    let labels: [&'static str; 5] = if removing {
        ["Tor", "Token", "Delete", "", ""]
    } else {
        ["Tor", "Token", "Deploy", "Build", "Verify"]
    };
    let steps = labels
        .iter()
        .filter(|l| !l.is_empty())
        .map(|l| Step { label: *l, state: StepState::Wait, msg: String::new() })
        .collect();
    if let Ok(mut g) = VIEW.lock() {
        *g = Some(View { mode: Some(mode), running: true, done: false, error: String::new(), steps });
    }
}

fn set(i: usize, state: StepState, msg: impl Into<String>) {
    let msg = msg.into();
    if let Ok(mut g) = VIEW.lock() {
        if let Some(v) = g.as_mut() {
            if let Some(s) = v.steps.get_mut(i) {
                s.state = state;
                s.msg = msg.chars().take(60).collect();
            }
        }
    }
}

/// Marks step `i` failed and returns the message (for `map_err`).
fn fail(i: usize, msg: impl Into<String>) -> String {
    let msg = msg.into();
    set(i, StepState::Fail, "");
    msg
}

fn finish(res: &Result<String, String>) {
    if let Ok(mut g) = VIEW.lock() {
        if let Some(v) = g.as_mut() {
            v.running = false;
            match res {
                Ok(_) => v.done = true,
                Err(e) => {
                    v.error = e.clone();
                    if !v.steps.iter().any(|s| s.state == StepState::Fail) {
                        if let Some(s) = v.steps.iter_mut().find(|s| s.state == StepState::Run) {
                            s.state = StepState::Fail;
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------- jobs started from the UI

/// Settings: "Deploy" (and a token that was just saved). Runs in the background; `view()` shows the steps.
pub fn start_job(mode: Mode) -> Result<(), String> {
    if mode == Mode::Mine || mode == Mode::Custom {
        return Err("Nothing to deploy here".into());
    }
    if view().running {
        return Err("A deploy is already running".into());
    }
    if super::active() {
        return Err("Disconnect first: the relay is deployed through Tor, not through itself".into());
    }
    if cfg::entry(mode).token.is_empty() {
        return Err(format!("Paste a {} token first", mode.name()));
    }
    reset(mode, false);
    let h = crate::engine::rt().spawn(async move {
        let res = run_inner(mode, &|_| {}).await;
        finish(&res);
        if let Ok(mut g) = JOB.lock() {
            g.take();
        }
    });
    if let Ok(mut g) = JOB.lock() {
        *g = Some(h.abort_handle());
    }
    Ok(())
}

/// Settings: "Delete deployment".
pub fn remove_job(mode: Mode) -> Result<(), String> {
    if view().running {
        return Err("Wait for the running job to finish".into());
    }
    if super::active() {
        return Err("Disconnect first".into());
    }
    let e = cfg::entry(mode);
    if e.token.is_empty() || e.domain.is_empty() {
        cfg::update(mode, |e| {
            e.domain.clear();
            e.rf = Value::Null;
            e.idh.clear();
        });
        return Ok(());
    }
    reset(mode, true);
    let h = crate::engine::rt().spawn(async move {
        let res = remove_inner(mode).await;
        finish(&res);
        if let Ok(mut g) = JOB.lock() {
            g.take();
        }
    });
    if let Ok(mut g) = JOB.lock() {
        *g = Some(h.abort_handle());
    }
    Ok(())
}

pub fn cancel() {
    if let Ok(mut g) = JOB.lock() {
        if let Some(h) = g.take() {
            h.abort(); // Tor is `kill_on_drop`
        }
    }
    if let Ok(mut g) = VIEW.lock() {
        *g = None;
    }
}

/// Connect-time deploy (no relay yet, or it stopped existing): same steps, `say` also gets the progress.
pub async fn run(mode: Mode, say: crate::engine::Say<'_>) -> Result<String, String> {
    if view().running {
        return Err("A deploy is already running (see Settings → Advanced → Relay)".into());
    }
    reset(mode, false);
    let res = run_inner(mode, say).await;
    finish(&res);
    res
}

// ---------------------------------------------------------------- the deploy itself

async fn run_inner(mode: Mode, say: crate::engine::Say<'_>) -> Result<String, String> {
    if super::active() {
        return Err(fail(TOR, "Disconnect first: the relay is deployed through Tor, not through itself"));
    }
    let e = cfg::entry(mode);
    if e.token.is_empty() {
        return Err(fail(TOKEN, format!("Paste a {} token first", mode.name())));
    }
    let id = cfg::device_id();
    let idh = cfg::id_hash(&id);
    let name = mode.name();

    // 1. Tor, only for this
    set(TOR, StepState::Run, "starting");
    let store = crate::engine::store::Store::open();
    let (paths, bundle_dir) = crate::engine::tor_paths(&store).await.map_err(|x| fail(TOR, format!("Tor isn't available ({x})")))?;
    let tsay = |s: String| {
        set(TOR, StepState::Run, s.clone());
        say(format!("{name} relay · Tor · {s}"));
    };
    let (tor, _bridge) = crate::engine::session::bootstrap(&paths, &store, bundle_dir.as_deref(), false, &tsay)
        .await
        .map_err(|x| fail(TOR, format!("Tor couldn't connect, so the {name} API can't be reached ({x})")))?;
    let up = tor.socks_port;
    set(TOR, StepState::Ok, "connected");

    // 2. the platform
    let result = match mode {
        Mode::Railway => railway(up, &e, &idh, say).await,
        Mode::Vercel => vercel(up, &e, &idh, say).await,
        Mode::Worker => worker(up, &e, &idh, say).await,
        Mode::Mine | Mode::Custom => Err("Nothing to deploy".to_string()),
    };
    let dep = match result {
        Ok(d) => d,
        Err(x) => {
            tor.stop_graceful().await;
            return Err(x);
        }
    };
    cfg::update(mode, |e| {
        e.domain = dep.domain.clone();
        e.rf = dep.rf.clone();
        e.idh = idh.clone();
    });
    net::forget(&dep.domain);

    // 3. is it up? (asked through Tor, so "not up yet" is told apart from "blocked here")
    set(VERIFY, StepState::Run, "waiting for the server");
    say(format!("{name} relay · waiting for {} …", dep.domain));
    let t0 = Instant::now();
    let mut seen = false;
    let mut why = String::from("no answer yet");
    while t0.elapsed() < Duration::from_secs(150) {
        let h = [("Cache-Control", "no-cache".to_string()), ("User-Agent", "x-vpn".to_string())];
        match net::https(Some(up), &dep.domain, "GET", &format!("/{id}/check"), &h, &[]).await {
            Ok(r) if r.status == 200 && String::from_utf8_lossy(&r.body).contains(MARK) => {
                seen = true;
                break;
            }
            Ok(r) => why = format!("HTTP {}", r.status),
            Err(x) => why = x,
        }
        set(VERIFY, StepState::Run, why.clone());
        sleep(Duration::from_secs(4)).await;
    }
    tor.stop_graceful().await; // Tor's only job was the deploy
    if !seen {
        return Err(fail(VERIFY, format!("{name} deployed {}, but it never answered ({why}). Check the platform's dashboard.", dep.domain)));
    }

    // 4. the real path: this device, straight to the relay (this is how every connection will reach it)
    set(VERIFY, StepState::Run, "checking from this network");
    let mut last = String::new();
    for _ in 0..4 {
        match ws::ping(&dep.domain, &id).await {
            Ok(ms) => {
                set(VERIFY, StepState::Ok, format!("{ms} ms"));
                return Ok(dep.domain);
            }
            Err(x) => last = x,
        }
        sleep(Duration::from_secs(3)).await;
    }
    Err(fail(
        VERIFY,
        format!("{name} relay {} is up, but this network can't reach it directly ({last}). Another platform may work here.", dep.domain),
    ))
}

async fn remove_inner(mode: Mode) -> Result<String, String> {
    let e = cfg::entry(mode);
    set(TOR, StepState::Run, "starting");
    let store = crate::engine::store::Store::open();
    let (paths, bundle_dir) = crate::engine::tor_paths(&store).await.map_err(|x| fail(TOR, format!("Tor isn't available ({x})")))?;
    let tsay = |s: String| set(TOR, StepState::Run, s);
    let (tor, _b) = crate::engine::session::bootstrap(&paths, &store, bundle_dir.as_deref(), false, &tsay)
        .await
        .map_err(|x| fail(TOR, format!("Tor couldn't connect ({x})")))?;
    let up = tor.socks_port;
    set(TOR, StepState::Ok, "connected");
    set(TOKEN, StepState::Ok, "");
    set(DEPLOY, StepState::Run, "deleting");
    let r = match mode {
        Mode::Railway => {
            let p = e.rf["project"].as_str().unwrap_or("").to_string();
            if p.is_empty() {
                Ok(())
            } else {
                gql(up, &e.token, "mutation($id:String!){projectDelete(id:$id)}", json!({ "id": p })).await.map(|_| ())
            }
        }
        Mode::Vercel => {
            let p = e.rf["project"].as_str().or(e.rf["name"].as_str()).unwrap_or("").to_string();
            if p.is_empty() {
                Ok(())
            } else {
                match api(up, "api.vercel.com", "DELETE", &format!("/v9/projects/{p}"), &e.token, None).await {
                    Ok((c, _)) if matches!(c, 200 | 204 | 404) => Ok(()),
                    Ok((c, v)) => Err(format!("Vercel: {}", vercel_err(&v, c))),
                    Err(x) => Err(x),
                }
            }
        }
        Mode::Worker => {
            let (a, n) = (e.rf["account"].as_str().unwrap_or("").to_string(), e.rf["name"].as_str().unwrap_or("").to_string());
            if a.is_empty() || n.is_empty() {
                Ok(())
            } else {
                match api(up, "api.cloudflare.com", "DELETE", &format!("/client/v4/accounts/{a}/workers/scripts/{n}"), &e.token, None).await {
                    Ok((c, _)) if matches!(c, 200 | 204 | 404) => Ok(()),
                    Ok((c, v)) => Err(format!("Cloudflare: {}", cf_err(&v, c))),
                    Err(x) => Err(x),
                }
            }
        }
        Mode::Mine | Mode::Custom => Ok(()),
    };
    tor.stop_graceful().await;
    match r {
        Ok(()) => {
            cfg::update(mode, |e| {
                e.domain.clear();
                e.rf = Value::Null;
                e.idh.clear();
            });
            net::forget(&e.domain);
            set(DEPLOY, StepState::Ok, "deleted");
            Ok(String::new())
        }
        Err(x) => Err(fail(DEPLOY, x)),
    }
}

// ---------------------------------------------------------------- HTTP helpers

struct Dep {
    domain: String,
    rf: Value,
}

/// A JSON API call through Tor (`up`), three tries (Tor circuits are flaky). Returns (HTTP status, parsed body).
async fn api(up: u16, host: &str, method: &str, path: &str, token: &str, body: Option<(&str, Vec<u8>)>) -> Result<(u16, Value), String> {
    let mut last = String::new();
    for attempt in 0..3u64 {
        let mut h: Vec<(&str, String)> = vec![
            ("Authorization", format!("Bearer {token}")),
            ("Accept", "application/json".to_string()),
            ("User-Agent", "x-vpn".to_string()),
        ];
        let data: &[u8] = match &body {
            Some((ct, b)) => {
                h.push(("Content-Type", ct.to_string()));
                b.as_slice()
            }
            None => &[],
        };
        match net::https(Some(up), host, method, path, &h, data).await {
            Ok(r) => {
                let v = serde_json::from_slice::<Value>(&r.body)
                    .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&r.body).chars().take(300).collect::<String>() }));
                return Ok((r.status, v));
            }
            Err(x) => {
                last = x;
                sleep(Duration::from_secs(2 * (attempt + 1))).await;
            }
        }
    }
    Err(format!("{host}: {last}"))
}

fn json_body(v: Value) -> Option<(&'static str, Vec<u8>)> {
    Some(("application/json", v.to_string().into_bytes()))
}

// ---------------------------------------------------------------- Cloudflare Workers

fn cf_err(v: &Value, c: u16) -> String {
    v["errors"][0]["message"].as_str().map(str::to_string).or_else(|| v["raw"].as_str().map(str::to_string)).unwrap_or_else(|| format!("HTTP {c}"))
}

fn cf_ok(c: u16, v: &Value) -> bool {
    (200..300).contains(&c) && v["success"].as_bool() != Some(false)
}

async fn worker(up: u16, e: &cfg::Entry, idh: &str, say: crate::engine::Say<'_>) -> Result<Dep, String> {
    const H: &str = "api.cloudflare.com";
    set(TOKEN, StepState::Run, "");
    let (c, v) = api(up, H, "GET", "/client/v4/accounts?per_page=20", &e.token, None).await.map_err(|x| fail(TOKEN, x))?;
    if c == 401 || c == 403 {
        return Err(fail(TOKEN, "Cloudflare rejected this token. Create one from the \"Edit Cloudflare Workers\" template (Workers Scripts: Edit, Account Settings: Read)."));
    }
    if !cf_ok(c, &v) {
        return Err(fail(TOKEN, format!("Cloudflare: {}", cf_err(&v, c))));
    }
    let acc = e.rf["account"]
        .as_str()
        .map(str::to_string)
        .or_else(|| v["result"][0]["id"].as_str().map(str::to_string))
        .ok_or_else(|| fail(TOKEN, "This Cloudflare token can't see any account (it needs Account Settings: Read)"))?;
    set(TOKEN, StepState::Ok, v["result"][0]["name"].as_str().unwrap_or(""));

    let name = e.rf["name"].as_str().map(str::to_string).unwrap_or_else(|| format!("xr-relay-{}", suffix()));
    set(DEPLOY, StepState::Run, name.clone());
    say(format!("Cloudflare relay · uploading {name}"));
    let boundary = format!("----xrvpn{}", suffix());
    let meta = json!({ "main_module": "worker.js", "compatibility_date": "2024-11-01" }).to_string();
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"metadata\"\r\nContent-Type: application/json\r\n\r\n{meta}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"worker.js\"; filename=\"worker.js\"\r\nContent-Type: application/javascript+module\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(worker_code(idh).as_bytes());
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let ct = format!("multipart/form-data; boundary={boundary}");
    let (c, v) = api(up, H, "PUT", &format!("/client/v4/accounts/{acc}/workers/scripts/{name}"), &e.token, Some((ct.as_str(), body)))
        .await
        .map_err(|x| fail(DEPLOY, x))?;
    if !cf_ok(c, &v) {
        return Err(fail(DEPLOY, format!("Cloudflare: {}", cf_err(&v, c))));
    }

    // the account's workers.dev name (made once if the account never had one), then switch it on for this script
    let (_, v) = api(up, H, "GET", &format!("/client/v4/accounts/{acc}/workers/subdomain"), &e.token, None).await.map_err(|x| fail(DEPLOY, x))?;
    let mut sub = v["result"]["subdomain"].as_str().unwrap_or("").to_string();
    if sub.is_empty() {
        let want = format!("xr{}", suffix());
        let (c, v) = api(up, H, "PUT", &format!("/client/v4/accounts/{acc}/workers/subdomain"), &e.token, json_body(json!({ "subdomain": want })))
            .await
            .map_err(|x| fail(DEPLOY, x))?;
        if !cf_ok(c, &v) {
            return Err(fail(DEPLOY, format!("Cloudflare couldn't create a workers.dev address: {}", cf_err(&v, c))));
        }
        sub = want;
    }
    let on = json!({ "enabled": true, "previews_enabled": false });
    let path = format!("/client/v4/accounts/{acc}/workers/scripts/{name}/subdomain");
    let (mut c, mut v) = api(up, H, "POST", &path, &e.token, json_body(on.clone())).await.map_err(|x| fail(DEPLOY, x))?;
    if !cf_ok(c, &v) {
        let r = api(up, H, "PUT", &path, &e.token, json_body(on)).await.map_err(|x| fail(DEPLOY, x))?;
        c = r.0;
        v = r.1;
    }
    if !cf_ok(c, &v) {
        return Err(fail(DEPLOY, format!("Cloudflare couldn't switch the workers.dev address on: {}", cf_err(&v, c))));
    }
    let domain = format!("{name}.{sub}.workers.dev");
    set(DEPLOY, StepState::Ok, domain.clone());
    set(BUILD, StepState::Ok, "instant");
    Ok(Dep { domain, rf: json!({ "account": acc, "name": name }) })
}

// ---------------------------------------------------------------- Vercel

fn vercel_err(v: &Value, c: u16) -> String {
    v["error"]["message"].as_str().map(str::to_string).or_else(|| v["raw"].as_str().map(str::to_string)).unwrap_or_else(|| format!("HTTP {c}"))
}

async fn vercel(up: u16, e: &cfg::Entry, idh: &str, say: crate::engine::Say<'_>) -> Result<Dep, String> {
    const H: &str = "api.vercel.com";
    set(TOKEN, StepState::Run, "");
    let (c, v) = api(up, H, "GET", "/v2/user", &e.token, None).await.map_err(|x| fail(TOKEN, x))?;
    if c == 401 || c == 403 {
        return Err(fail(TOKEN, "Vercel rejected this token (create one at vercel.com/account/settings/tokens)"));
    }
    if c != 200 {
        return Err(fail(TOKEN, format!("Vercel: {}", vercel_err(&v, c))));
    }
    set(TOKEN, StepState::Ok, v["user"]["username"].as_str().unwrap_or(""));

    let name = e.rf["name"].as_str().map(str::to_string).unwrap_or_else(|| format!("xr-relay-{}", suffix()));
    set(DEPLOY, StepState::Run, name.clone());
    say(format!("Vercel relay · deploying {name}"));
    let files = json!([
        { "file": "api/relay.js", "encoding": "base64", "data": b64(&node_code(idh)) },
        { "file": "package.json", "encoding": "base64", "data": b64(r#"{"name":"xr-relay","version":"1.0.0","private":true}"#) },
        { "file": "vercel.json", "encoding": "base64", "data": b64(r#"{"rewrites":[{"source":"/(.*)","destination":"/api/relay"}]}"#) },
    ]);
    let body = json!({
        "name": name, "target": "production", "files": files,
        "projectSettings": { "framework": null, "buildCommand": null, "outputDirectory": null }
    });
    let (c, v) = api(up, H, "POST", "/v13/deployments?skipAutoDetectionConfirmation=1&forceNew=1", &e.token, json_body(body))
        .await
        .map_err(|x| fail(DEPLOY, x))?;
    if c >= 300 {
        return Err(fail(DEPLOY, format!("Vercel: {}", vercel_err(&v, c))));
    }
    let dep_id = v["id"].as_str().ok_or_else(|| fail(DEPLOY, "Vercel didn't return a deployment id"))?.to_string();
    let project = v["projectId"].as_str().unwrap_or(&name).to_string();
    set(DEPLOY, StepState::Ok, name.clone());

    set(BUILD, StepState::Run, "queued");
    let t0 = Instant::now();
    let mut domain = String::new();
    while t0.elapsed() < Duration::from_secs(240) {
        sleep(Duration::from_secs(3)).await;
        let (_, v) = api(up, H, "GET", &format!("/v13/deployments/{dep_id}"), &e.token, None).await.map_err(|x| fail(BUILD, x))?;
        let rs = v["readyState"].as_str().or(v["status"].as_str()).unwrap_or("").to_ascii_uppercase();
        if matches!(rs.as_str(), "ERROR" | "CANCELED" | "BLOCKED") {
            let m = v["errorMessage"].as_str().unwrap_or("see the Vercel dashboard");
            return Err(fail(BUILD, format!("Vercel build {}: {m}", rs.to_ascii_lowercase())));
        }
        if rs != "READY" {
            set(BUILD, StepState::Run, rs.to_ascii_lowercase());
            continue;
        }
        // the production domain must be public (no Vercel login in front of it)
        let _ = api(up, H, "PATCH", &format!("/v9/projects/{project}"), &e.token, json_body(json!({ "ssoProtection": null }))).await;
        let mut al: Vec<String> = v["alias"].as_array().into_iter().flatten().filter_map(|a| a.as_str()).filter(|a| a.ends_with(".vercel.app")).map(str::to_string).collect();
        al.sort_by_key(|a| a.len());
        let own = format!("{name}.vercel.app");
        domain = if al.contains(&own) { own } else { al.first().cloned().or_else(|| v["url"].as_str().map(str::to_string)).unwrap_or_default() };
        break;
    }
    if domain.is_empty() {
        return Err(fail(BUILD, "Vercel didn't finish building in time, or returned no domain"));
    }
    set(BUILD, StepState::Ok, "ready");
    Ok(Dep { domain, rf: json!({ "name": name, "project": project }) })
}

// ---------------------------------------------------------------- Railway

async fn gql(up: u16, token: &str, query: &str, vars: Value) -> Result<Value, String> {
    let (c, v) = api(up, "backboard.railway.com", "POST", "/graphql/v2", token, json_body(json!({ "query": query, "variables": vars }))).await?;
    if c == 401 || c == 403 {
        return Err("Railway rejected this token (use an Account token from railway.com/account/tokens, created with \"No workspace\")".into());
    }
    if let Some(m) = v["errors"][0]["message"].as_str() {
        return Err(format!("Railway: {}", m.chars().take(200).collect::<String>()));
    }
    if c >= 300 || v["data"].is_null() {
        return Err(format!("Railway: HTTP {c}"));
    }
    Ok(v["data"].clone())
}

/// `node:22-alpine`, the gateway script handed over as a variable and written out at start.
const RW_START: &str = r#"sh -c 'echo "$RELAY_JS" | base64 -d > /tmp/r.js && exec node /tmp/r.js'"#;

async fn railway(up: u16, e: &cfg::Entry, idh: &str, say: crate::engine::Say<'_>) -> Result<Dep, String> {
    let t = e.token.as_str();
    set(TOKEN, StepState::Run, "");
    let who = match gql(up, t, "query{me{name email}}", json!({})).await {
        Ok(d) => d["me"].clone(),
        Err(x) if x.contains("rejected") => return Err(fail(TOKEN, x)),
        Err(_) => Value::Null,
    };
    set(TOKEN, StepState::Ok, who["email"].as_str().or(who["name"].as_str()).unwrap_or(""));

    set(DEPLOY, StepState::Run, "");
    say("Railway relay · creating the service".to_string());
    let vars = json!({ "RELAY_JS": b64(&node_code(idh)), "PORT": "8080" });
    let (mut project, mut env, mut service, mut domain) = (
        e.rf["project"].as_str().unwrap_or("").to_string(),
        e.rf["env"].as_str().unwrap_or("").to_string(),
        e.rf["service"].as_str().unwrap_or("").to_string(),
        e.rf["domain"].as_str().unwrap_or("").to_string(),
    );
    if !service.is_empty() && !env.is_empty() && !project.is_empty() {
        // update the existing service in place
        let r = gql(
            up,
            t,
            "mutation($i:VariableCollectionUpsertInput!){variableCollectionUpsert(input:$i)}",
            json!({ "i": { "projectId": project, "environmentId": env, "serviceId": service, "variables": vars, "skipDeploys": true } }),
        )
        .await;
        if r.is_err() {
            project.clear();
            env.clear();
            service.clear();
            domain.clear();
        }
    }
    if service.is_empty() {
        let d = gql(
            up,
            t,
            "mutation($i:ProjectCreateInput!){projectCreate(input:$i){id environments{edges{node{id name}}}}}",
            json!({ "i": { "name": format!("xr-relay-{}", suffix()), "defaultEnvironmentName": "production" } }),
        )
        .await
        .map_err(|x| fail(DEPLOY, x))?;
        project = d["projectCreate"]["id"].as_str().unwrap_or("").to_string();
        env = d["projectCreate"]["environments"]["edges"][0]["node"]["id"].as_str().unwrap_or("").to_string();
        if project.is_empty() || env.is_empty() {
            return Err(fail(DEPLOY, "Railway didn't return a project"));
        }
        let d = gql(
            up,
            t,
            "mutation($i:ServiceCreateInput!){serviceCreate(input:$i){id}}",
            json!({ "i": { "projectId": project, "name": "relay", "source": { "image": "node:22-alpine" }, "variables": vars } }),
        )
        .await
        .map_err(|x| fail(DEPLOY, x))?;
        service = d["serviceCreate"]["id"].as_str().unwrap_or("").to_string();
        if service.is_empty() {
            return Err(fail(DEPLOY, "Railway didn't return a service"));
        }
    }
    // the start command can be refused for a moment right after the service is created
    let mut last = String::new();
    let mut ok = false;
    for _ in 0..6 {
        match gql(
            up,
            t,
            "mutation($s:String!,$e:String!,$i:ServiceInstanceUpdateInput!){serviceInstanceUpdate(serviceId:$s,environmentId:$e,input:$i)}",
            json!({ "s": service, "e": env, "i": { "startCommand": RW_START } }),
        )
        .await
        {
            Ok(_) => {
                ok = true;
                break;
            }
            Err(x) => {
                last = x;
                sleep(Duration::from_millis(1500)).await;
            }
        }
    }
    if !ok {
        return Err(fail(DEPLOY, last));
    }
    gql(up, t, "mutation($s:String!,$e:String!){serviceInstanceDeploy(serviceId:$s,environmentId:$e)}", json!({ "s": service, "e": env }))
        .await
        .map_err(|x| fail(DEPLOY, x))?;
    if domain.is_empty() {
        let d = gql(
            up,
            t,
            "mutation($i:ServiceDomainCreateInput!){serviceDomainCreate(input:$i){domain}}",
            json!({ "i": { "serviceId": service, "environmentId": env, "targetPort": 8080 } }),
        )
        .await
        .map_err(|x| fail(DEPLOY, x))?;
        domain = d["serviceDomainCreate"]["domain"].as_str().unwrap_or("").to_string();
        if domain.is_empty() {
            return Err(fail(DEPLOY, "Railway didn't return a domain"));
        }
    }
    set(DEPLOY, StepState::Ok, domain.clone());

    set(BUILD, StepState::Run, "queued");
    let t0 = Instant::now();
    let mut built = false;
    while t0.elapsed() < Duration::from_secs(300) {
        sleep(Duration::from_secs(4)).await;
        let d = gql(
            up,
            t,
            "query($i:DeploymentListInput!){deployments(input:$i,first:1){edges{node{id status}}}}",
            json!({ "i": { "projectId": project, "serviceId": service, "environmentId": env } }),
        )
        .await
        .map_err(|x| fail(BUILD, x))?;
        let st = d["deployments"]["edges"][0]["node"]["status"].as_str().unwrap_or("WAITING").to_string();
        if matches!(st.as_str(), "FAILED" | "CRASHED") {
            return Err(fail(BUILD, format!("Railway deployment {}. Open the project on railway.com to read its logs.", st.to_ascii_lowercase())));
        }
        if st == "SUCCESS" {
            built = true;
            break;
        }
        set(BUILD, StepState::Run, st.to_ascii_lowercase());
    }
    if !built {
        return Err(fail(BUILD, "Railway didn't finish deploying in time"));
    }
    set(BUILD, StepState::Ok, "success");
    Ok(Dep { domain: domain.clone(), rf: json!({ "project": project, "env": env, "service": service, "domain": domain }) })
}
