//! Fresh bridges from the Tor Project's circumvention API (the "Moat" / Settings distributor).
//!
//!   POST https://bridges.torproject.org/moat/circumvention/{settings,builtin}
//!   Content-Type: application/vnd.api+json     body: {"transports": [], "country": "xx"?}
//!
//! `settings` (no country → the server geolocates you) answers
//!   {"settings":[{"bridges":{"type":"obfs4","source":"builtin"|"bridgedb","bridge_strings":[..]}}]}
//! `builtin` answers a map transport → [bridge lines]. Errors come as {"errors":[…]}.
//! Details follow Tor Browser's Moat.sys.mjs and may change; every failure here is non-fatal.
//!
//! Reaching bridges.torproject.org directly is often blocked where you need it. So besides a direct
//! try, `spawn_refresh` pulls the lists *through the Tor we just started* and caches them for next run.
//! (A meek-fronted request, as Tor Browser does, is not implemented.)

use serde_json::{json, Value};
use std::{path::PathBuf, time::Duration};

const BASE: &str = "https://bridges.torproject.org/moat/circumvention";

async fn post(client: &reqwest::Client, endpoint: &str, body: Value) -> Result<Value, String> {
    let r = client
        .post(format!("{BASE}/{endpoint}"))
        .header("Content-Type", "application/vnd.api+json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("HTTP {}", r.status()));
    }
    let text = r.text().await.map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    if v.get("errors").is_some() {
        return Err("the API returned an error".into());
    }
    Ok(v)
}

fn strings(v: &Value) -> impl Iterator<Item = String> + '_ {
    v.as_array().into_iter().flatten().filter_map(|x| x.as_str()).map(str::to_string)
}

/// Bridge lines for this connection's country (`settings`) followed by the current built-in list
/// (`builtin`). `socks_port = Some(p)` sends the requests through that local Tor SOCKS5 port.
pub async fn fetch(socks_port: Option<u16>, limit: Duration) -> Result<Vec<String>, String> {
    let socks_port = socks_port.or_else(super::relay::port); // a relay chain carries this too
    let mut b = reqwest::Client::builder().timeout(limit);
    if let Some(p) = socks_port {
        // socks5h: let Tor resolve the name
        b = b.proxy(reqwest::Proxy::all(format!("socks5h://127.0.0.1:{p}")).map_err(|e| e.to_string())?);
    }
    let client = b.build().map_err(|e| e.to_string())?;

    let mut out: Vec<String> = Vec::new();
    let mut last_err = String::new();

    match post(&client, "settings", json!({ "transports": [] })).await {
        Ok(v) => {
            for s in v.get("settings").and_then(Value::as_array).into_iter().flatten() {
                if let Some(list) = s.get("bridges").and_then(|b| b.get("bridge_strings")) {
                    out.extend(strings(list));
                }
            }
        }
        Err(e) => last_err = e,
    }
    match post(&client, "builtin", json!({ "transports": [] })).await {
        Ok(v) => {
            if let Some(map) = v.as_object() {
                for (_, list) in map {
                    out.extend(strings(list));
                }
            }
        }
        Err(e) => last_err = e,
    }

    let mut seen = std::collections::HashSet::new();
    out.retain(|l| seen.insert(l.clone()));
    if out.is_empty() {
        Err(if last_err.is_empty() { "no bridges in the answer".into() } else { last_err })
    } else {
        Ok(out)
    }
}

/// After a successful connection: refresh the cache through Tor, in the background.
pub fn spawn_refresh(socks_port: u16, cache: PathBuf) {
    tokio::spawn(async move {
        if let Ok(lines) = fetch(Some(socks_port), Duration::from_secs(40)).await {
            let _ = std::fs::write(cache, lines.join("\n"));
        }
    });
}
