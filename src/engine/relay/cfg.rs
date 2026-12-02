//! What the relay remembers on disk (`relay.json` in the app's folder): this device's id, and per platform the
//! API token, the address of the deployed relay and what is needed to update or delete it.
//!
//! The id is the only thing a deployed relay answers to (it holds just the SHA-256 of it).
//! Tokens are stored like the app's other credentials (Firefox account, ...): in the user's own config folder.

use super::Mode;
use crate::engine::store::Store;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Mutex;

static LOCK: Mutex<()> = Mutex::new(());

fn path() -> std::path::PathBuf {
    Store::open().root().join("relay.json")
}

fn read() -> Value {
    let v: Value = std::fs::read_to_string(path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null);
    if v.is_object() {
        v
    } else {
        json!({})
    }
}

fn write(v: &Value) {
    let p = path();
    let _ = std::fs::write(&p, v.to_string());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn id_hash(id: &str) -> String {
    hex(&Sha256::digest(id.as_bytes()))
}

/// This device's id: 32 hex characters, made on first use and never changed.
pub fn device_id() -> String {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut v = read();
    if let Some(id) = v["id"].as_str() {
        if id.len() == 32 && id.chars().all(|c| c.is_ascii_hexdigit()) {
            return id.to_string();
        }
    }
    let mut b = [0u8; 16];
    if getrandom::getrandom(&mut b).is_err() {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(7);
        for (i, x) in b.iter_mut().enumerate() {
            *x = (t >> ((i % 16) * 8)) as u8 ^ (i as u8).wrapping_mul(17);
        }
    }
    let id = hex(&b);
    v["id"] = json!(id);
    write(&v);
    id
}

#[derive(Clone, Default, Debug)]
pub struct Entry {
    pub token: String,
    /// Host name of the deployed relay (`xr-relay-ab12.up.railway.app`), empty = nothing deployed.
    pub domain: String,
    /// Platform ids needed to redeploy in place and to delete (project / service / account / name ...).
    pub rf: Value,
    /// SHA-256 of the device id the deployed relay was built for.
    pub idh: String,
}

pub fn entry(mode: Mode) -> Entry {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let v = read();
    let e = &v["m"][mode.key()];
    Entry {
        token: e["token"].as_str().unwrap_or("").to_string(),
        domain: e["domain"].as_str().unwrap_or("").to_string(),
        rf: e.get("rf").cloned().unwrap_or(Value::Null),
        idh: e["idh"].as_str().unwrap_or("").to_string(),
    }
}

pub fn update(mode: Mode, f: impl FnOnce(&mut Entry)) {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut v = read();
    let cur = &v["m"][mode.key()];
    let mut e = Entry {
        token: cur["token"].as_str().unwrap_or("").to_string(),
        domain: cur["domain"].as_str().unwrap_or("").to_string(),
        rf: cur.get("rf").cloned().unwrap_or(Value::Null),
        idh: cur["idh"].as_str().unwrap_or("").to_string(),
    };
    f(&mut e);
    if !v["m"].is_object() {
        v["m"] = json!({});
    }
    v["m"][mode.key()] = json!({ "token": e.token, "domain": e.domain, "rf": e.rf, "idh": e.idh });
    write(&v);
}

/// Forgets everything except the device id.
pub fn reset() {
    let id = device_id();
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    write(&json!({ "id": id }));
}
