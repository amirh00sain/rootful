//! The public list of Mozilla VPN (Fastly) servers, from Mozilla's Remote Settings — the same list
//! Firefox's built-in VPN reads. No account is needed to fetch it; only to use the servers.

use super::super::opera::tls;
use serde_json::Value;

const HOST: &str = "firefox.settings.services.mozilla.com";
const PATH: &str = "/v1/buckets/main/collections/vpn-serverlist/records";

#[derive(Clone)]
pub struct Endpoint {
    /// For display only, e.g. `"nl/ams"`.
    pub label: String,
    pub host: String,
    pub port: u16,
}

/// Every non-quarantined server of every location, flattened. Locations marked "locked" in Firefox (an
/// upgraded-account perk) are included too: Mozilla's servers accept an ordinary account's pass on them
/// just the same, only Firefox's own UI hides them.
pub async fn fetch(upstream: Option<u16>) -> Result<Vec<Endpoint>, String> {
    let addr = tokio::net::lookup_host((HOST, 443)).await.map_err(|e| e.to_string())?.next().ok_or("no address")?;
    let name = rustls::pki_types::ServerName::try_from(HOST.to_string()).map_err(|e| e.to_string())?;
    let mut s = tls::connect_via(upstream, addr, tls::std_config(), name, if upstream.is_some() { 30 } else { 15 }).await?;
    let r = tls::http(&mut s, HOST, "GET", PATH, &[], &[]).await?;
    if r.status != 200 {
        return Err(format!("the server list returned HTTP {}", r.status));
    }
    let v: Value = serde_json::from_slice(&r.body).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for country in v["data"].as_array().into_iter().flatten() {
        let cc = country["code"].as_str().unwrap_or("??").to_ascii_lowercase();
        for city in country["cities"].as_array().into_iter().flatten() {
            let city_code = city["code"].as_str().unwrap_or("?");
            for srv in city["servers"].as_array().into_iter().flatten() {
                if srv["quarantined"].as_bool().unwrap_or(false) {
                    continue;
                }
                let Some(host) = srv["hostname"].as_str() else { continue };
                let port = srv["port"].as_u64().unwrap_or(443) as u16;
                out.push(Endpoint { label: format!("{cc}/{city_code}"), host: host.to_string(), port });
            }
        }
    }
    if out.is_empty() {
        return Err("the server list has no usable servers".into());
    }
    Ok(out)
}
