//! Guardian (`vpn.mozilla.org`): the API that turns an FxA OAuth access token into a short-lived
//! `ProxyPass` bearer token, which the Fastly proxy servers accept as `Proxy-Authorization`.

use super::super::opera::tls;
use serde_json::Value;

const HOST: &str = "vpn.mozilla.org";

async fn connect(upstream: Option<u16>) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, String> {
    let addr = tokio::net::lookup_host((HOST, 443)).await.map_err(|e| e.to_string())?.next().ok_or("no address")?;
    let name = rustls::pki_types::ServerName::try_from(HOST.to_string()).map_err(|e| e.to_string())?;
    tls::connect_via(upstream, addr, tls::std_config(), name, if upstream.is_some() { 30 } else { 15 }).await
}

fn auth_headers(access_token: &str) -> Vec<(&'static str, String)> {
    vec![
        ("Authorization", format!("Bearer {access_token}")),
        ("Content-Type", "application/json".into()),
        ("Cache-Control", "max-age=0".into()),
    ]
}

/// A fetched pass, plus when it stops being valid (from the JWT's own `exp` claim; the signature is not
/// checked here, only Fastly needs to trust it).
pub struct Pass {
    pub token: String,
    pub expires_at: std::time::SystemTime,
}

fn jwt_exp(token: &str) -> Option<std::time::SystemTime> {
    use base64::Engine as _;
    let mid = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(mid).ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    let exp = v.get("exp")?.as_i64()?;
    Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(exp.max(0) as u64))
}

/// `GET /api/v1/fpn/token`: mints a ProxyPass. HTTP 403 means the account has no VPN entitlement yet —
/// call `activate` once and retry.
pub async fn fetch_pass(access_token: &str, upstream: Option<u16>) -> Result<Pass, String> {
    let mut s = connect(upstream).await?;
    let r = tls::http(&mut s, HOST, "GET", "/api/v1/fpn/token", &auth_headers(access_token), &[]).await?;
    if r.status == 401 {
        return Err("guardian_401".into());
    }
    if r.status == 403 {
        return Err("guardian_403".into());
    }
    if r.status != 200 {
        return Err(format!("Guardian returned HTTP {} fetching a proxy pass", r.status));
    }
    let v: Value = serde_json::from_slice(&r.body).map_err(|e| e.to_string())?;
    let token = v["token"].as_str().ok_or("empty token in guardian response")?.to_string();
    let expires_at = jwt_exp(&token).unwrap_or(std::time::SystemTime::now() + std::time::Duration::from_secs(300));
    Ok(Pass { token, expires_at })
}

/// `POST /api/v1/fpn/activate`: turns on the free VPN entitlement for an account that has never used it.
pub async fn activate(access_token: &str, upstream: Option<u16>) -> Result<(), String> {
    let mut s = connect(upstream).await?;
    let r = tls::http(&mut s, HOST, "POST", "/api/v1/fpn/activate", &auth_headers(access_token), &[]).await?;
    if r.status != 200 {
        return Err(format!("Guardian activation returned HTTP {}", r.status));
    }
    Ok(())
}
