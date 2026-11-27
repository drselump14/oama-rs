//! OAuth2 flows. Based on:
//! https://developers.google.com/identity/protocols/oauth2/native-app
//! https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow
//! RFC 8628 (device authorization grant)

use anyhow::{anyhow, bail, Context, Result};
use chrono::{NaiveDateTime, TimeDelta, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};
use tiny_http::{Header, Response, Server};

use crate::config::{Encryption, Environment, HttpMethod, ParamsMode, ServiceApi};
use crate::http::{self, Params};
use crate::{log, pkce, secrets};

const TS_FMT: &str = "%Y-%m-%d %H:%M";
/// Renew this many seconds before the server-side expiry.
const EXPIRY_MARGIN: i64 = 300;

// ---------- records ----------

/// Stored credential record. JSON layout identical to the Haskell oama's.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthRecord {
    #[serde(default, with = "haskell_email")]
    pub email: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    pub access_token: String,
    pub token_type: String,
    #[serde(default)]
    pub exp_date: Option<String>,
    #[serde(default, deserialize_with = "num_or_str")]
    pub expires_in: f64,
}

/// Haskell oama encodes the email newtype as `{"unEmailAddress": "..."}`.
/// Accept that or a plain string; always write the Haskell form.
mod haskell_email {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    struct Wrapped {
        #[serde(rename = "unEmailAddress")]
        un: String,
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Either {
        Plain(String),
        Wrapped(Wrapped),
    }

    pub fn serialize<S: Serializer>(v: &Option<String>, s: S) -> Result<S::Ok, S::Error> {
        v.as_ref().map(|e| Wrapped { un: e.clone() }).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
        Ok(Option::<Either>::deserialize(d)?.map(|e| match e {
            Either::Plain(s) => s,
            Either::Wrapped(w) => w.un,
        }))
    }
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default = "bearer")]
    token_type: String,
    #[serde(default, deserialize_with = "opt_num_or_str")]
    expires_in: Option<f64>,
    refresh_token: Option<String>,
    scope: Option<String>,
}

fn bearer() -> String {
    "Bearer".into()
}

#[derive(Debug, Deserialize)]
struct ErrorResponse {
    error: String,
    error_description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DeviceAuthResponse {
    device_code: String,
    user_code: String,
    #[serde(alias = "verification_url")]
    verification_uri: String,
    #[serde(default, deserialize_with = "opt_num_or_str")]
    expires_in: Option<f64>,
    #[serde(default, deserialize_with = "opt_num_or_str")]
    interval: Option<f64>,
}

fn opt_num_or_str<'de, D: Deserializer<'de>>(d: D) -> Result<Option<f64>, D::Error> {
    use serde::de::Error;
    match serde_json::Value::deserialize(d)? {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::Number(n) => Ok(n.as_f64()),
        serde_json::Value::String(s) => s.trim().parse().map(Some).map_err(D::Error::custom),
        v => Err(D::Error::custom(format!("expected number, got {v}"))),
    }
}

fn num_or_str<'de, D: Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
    Ok(opt_num_or_str(d)?.unwrap_or(0.0))
}

// ---------- errors ----------

#[derive(Debug)]
pub enum AuthError {
    Pending,
    SlowDown,
    OAuth { code: String, desc: Option<String> },
    Other(anyhow::Error),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::Pending => write!(f, "authorization_pending"),
            AuthError::SlowDown => write!(f, "slow_down"),
            AuthError::OAuth { code, desc } => {
                write!(f, "{code}")?;
                if let Some(d) = desc {
                    write!(f, ": {d}")?;
                }
                Ok(())
            }
            AuthError::Other(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for AuthError {}

fn fetch_token(method: HttpMethod, mode: ParamsMode, url: &str, params: &Params) -> Result<TokenResponse, AuthError> {
    let body = http::send(method, mode, url, params).map_err(AuthError::Other)?;
    if let Ok(t) = serde_json::from_str::<TokenResponse>(&body) {
        return Ok(t);
    }
    match serde_json::from_str::<ErrorResponse>(&body) {
        Ok(e) => Err(match e.error.as_str() {
            "authorization_pending" => AuthError::Pending,
            "slow_down" => AuthError::SlowDown,
            _ => AuthError::OAuth { code: e.error, desc: e.error_description },
        }),
        Err(_) => Err(AuthError::Other(anyhow!("unexpected token endpoint response: {}", body.trim()))),
    }
}

// ---------- time ----------

fn exp_date_for(expires_in: f64) -> String {
    let t = Utc::now() + TimeDelta::seconds(expires_in as i64 - EXPIRY_MARGIN);
    format!("{} UTC", t.format(TS_FMT))
}

/// Unparseable or missing dates count as expired (Haskell crashed here).
fn is_expired(exp_date: Option<&str>) -> bool {
    let Some(s) = exp_date else { return true };
    let s = s.trim();
    let s = s.get(..16).unwrap_or(s);
    match NaiveDateTime::parse_from_str(s, TS_FMT) {
        Ok(t) => Utc::now().naive_utc() > t,
        Err(_) => true,
    }
}

// ---------- storage ----------

/// Per-email exclusive lock so concurrent `oama access` calls don't both refresh
/// (and lose a rotated refresh token).
struct Lock(#[allow(dead_code)] File);

fn lock(env: &Environment, email: &str) -> Result<Lock> {
    let p = env.state_dir.join(format!(".{email}.lock"));
    let f = File::options().create(true).truncate(false).write(true).open(&p)?;
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        bail!("can't lock {}: {}", p.display(), std::io::Error::last_os_error());
    }
    Ok(Lock(f))
}

fn not_authorized(email: &str) -> anyhow::Error {
    anyhow!(
        "Can't find authorization record for {email}\n\
         You must run `oama authorize <service> {email}` before using other operations."
    )
}

fn get_auth_record(env: &Environment, email: &str) -> Result<AuthRecord> {
    let json = match &env.config.encryption {
        Encryption::KEYRING => secrets::keyring_lookup(email)?.ok_or_else(|| not_authorized(email))?,
        Encryption::GPG(_) => {
            let f = env.gpg_file(email);
            if !f.exists() {
                return Err(not_authorized(email));
            }
            secrets::gpg_decrypt(&f)?
        }
    };
    serde_json::from_str(json.trim()).context("can't decode stored authorization record")
}

fn put_auth_record(env: &Environment, email: &str, rec: &AuthRecord) -> Result<()> {
    let json = serde_json::to_string(rec)?;
    match &env.config.encryption {
        Encryption::KEYRING => secrets::keyring_store(email, &json),
        Encryption::GPG(key) => secrets::gpg_encrypt(&env.gpg_file(email), &json, key),
    }
}

fn storage_note(env: &Environment, email: &str) -> String {
    match env.config.encryption {
        Encryption::KEYRING => "stored in the keyring of your password manager".into(),
        Encryption::GPG(_) => format!("saved in {} encrypted", env.gpg_file(email).display()),
    }
}

// ---------- access / renew / show ----------

fn renew(env: &Environment, rec: &mut AuthRecord) -> Result<String, AuthError> {
    let serv = rec.service.clone().ok_or_else(|| AuthError::Other(anyhow!("record has no service")))?;
    let rt = rec.refresh_token.clone().ok_or_else(|| AuthError::Other(anyhow!("record has no refresh_token")))?;
    let api = env.service(&serv).map_err(AuthError::Other)?;
    let params: Params = vec![
        ("client_id", api.client_id.clone()),
        ("client_secret", api.client_secret.clone()),
        ("grant_type", Some("refresh_token".into())),
        ("refresh_token", Some(rt)),
    ];
    let url = api.token_endpoint().map_err(AuthError::Other)?;
    let t = fetch_token(api.token_method(), api.token_mode(), url, &params)?;
    let expires_in = t.expires_in.unwrap_or(3600.0);
    let exp = exp_date_for(expires_in);
    rec.access_token = t.access_token;
    rec.token_type = t.token_type;
    rec.expires_in = expires_in;
    rec.exp_date = Some(exp.clone());
    // keep the old values unless the server sends new ones (rotation)
    if t.refresh_token.is_some() {
        rec.refresh_token = t.refresh_token;
    }
    if t.scope.is_some() {
        rec.scope = t.scope;
    }
    Ok(exp)
}

fn renew_err(email: &str, e: AuthError) -> anyhow::Error {
    match &e {
        AuthError::OAuth { code, .. } if code == "invalid_grant" => anyhow!(
            "{e}\nThe refresh token for {email} is no longer valid; run `oama authorize <service> {email}`."
        ),
        _ => anyhow!(e),
    }
}

fn get_valid_record(env: &Environment, email: &str, force: bool) -> Result<(AuthRecord, Option<String>)> {
    let _l = lock(env, email)?;
    let mut rec = get_auth_record(env, email)?;
    if !force && !is_expired(rec.exp_date.as_deref()) {
        return Ok((rec, None));
    }
    let exp = renew(env, &mut rec).map_err(|e| renew_err(email, e))?;
    put_auth_record(env, email, &rec)?;
    log::notice(&format!("new access token for {email} - expires at {exp}"));
    Ok((rec, Some(exp)))
}

pub fn get_email_auth(env: &Environment, email: &str) -> Result<()> {
    let (rec, _) = get_valid_record(env, email, false)?;
    println!("{}", rec.access_token);
    Ok(())
}

pub fn force_renew(env: &Environment, email: &str) -> Result<()> {
    let (_, exp) = get_valid_record(env, email, true)?;
    println!("Obtained new access token for {email} - expires at {}.", exp.unwrap_or_default());
    Ok(())
}

pub fn show_creds(env: &Environment, email: &str) -> Result<()> {
    let (r, _) = get_valid_record(env, email, false)?;
    let or = |v: &Option<String>, d: &str| v.clone().unwrap_or_else(|| d.to_string());
    println!("email: {}", r.email.as_deref().unwrap_or(email));
    println!("service: {}", or(&r.service, "error - missing service"));
    println!("scope: {}", or(&r.scope, "warning -- missing scope"));
    println!("refresh_token: {}", or(&r.refresh_token, "error - missing refresh_token"));
    println!("access_token: {}", r.access_token);
    println!("token_type: {}", r.token_type);
    println!("exp_date: {}", or(&r.exp_date, "error - missing exp_date"));
    Ok(())
}

// ---------- authorize ----------

fn store_new_record(env: &Environment, serv: &str, email: &str, t: TokenResponse) -> Result<()> {
    if t.refresh_token.is_none() {
        eprintln!("WARNING -- no refresh_token received; automatic renewal won't work.");
    }
    let expires_in = t.expires_in.unwrap_or(3600.0);
    let rec = AuthRecord {
        email: Some(email.to_string()),
        service: Some(serv.to_string()),
        scope: t.scope,
        refresh_token: t.refresh_token,
        access_token: t.access_token,
        token_type: t.token_type,
        exp_date: Some(exp_date_for(expires_in)),
        expires_in,
    };
    {
        let _l = lock(env, email)?;
        put_auth_record(env, email, &rec)?;
    }
    println!("Received refresh and access tokens ...");
    println!("They have been {} ...", storage_note(env, email));
    log::notice(&format!("authorized {email} for {serv}"));
    Ok(())
}

fn open_browser(url: &str) {
    let opener = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
    match std::process::Command::new(opener).arg(url).status() {
        Ok(s) if s.success() => {}
        Ok(s) => eprintln!("Could not auto-open browser ({opener} exited {s}); visit the URL above manually."),
        Err(e) => eprintln!("Could not auto-open browser ({e}); visit the URL above manually."),
    }
}

pub fn authorize_email(
    env: &Environment,
    serv: &str,
    email: &str,
    no_hint: bool,
    device: bool,
    open: bool,
) -> Result<()> {
    let api = env.service(serv)?;
    if device {
        device_flow(env, serv, &api, email, open)?;
    } else {
        auth_code_flow(env, serv, &api, email, no_hint, open)?;
    }
    println!("... done.");
    Ok(())
}

fn device_flow(env: &Environment, serv: &str, api: &ServiceApi, email: &str, open: bool) -> Result<()> {
    let params: Params = vec![
        ("client_id", api.client_id.clone()),
        ("scope", api.auth_scope.clone()),
        ("tenant", api.tenant.clone()),
    ];
    let body = http::send(HttpMethod::POST, ParamsMode::RequestBodyForm, api.auth_endpoint()?, &params)?;
    let da: DeviceAuthResponse = match serde_json::from_str(&body) {
        Ok(d) => d,
        Err(_) => match serde_json::from_str::<ErrorResponse>(&body) {
            Ok(e) => bail!("{}", AuthError::OAuth { code: e.error, desc: e.error_description }),
            Err(_) => bail!("unexpected device authorization response: {}", body.trim()),
        },
    };

    println!("Visit:\n{}\n\nand enter the code:\n{}", da.verification_uri, da.user_code);
    if open {
        open_browser(&da.verification_uri);
    }

    let params: Params = vec![
        ("tenant", api.tenant.clone()),
        ("grant_type", Some("urn:ietf:params:oauth:grant-type:device_code".into())),
        ("client_id", api.client_id.clone()),
        ("client_secret", api.client_secret.clone()),
        ("device_code", Some(da.device_code.clone())),
    ];
    let mut interval = da.interval.unwrap_or(5.0).max(1.0) as u64;
    let deadline = Instant::now() + Duration::from_secs(da.expires_in.unwrap_or(900.0) as u64);
    let url = api.token_endpoint()?;
    loop {
        std::thread::sleep(Duration::from_secs(interval));
        if Instant::now() > deadline {
            bail!("device code expired before authorization completed");
        }
        match fetch_token(api.token_method(), api.token_mode(), url, &params) {
            Ok(t) => return store_new_record(env, serv, email, t),
            Err(AuthError::Pending) => {}
            Err(AuthError::SlowDown) => interval += 5,
            Err(e) => bail!(e),
        }
    }
}

enum Page {
    Redirect(String),
    Content(String),
}

fn html(s: impl Into<String>) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_string(s.into())
        .with_header(Header::from_bytes("Content-Type", "text/html; charset=utf-8").unwrap())
}

fn redirect(url: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_string("")
        .with_status_code(302)
        .with_header(Header::from_bytes("Location", url.as_bytes()).unwrap())
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn auth_code_flow(
    env: &Environment,
    serv: &str,
    api: &ServiceApi,
    email: &str,
    no_hint: bool,
    open: bool,
) -> Result<()> {
    // Bind first and keep the socket: no free-port race, and the server is
    // listening before the URL is printed / the browser is opened.
    let (server, redirect_uri, host, port) = match &api.redirect_uri {
        Some(r) => {
            let u = url::Url::parse(r).with_context(|| format!("invalid redirect_uri: {r}"))?;
            let host = u.host_str().ok_or_else(|| anyhow!("redirect_uri has no host: {r}"))?.to_string();
            let port = u.port_or_known_default().ok_or_else(|| anyhow!("redirect_uri has no port: {r}"))?;
            let bind_host = if host == "localhost" { "127.0.0.1" } else { host.trim_matches(['[', ']']) };
            let server = Server::http((bind_host, port)).map_err(|e| anyhow!("can't listen on {host}:{port}: {e}"))?;
            (server, r.clone(), host, port)
        }
        None => {
            let server = Server::http("127.0.0.1:0").map_err(|e| anyhow!("can't open local port: {e}"))?;
            let port = server.server_addr().to_ip().map(|a| a.port()).ok_or_else(|| anyhow!("no local port"))?;
            (server, format!("http://localhost:{port}"), "localhost".to_string(), port)
        }
    };
    let callback_path = url::Url::parse(&redirect_uri)?.path().to_string();

    let pkce = pkce::generate();
    let state = pkce::generate().code_challenge;
    let hint = if no_hint { "dummy-email-address" } else { email };
    let params: Params = vec![
        ("client_id", api.client_id.clone()),
        ("response_type", Some("code".into())),
        ("scope", api.auth_scope.clone()),
        ("login_hint", Some(hint.into())),
        ("redirect_uri", Some(redirect_uri.clone())),
        ("access_type", api.access_type.clone()),
        ("code_challenge", Some(pkce.code_challenge.clone())),
        ("code_challenge_method", Some(pkce.code_challenge_method.into())),
        ("state", Some(state.clone())),
        ("prompt", api.prompt.clone()),
    ];
    let endpoint = api.auth_endpoint()?;
    let method = api.auth_http_method.unwrap_or(HttpMethod::POST);
    let mode = api.auth_params_mode.unwrap_or(ParamsMode::QueryString);
    // A browser can only follow a GET, so query-string params are a plain redirect.
    let page = if method == HttpMethod::GET || mode == ParamsMode::QueryString {
        Page::Redirect(http::url_with_query(endpoint, &params)?)
    } else {
        Page::Content(http::send(method, mode, endpoint, &params)?)
    };

    let start_url = format!("http://{host}:{port}/start");
    println!("Authorization to grant OAuth2 access to {email} started ... ");
    println!("Visit {start_url} in your browser ...");
    if open {
        open_browser(&start_url);
    }

    for req in server.incoming_requests() {
        let u = match url::Url::parse(&format!("http://localhost{}", req.url())) {
            Ok(u) => u,
            Err(_) => {
                let _ = req.respond(html("bad request").with_status_code(400));
                continue;
            }
        };
        let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
        let path = u.path();

        if path == "/start" {
            let _ = match &page {
                Page::Redirect(url) => req.respond(redirect(url)),
                Page::Content(body) => req.respond(html(body.clone())),
            };
        } else if path == "/cas/login" && q.contains_key("service") {
            let _ = req.respond(redirect(&q["service"]));
        } else if path == callback_path && (q.contains_key("code") || q.contains_key("error")) {
            if let Some(err) = q.get("error") {
                let desc = q.get("error_description").cloned();
                let e = AuthError::OAuth { code: err.clone(), desc };
                let _ = req.respond(html(format!("<h4>Authorization failed</h4><p>{}</p>", esc(&e.to_string()))));
                bail!("authorization failed: {e}");
            }
            if q.get("state") != Some(&state) {
                let _ = req.respond(html("<h4>Authorization failed: state mismatch</h4>").with_status_code(400));
                bail!("states don't match");
            }
            let tparams: Params = vec![
                ("client_id", api.client_id.clone()),
                ("client_secret", api.client_secret.clone()),
                ("code", q.get("code").cloned()),
                ("code_verifier", Some(pkce.code_verifier.clone())),
                ("grant_type", Some("authorization_code".into())),
                ("tenant", api.tenant.clone()),
                ("redirect_uri", Some(redirect_uri.clone())),
            ];
            let res = fetch_token(api.token_method(), api.token_mode(), api.token_endpoint()?, &tparams)
                .map_err(|e| anyhow!("token exchange failed: {e}"))
                .and_then(|t| store_new_record(env, serv, email, t));
            match res {
                Ok(()) => {
                    let _ = req.respond(html(format!(
                        "<h4>Received new refresh and access tokens for {}</h4><p>They have been {}.</p>",
                        esc(email),
                        esc(&storage_note(env, email))
                    )));
                    return Ok(());
                }
                Err(e) => {
                    let _ = req.respond(html(format!("<h4>Authorization failed</h4><pre>{}</pre>", esc(&format!("{e:#}")))));
                    return Err(e);
                }
            }
        } else if path == "/favicon.ico" {
            let _ = req.respond(html("missing favicon.ico").with_status_code(404));
        } else {
            eprintln!("localWebServer - invalid request: {} {}", req.method(), req.url());
            let msg = format!("<h3>localWebServer - invalid request</h3><pre>{} {}</pre>", req.method(), esc(req.url()));
            let _ = req.respond(html(msg).with_status_code(404));
        }
    }
    bail!("local web server stopped unexpectedly")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_haskell_record() {
        let j = r#"{"access_token":"ya29","email":{"unEmailAddress":"a@b.c"},"exp_date":"2025-11-21 11:47 UTC","expires_in":3599,"refresh_token":"1//x","scope":"https://mail.google.com/","service":"google","token_type":"Bearer"}"#;
        let r: AuthRecord = serde_json::from_str(j).unwrap();
        assert_eq!(r.expires_in, 3599.0);
        assert!(is_expired(r.exp_date.as_deref()));
        assert_eq!(r.email.as_deref(), Some("a@b.c"));
        let back = serde_json::to_string(&r).unwrap();
        assert!(back.contains(r#""email":{"unEmailAddress":"a@b.c"}"#), "{back}");
        let r2: AuthRecord = serde_json::from_str(&back).unwrap();
        assert_eq!(r2.email, r.email);
        let plain: AuthRecord = serde_json::from_str(r#"{"access_token":"a","token_type":"b","email":"p@q.r"}"#).unwrap();
        assert_eq!(plain.email.as_deref(), Some("p@q.r"));
    }

    #[test]
    fn decodes_nulls() {
        let j = r#"{"access_token":"a","email":null,"exp_date":null,"expires_in":3599.5,"refresh_token":null,"scope":null,"service":null,"token_type":"Bearer"}"#;
        let r: AuthRecord = serde_json::from_str(j).unwrap();
        assert!(r.email.is_none());
    }

    #[test]
    fn expiry() {
        assert!(!is_expired(Some(&exp_date_for(3600.0))));
        assert!(is_expired(Some(&exp_date_for(0.0))));
        assert!(is_expired(Some("garbage")));
        assert!(is_expired(None));
    }

    #[test]
    fn token_response_variants() {
        let t: TokenResponse = serde_json::from_str(r#"{"access_token":"x","expires_in":"3600"}"#).unwrap();
        assert_eq!(t.expires_in, Some(3600.0));
        assert_eq!(t.token_type, "Bearer");
        assert!(serde_json::from_str::<TokenResponse>(r#"{"error":"invalid_grant"}"#).is_err());
    }
}
