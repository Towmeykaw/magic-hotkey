//! Get a site's current login token (a JWT) without opening DevTools.
//!
//! The token comes from the first of these that works:
//! 1. A cookie that holds a JWT that is still valid, in any installed browser.
//! 2. A Cognito (AWS Amplify) refresh-token cookie, exchanged with Cognito for a
//!    fresh token.
//! 3. A refresh token saved earlier with `remember`, kept in the keychain.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rookie::enums::Cookie;
use serde::{Deserialize, Serialize};

use crate::secrets;

/// A token must stay valid at least this long to be returned as is.
const MIN_VALIDITY_SECS: u64 = 60;

const COGNITO_PREFIX: &str = "CognitoIdentityServiceProvider.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The Cognito ID token, which most Amplify apps send as the Bearer token.
    Id,
    /// The Cognito access token.
    Access,
}

pub struct Token {
    pub value: String,
    /// Where the token came from, e.g. "Chrome cookie" or "refreshed via Cognito".
    pub source: String,
}

/// What `remember` stores in the keychain under `secret_name(host)`.
#[derive(Serialize, Deserialize)]
struct SavedRefresh {
    client_id: String,
    region: String,
    refresh_token: String,
}

type BrowserFn = fn(Option<Vec<String>>) -> rookie::Result<Vec<Cookie>>;

/// Browsers searched only when named: reading Safari's cookies needs Full Disk Access,
/// and trying it anyway makes macOS show a privacy prompt.
const OPT_IN_BROWSERS: &[&str] = &["safari"];

/// All supported browsers, most common first.
fn browsers() -> Vec<(&'static str, BrowserFn)> {
    #[allow(unused_mut)]
    let mut list: Vec<(&'static str, BrowserFn)> = vec![
        ("chrome", rookie::chrome),
        ("arc", rookie::arc),
        ("brave", rookie::brave),
        ("edge", rookie::edge),
        ("vivaldi", rookie::vivaldi),
        ("chromium", rookie::chromium),
        ("opera", rookie::opera),
        ("firefox", rookie::firefox),
        ("zen", rookie::zen),
        ("librewolf", rookie::librewolf),
    ];
    #[cfg(target_os = "macos")]
    list.push(("safari", rookie::safari));
    list
}

pub fn browser_names() -> Vec<&'static str> {
    browsers().into_iter().map(|(name, _)| name).collect()
}

/// The keychain secret name that `remember` uses for a host.
pub fn secret_name(host: &str) -> String {
    format!("token:{}", host)
}

/// Accepts `app.example.com`, `https://app.example.com/path` or `app.example.com:8080`
/// and returns the lowercase host name.
pub fn normalize_host(input: &str) -> Result<String, String> {
    let s = input.trim();
    let s = s.split_once("://").map(|(_, rest)| rest).unwrap_or(s);
    let s = s.split(['/', '?', '#']).next().unwrap_or("");
    let s = s.rsplit_once('@').map(|(_, h)| h).unwrap_or(s);
    let s = s.split(':').next().unwrap_or("").trim_end_matches('.').to_ascii_lowercase();
    // The host also goes into a SQL LIKE inside rookie, so allow only host name characters.
    let valid = !s.is_empty()
        && s.contains('.')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && !s.starts_with('.')
        && !s.contains("..");
    if valid {
        Ok(s)
    } else {
        Err(format!("'{}' is not a host name (try e.g. app.example.com)", input.trim()))
    }
}

/// Whether a cookie set for `cookie_domain` is sent to `host`.
fn cookie_applies(cookie_domain: &str, host: &str) -> bool {
    let d = cookie_domain.trim_start_matches('.').to_ascii_lowercase();
    !d.is_empty() && (host == d || host.ends_with(&format!(".{}", d)))
}

/// Whether a browser's read error means the OS refused access, rather than e.g. the
/// browser not being installed.
fn is_permission_error(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    ["operation not permitted", "authorization denied", "unable to open database file", "full disk access", "permission denied"]
        .iter()
        .any(|p| m.contains(p))
}

fn permission_hint() -> &'static str {
    if cfg!(target_os = "macos") {
        "macOS blocked reading its cookies. Give Magic Hotkey (or, for mh, your terminal app) Full Disk Access in System Settings → Privacy & Security, then restart it"
    } else {
        "the system blocked reading its cookies"
    }
}

/// A browser that couldn't be read, and why.
struct ReadError {
    browser: &'static str,
    message: String,
}

impl ReadError {
    fn is_permission(&self) -> bool {
        is_permission_error(&self.message)
    }

    fn describe(&self) -> String {
        if self.is_permission() {
            format!("{}: {} ({})", browser_label(self.browser), permission_hint(), self.message.lines().next().unwrap_or(""))
        } else {
            format!("{}: {}", browser_label(self.browser), self.message)
        }
    }
}

/// Returns the cookies that `host` gets, plus the browsers that couldn't be read.
/// Browsers that aren't installed fail too, so callers report those only when one was named.
fn read_cookies(host: &str, browser: Option<&str>) -> Result<(Vec<(&'static str, Cookie)>, Vec<ReadError>), String> {
    let all = browsers();
    let selected: Vec<_> = match browser {
        None => all.into_iter().filter(|(name, _)| !OPT_IN_BROWSERS.contains(name)).collect(),
        Some(b) => {
            let b = b.to_ascii_lowercase();
            let found: Vec<_> = all.into_iter().filter(|(name, _)| *name == b).collect();
            if found.is_empty() {
                return Err(format!("unknown browser '{}' (known: {})", b, browser_names().join(", ")));
            }
            found
        }
    };

    // rookie matches domains with a substring LIKE, so filter exactly afterwards.
    // The query uses the registrable part too, so cookies set on a parent domain are found.
    let mut queries = vec![host.to_string()];
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() > 2 {
        queries.push(labels[labels.len() - 2..].join("."));
    }

    let mut out = Vec::new();
    let mut errors = Vec::new();
    for (name, load) in selected {
        match load(Some(queries.clone())) {
            Ok(cookies) => out.extend(
                cookies
                    .into_iter()
                    .filter(|c| cookie_applies(&c.domain, host))
                    .map(|c| (name, c)),
            ),
            Err(e) => errors.push(ReadError { browser: name, message: e.to_string() }),
        }
    }
    Ok((out, errors))
}

fn jwt_payload(token: &str) -> Option<serde_json::Value> {
    let mut parts = token.split('.');
    let (_, payload, _) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// The JWT's `exp`, or None when the value isn't a JWT with an expiry.
fn jwt_exp(token: &str) -> Option<u64> {
    jwt_payload(token)?.get("exp")?.as_u64()
}

/// The region from a Cognito token's issuer, e.g.
/// `https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_abc` → `eu-west-1`.
fn cognito_region(token: &str) -> Option<String> {
    let payload = jwt_payload(token)?;
    let iss = payload.get("iss")?.as_str()?;
    let region = iss
        .strip_prefix("https://cognito-idp.")?
        .split_once(".amazonaws.com/")?
        .0;
    valid_region(region).then(|| region.to_string())
}

fn valid_region(region: &str) -> bool {
    let parts: Vec<&str> = region.split('-').collect();
    parts.len() >= 3
        && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()))
}

fn browser_label(name: &str) -> String {
    let mut c = name.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// One signed-in Cognito user in one browser.
struct CognitoSession {
    browser: &'static str,
    client_id: String,
    id_token: Option<String>,
    access_token: Option<String>,
    refresh_token: Option<String>,
}

impl CognitoSession {
    fn token(&self, kind: Kind) -> Option<&String> {
        match kind {
            Kind::Id => self.id_token.as_ref(),
            Kind::Access => self.access_token.as_ref(),
        }
    }

    fn region(&self) -> Option<String> {
        self.id_token
            .as_deref()
            .and_then(cognito_region)
            .or_else(|| self.access_token.as_deref().and_then(cognito_region))
    }
}

/// Groups `CognitoIdentityServiceProvider.<clientId>.<user>.<field>` cookies by browser and user.
fn cognito_sessions(cookies: &[(&'static str, Cookie)]) -> Vec<CognitoSession> {
    let mut sessions: Vec<(String, CognitoSession)> = Vec::new();
    for (browser, c) in cookies {
        let Some(rest) = c.name.strip_prefix(COGNITO_PREFIX) else { continue };
        let Some((client_id, rest)) = rest.split_once('.') else { continue };
        let Some((user, field)) = rest.rsplit_once('.') else { continue };
        let key = format!("{}|{}|{}", browser, client_id, user);
        let idx = match sessions.iter().position(|(k, _)| *k == key) {
            Some(i) => i,
            None => {
                sessions.push((
                    key,
                    CognitoSession {
                        browser,
                        client_id: client_id.to_string(),
                        id_token: None,
                        access_token: None,
                        refresh_token: None,
                    },
                ));
                sessions.len() - 1
            }
        };
        let s = &mut sessions[idx].1;
        let value = Some(c.value.clone());
        match field {
            "idToken" => s.id_token = value,
            "accessToken" => s.access_token = value,
            "refreshToken" => s.refresh_token = value,
            _ => {}
        }
    }
    sessions.into_iter().map(|(_, s)| s).collect()
}

struct Refreshed {
    id_token: String,
    access_token: String,
    /// Set only when the pool rotates refresh tokens.
    refresh_token: Option<String>,
}

impl Refreshed {
    fn token(self, kind: Kind) -> String {
        match kind {
            Kind::Id => self.id_token,
            Kind::Access => self.access_token,
        }
    }
}

/// Exchanges a refresh token for new tokens. Works for app clients without a client secret,
/// which is how Amplify browser apps are set up.
fn cognito_refresh(region: &str, client_id: &str, refresh_token: &str) -> Result<Refreshed, String> {
    if !valid_region(region) {
        return Err(format!("'{}' is not an AWS region", region));
    }
    let body = serde_json::json!({
        "AuthFlow": "REFRESH_TOKEN_AUTH",
        "ClientId": client_id,
        "AuthParameters": { "REFRESH_TOKEN": refresh_token },
    });
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(std::time::Duration::from_secs(15)))
        .build()
        .into();
    let mut resp = agent
        .post(&format!("https://cognito-idp.{}.amazonaws.com/", region))
        .header("Content-Type", "application/x-amz-json-1.1")
        .header("X-Amz-Target", "AWSCognitoIdentityProviderService.InitiateAuth")
        .send(body.to_string())
        .map_err(|e| format!("could not reach Cognito: {}", e))?;
    let status = resp.status();
    let text = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("could not read Cognito's response: {}", e))?;
    let json: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    if !status.is_success() {
        let kind = json["__type"].as_str().unwrap_or("error");
        let msg = json["message"].as_str().unwrap_or("");
        return Err(format!("Cognito refused the refresh ({} {}): {}", status.as_u16(), kind, msg));
    }
    let result = &json["AuthenticationResult"];
    let field = |name: &str| {
        result[name]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("Cognito's response has no {}", name))
    };
    Ok(Refreshed {
        id_token: field("IdToken")?,
        access_token: field("AccessToken")?,
        refresh_token: result["RefreshToken"].as_str().map(str::to_string),
    })
}

fn is_fresh(token: &str, now: u64) -> bool {
    jwt_exp(token).is_some_and(|exp| exp > now + MIN_VALIDITY_SECS)
}

/// Returns a valid token for `host`. `browser` limits the search to one browser.
/// `fresh` skips token cookies and always gets a new token from Cognito.
pub fn get(host: &str, browser: Option<&str>, kind: Kind, fresh: bool) -> Result<Token, String> {
    let host = normalize_host(host)?;
    let now = secrets::now();
    let (cookies, read_errors) = read_cookies(&host, browser)?;
    let sessions = cognito_sessions(&cookies);
    // A named browser's errors always matter; otherwise only permission errors do,
    // since every browser that isn't installed fails too.
    let blocked = read_errors.iter().any(ReadError::is_permission);
    let mut problems: Vec<String> = read_errors
        .iter()
        .filter(|e| browser.is_some() || e.is_permission())
        .map(ReadError::describe)
        .collect();

    // 1. A Cognito token cookie that is still valid, the one that lasts longest.
    if let Some((s, t)) = sessions
        .iter()
        .filter_map(|s| s.token(kind).map(|t| (s, t)))
        .filter(|(_, t)| !fresh && is_fresh(t, now))
        .max_by_key(|(_, t)| jwt_exp(t))
    {
        return Ok(Token { value: t.clone(), source: format!("{} cookie", browser_label(s.browser)) });
    }

    // 2. On sites without Cognito: any cookie that holds a valid JWT.
    if sessions.is_empty() && !fresh {
        if let Some((b, c)) = cookies
            .iter()
            .filter(|(_, c)| is_fresh(&c.value, now))
            .max_by_key(|(_, c)| jwt_exp(&c.value))
        {
            return Ok(Token {
                value: c.value.clone(),
                source: format!("{} cookie '{}'", browser_label(b), c.name),
            });
        }
    }

    // 3. Refresh a browser's Cognito session.
    for s in sessions.iter().filter(|s| s.refresh_token.is_some()) {
        let Some(region) = s.region() else {
            problems.push(format!("{}: no token cookie to read the Cognito region from", browser_label(s.browser)));
            continue;
        };
        match cognito_refresh(&region, &s.client_id, s.refresh_token.as_deref().unwrap_or_default()) {
            Ok(r) => {
                return Ok(Token {
                    value: r.token(kind),
                    source: format!("refreshed via Cognito with the {} session", browser_label(s.browser)),
                })
            }
            Err(e) => problems.push(format!("{}: {}", browser_label(s.browser), e)),
        }
    }

    // 4. A refresh token saved with `remember`.
    let name = secret_name(&host);
    if let Ok(raw) = secrets::get(&name) {
        let saved: SavedRefresh = serde_json::from_str(&raw)
            .map_err(|_| format!("the keychain secret '{}' isn't a saved refresh token; delete it and run remember again", name))?;
        match cognito_refresh(&saved.region, &saved.client_id, &saved.refresh_token) {
            Ok(r) => {
                if let Some(rotated) = r.refresh_token.clone() {
                    let updated = SavedRefresh { refresh_token: rotated, ..saved };
                    if let Ok(json) = serde_json::to_string(&updated) {
                        secrets::set(&name, &json).ok();
                    }
                }
                return Ok(Token { value: r.token(kind), source: "refreshed via Cognito with the saved refresh token".into() });
            }
            Err(e) => problems.push(format!("saved refresh token: {}", e)),
        }
    }

    let mut msg = if fresh && sessions.is_empty() && secrets::get(&name).is_err() {
        format!("--fresh needs a Cognito session for {} in a browser, or a refresh token saved with --remember", host)
    } else if cookies.is_empty() && blocked {
        format!("could not read the login cookies for {}", host)
    } else if cookies.is_empty() {
        format!("no login cookies for {} in {}; log in there first", host, browser.unwrap_or("any browser"))
    } else {
        format!("found cookies for {} but no valid token", host)
    };
    for p in problems {
        msg.push_str(&format!("\n  {}", p));
    }
    Err(msg)
}

/// Saves the browser's Cognito refresh token in the keychain, so `get` still works
/// after the browser session is gone. Returns the secret name it wrote.
pub fn remember(host: &str, browser: Option<&str>) -> Result<String, String> {
    let host = normalize_host(host)?;
    let (cookies, _) = read_cookies(&host, browser)?;
    let session = cognito_sessions(&cookies)
        .into_iter()
        .filter(|s| s.refresh_token.is_some())
        .find_map(|s| s.region().map(|r| (r, s)))
        .ok_or_else(|| format!("no Cognito refresh token cookie for {}; log in to it in your browser first", host))?;
    let (region, s) = session;
    let saved = SavedRefresh {
        client_id: s.client_id,
        region,
        refresh_token: s.refresh_token.unwrap_or_default(),
    };
    let name = secret_name(&host);
    let json = serde_json::to_string(&saved).map_err(|e| e.to_string())?;
    // Overwrite an earlier save.
    secrets::delete(&name).ok();
    secrets::set(&name, &json)?;
    Ok(name)
}

/// The key of a `token` pipeline step: `host`, or `host browser`.
pub fn parse_step_key(key: &str) -> (String, Option<String>) {
    let mut parts = key.split_whitespace();
    let host = parts.next().unwrap_or("").to_string();
    (host, parts.next().map(str::to_string))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jwt(payload: serde_json::Value) -> String {
        let enc = |v: &serde_json::Value| URL_SAFE_NO_PAD.encode(v.to_string());
        format!("{}.{}.sig", enc(&serde_json::json!({"alg": "RS256"})), enc(&payload))
    }

    fn cookie(name: &str, value: &str, domain: &str) -> Cookie {
        Cookie {
            domain: domain.into(),
            path: "/".into(),
            secure: true,
            expires: None,
            name: name.into(),
            value: value.into(),
            http_only: false,
            same_site: 0,
        }
    }

    #[test]
    fn normalizes_hosts() {
        assert_eq!(normalize_host("app.realforce.com").unwrap(), "app.realforce.com");
        assert_eq!(normalize_host("https://App.Realforce.com/orders?x=1").unwrap(), "app.realforce.com");
        assert_eq!(normalize_host("localhost.test:8080").unwrap(), "localhost.test");
        assert!(normalize_host("x' OR 1=1 --").is_err());
        assert!(normalize_host("").is_err());
        assert!(normalize_host("localhost").is_err());
    }

    #[test]
    fn matches_cookie_domains_exactly() {
        assert!(cookie_applies("app.realforce.com", "app.realforce.com"));
        assert!(cookie_applies(".realforce.com", "app.realforce.com"));
        assert!(!cookie_applies("myapp.realforce.com", "app.realforce.com"));
        assert!(!cookie_applies("app.realforce.com.evil.io", "app.realforce.com"));
        assert!(!cookie_applies("", "app.realforce.com"));
    }

    #[test]
    fn reads_jwt_expiry_and_cognito_region() {
        let t = jwt(serde_json::json!({
            "exp": 1_900_000_000u64,
            "iss": "https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_AbC"
        }));
        assert_eq!(jwt_exp(&t), Some(1_900_000_000));
        assert_eq!(cognito_region(&t).as_deref(), Some("eu-west-1"));
        assert_eq!(jwt_exp("not-a-jwt"), None);
        let evil = jwt(serde_json::json!({"iss": "https://cognito-idp.evil.com/x.amazonaws.com/y"}));
        assert_eq!(cognito_region(&evil), None);
    }

    #[test]
    fn groups_cognito_cookies_by_user() {
        let id = jwt(serde_json::json!({"exp": 1}));
        let cookies = vec![
            ("chrome", cookie("CognitoIdentityServiceProvider.client1.user@x.se.idToken", &id, "app.realforce.com")),
            ("chrome", cookie("CognitoIdentityServiceProvider.client1.user@x.se.refreshToken", "r1", "app.realforce.com")),
            ("chrome", cookie("CognitoIdentityServiceProvider.client1.LastAuthUser", "user@x.se", "app.realforce.com")),
            ("firefox", cookie("CognitoIdentityServiceProvider.client1.user@x.se.refreshToken", "r2", "app.realforce.com")),
        ];
        let sessions = cognito_sessions(&cookies);
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions[0].browser, "chrome");
        assert_eq!(sessions[0].client_id, "client1");
        assert_eq!(sessions[0].id_token.as_deref(), Some(id.as_str()));
        assert_eq!(sessions[0].refresh_token.as_deref(), Some("r1"));
        assert_eq!(sessions[1].refresh_token.as_deref(), Some("r2"));
    }

    #[test]
    fn tells_permission_errors_apart() {
        assert!(is_permission_error("unable to open database file: file:///Users/x/Cookies?mode=ro"));
        assert!(is_permission_error("Failed to open .../Cookies.binarycookies\nMake sure you have full disk access"));
        assert!(is_permission_error("Operation not permitted (os error 1)"));
        assert!(!is_permission_error("Can't find cookies file"));
    }

    #[test]
    fn safari_is_opt_in() {
        assert!(OPT_IN_BROWSERS.contains(&"safari"));
        assert!(OPT_IN_BROWSERS.iter().all(|b| !b.is_empty()));
    }

    #[test]
    fn parses_step_keys() {
        assert_eq!(parse_step_key("app.realforce.com"), ("app.realforce.com".into(), None));
        assert_eq!(parse_step_key(" app.realforce.com  firefox "), ("app.realforce.com".into(), Some("firefox".into())));
    }
}
