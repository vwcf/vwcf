pub mod accounts;
pub mod two_factor;

mod ciphers;
mod events;
mod folders;
mod sends;

pub use ciphers::{CipherData, CipherSyncData, CipherSyncType};
pub use events::{log_event, log_user_event};
pub(crate) use sends::SIZE_525_MB;
pub use sends::SendData;

use std::sync::LazyLock;

use axum::{
    Router,
    extract::{Path, Query},
    routing::{get, post},
};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{EmptyResult, Json, JsonResult, Notify, RateLimitedClientIp, UpdateType, admin::FAKE_ADMIN_UUID},
    auth::{Headers, decode_invite},
    db::{DbConn, models::User},
    util::{FeatureFlagFilter, parse_experimental_client_feature_flags},
};

pub fn routes() -> Router {
    let eq_domains_routes = Router::new()
        .route("/settings/domains", get(get_settings_domains).post(post_settings_domains).put(put_settings_domains));
    let hibp_routes = Router::new().route("/hibp/breach", get(hibp_breach));
    let meta_routes = Router::new()
        .route("/alive", get(alive))
        .route("/now", get(now))
        .route("/version", get(version))
        .route("/config", get(config))
        .route("/webauthn", get(get_api_webauthn))
        .route("/emergency-access/trusted", get(get_emergency_access_empty))
        .route("/emergency-access/granted", get(get_emergency_access_empty))
        .route("/organizations/{org_id}/policies/token", get(get_org_policies_token))
        .route("/organizations/{org_id}/users/{org_user_id}/accept", post(accept_org_invite));

    Router::new()
        .merge(accounts::routes())
        .merge(ciphers::routes())
        .merge(folders::routes())
        .merge(sends::routes())
        .merge(two_factor::routes())
        .merge(eq_domains_routes)
        .merge(hibp_routes)
        .merge(meta_routes)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GlobalDomain {
    r#type: i32,
    domains: Vec<String>,
    excluded: bool,
}

const GLOBAL_DOMAINS: &str = include_str!("../../static/global_domains.json");
static PARSED_GLOBAL_DOMAINS: LazyLock<Vec<GlobalDomain>> =
    LazyLock::new(|| serde_json::from_str(GLOBAL_DOMAINS).expect("Valid global_domains.json"));

#[worker::send]
async fn get_settings_domains(headers: Headers) -> Json<Value> {
    get_eq_domains(&headers, false)
}

fn get_eq_domains(headers: &Headers, no_excluded: bool) -> Json<Value> {
    use serde_json::from_str;

    let user = &headers.user;

    let equivalent_domains: Vec<Vec<String>> = from_str(&user.equivalent_domains).unwrap();
    let excluded_globals: Vec<i32> = from_str(&user.excluded_globals).unwrap();

    let mut globals = PARSED_GLOBAL_DOMAINS.clone();

    for global in &mut globals {
        global.excluded = excluded_globals.contains(&global.r#type);
    }

    if no_excluded {
        globals.retain(|g| !g.excluded);
    }

    Json(json!({
        "equivalentDomains": equivalent_domains,
        "globalEquivalentDomains": globals,
        "object": "domains",
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EquivDomainData {
    excluded_global_equivalent_domains: Option<Vec<i32>>,
    equivalent_domains: Option<Vec<Vec<String>>>,
}

#[worker::send]
async fn post_settings_domains(data: Json<EquivDomainData>, headers: Headers, conn: DbConn, nt: Notify) -> JsonResult {
    use serde_json::to_string;

    let data: EquivDomainData = data.into_inner();

    const MAX_EQUIV_DOMAINS_JSON_BYTES: usize = 512 * 1024;
    const MAX_EXCLUDED_GLOBALS_JSON_BYTES: usize = 64 * 1024;

    let excluded_globals = data.excluded_global_equivalent_domains.unwrap_or_default();
    let equivalent_domains = data.equivalent_domains.unwrap_or_default();

    let excluded_json = to_string(&excluded_globals).unwrap_or_else(|_| "[]".to_owned());
    let equivalent_json = to_string(&equivalent_domains).unwrap_or_else(|_| "[]".to_owned());
    if excluded_json.len() > MAX_EXCLUDED_GLOBALS_JSON_BYTES || equivalent_json.len() > MAX_EQUIV_DOMAINS_JSON_BYTES {
        err!("Equivalent domains payload exceeds maximum allowed size");
    }

    let mut user = headers.user;

    user.excluded_globals = excluded_json;
    user.equivalent_domains = equivalent_json;

    user.update_equivalent_domains(&conn).await?;

    nt.send_user_update(UpdateType::SyncSettings, &user, headers.device.push_uuid.as_ref(), &conn).await;

    Ok(Json(json!({})))
}

#[worker::send]
async fn put_settings_domains(data: Json<EquivDomainData>, headers: Headers, conn: DbConn, nt: Notify) -> JsonResult {
    post_settings_domains(data, headers, conn, nt).await
}

const MAX_HIBP_USERNAME_LEN: usize = 320;
#[cfg(target_arch = "wasm32")]
const HIBP_REQUEST_TIMEOUT_MS: u32 = 10_000;
#[cfg(target_arch = "wasm32")]
const MAX_HIBP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const HIBP_PATH_ENCODE_SET: &percent_encoding::AsciiSet =
    &percent_encoding::NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.');

fn encode_hibp_username(raw: &str) -> crate::api::ApiResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_HIBP_USERNAME_LEN
        || matches!(trimmed, "." | "..")
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        err!("Invalid username");
    }
    Ok(percent_encoding::utf8_percent_encode(trimmed, HIBP_PATH_ENCODE_SET).to_string())
}

fn hibp_manual_check_response(encoded_username: &str) -> Value {
    json!([{
        "name": "HaveIBeenPwned",
        "title": "Manual HIBP Check",
        "domain": "haveibeenpwned.com",
        "breachDate": "2019-08-18T00:00:00Z",
        "addedDate": "2019-08-18T00:00:00Z",
        "description": format!("Go to: <a href=\"https://haveibeenpwned.com/account/{encoded_username}\" target=\"_blank\" rel=\"noreferrer\">https://haveibeenpwned.com/account/{encoded_username}</a> for a manual check.<br/><br/>HaveIBeenPwned API key not set!<br/>Go to <a href=\"https://haveibeenpwned.com/API/Key\" target=\"_blank\" rel=\"noreferrer\">https://haveibeenpwned.com/API/Key</a> to purchase an API key from HaveIBeenPwned.<br/><br/>"),
        "logoPath": "vw_static/hibp.png",
        "pwnCount": 0,
        "dataClasses": [
            "Error - No API key set!"
        ]
    }])
}

#[cfg(any(target_arch = "wasm32", test))]
fn parse_hibp_response(status: u16, body: &[u8]) -> JsonResult {
    match status {
        // Bitwarden Web Vault v2026.10.1 (`HibpApiService.getHibpBreach`) rejects non-2xx statuses
        // as an error (upstream vaultwarden#7331); returning an empty array renders "No breaches found".
        404 => Ok(Json(json!([]))),
        429 => err_code!("HaveIBeenPwned API rate limit exceeded, try again later", 429),
        401 => {
            warn!("HaveIBeenPwned API rejected HIBP_API_KEY (HTTP 401)");
            err!("Invalid HaveIBeenPwned API key")
        }
        200 => {
            let Ok(value) = serde_json::from_slice::<Value>(body) else {
                err!("Invalid response from HaveIBeenPwned API");
            };
            if !value.is_array() {
                err!("Invalid response from HaveIBeenPwned API");
            }
            Ok(Json(value))
        }
        other => {
            warn!("HaveIBeenPwned API returned unexpected HTTP {other}");
            err!("Error querying HaveIBeenPwned API")
        }
    }
}

#[cfg(target_arch = "wasm32")]
async fn fetch_hibp_breaches(encoded_username: &str, api_key: &str) -> JsonResult {
    use worker::{
        AbortSignal, Fetch, Headers as WorkerHeaders, Method, RequestInit, RequestRedirect, send::SendFuture,
    };

    let url = format!(
        "https://haveibeenpwned.com/api/v3/breachedaccount/{encoded_username}?truncateResponse=false&includeUnverified=false"
    );
    let api_key = api_key.to_owned();

    let (status, bytes) = SendFuture::new(async move {
        let headers = WorkerHeaders::new();
        headers.set("hibp-api-key", &api_key)?;
        headers.set("User-Agent", "vwcf")?;
        headers.set("Accept", "application/json")?;

        let mut init = RequestInit::new();
        init.with_method(Method::Get).with_headers(headers).with_redirect(RequestRedirect::Manual);
        let req = worker::Request::new_with_init(&url, &init)?;
        let signal = AbortSignal::from(web_sys::AbortSignal::timeout_with_u32(HIBP_REQUEST_TIMEOUT_MS));
        let mut resp = Fetch::Request(req).send_with_signal(&signal).await?;
        let status = resp.status_code();
        if status != 200 {
            let (_, body) = resp.into_parts();
            if let worker::ResponseBody::Stream(stream) = body {
                drop(wasm_bindgen_futures::JsFuture::from(stream.cancel()).await);
            }
            return Ok::<_, worker::Error>((status, Vec::new()));
        }
        let bytes = crate::util::read_worker_response_bounded(&mut resp, MAX_HIBP_RESPONSE_BYTES).await?;
        Ok((status, bytes))
    })
    .await
    .map_err(|e| {
        warn!("Error querying HaveIBeenPwned API: {e}");
        crate::Error::new_msg("Error querying HaveIBeenPwned API")
    })?;

    parse_hibp_response(status, &bytes)
}

#[cfg(not(target_arch = "wasm32"))]
async fn fetch_hibp_breaches(_encoded_username: &str, _api_key: &str) -> JsonResult {
    err!("Error querying HaveIBeenPwned API")
}

#[worker::send]
async fn hibp_breach(uri: axum::http::Uri, headers: Headers) -> JsonResult {
    crate::ratelimit::check_limit_user_action("hibp", &headers.user.uuid).await?;
    let Some(username) = crate::util::query_param_ci(&uri, "username") else {
        err!("Invalid username");
    };
    let encoded = encode_hibp_username(&username)?;
    if let Some(api_key) = CONFIG.hibp_api_key() {
        fetch_hibp_breaches(&encoded, &api_key).await
    } else {
        Ok(Json(hibp_manual_check_response(&encoded)))
    }
}

// We use DbConn here to let the alive healthcheck also verify the database connection.
#[worker::send]
async fn alive(_conn: DbConn) -> Json<String> {
    now().await
}

#[worker::send]
pub async fn now() -> Json<String> {
    Json(crate::util::format_date(&chrono::Utc::now().naive_utc()))
}

#[worker::send]
async fn version() -> Json<&'static str> {
    Json(crate::VERSION.unwrap_or_default())
}

#[worker::send]
async fn get_api_webauthn(_headers: Headers) -> Json<Value> {
    // Prevent a 404 error, which also causes key-rotation issues
    // It looks like this is used when login with passkeys is enabled, which Vaultwarden does not (yet) support
    // An empty list/data also works fine
    Json(json!({
        "object": "list",
        "data": [],
        "continuationToken": null
    }))
}

#[worker::send]
async fn get_emergency_access_empty(_headers: Headers) -> Json<Value> {
    // Emergency access is not ported yet; return an empty list so password change and key rotation succeed.
    Json(json!({
        "data": [],
        "continuationToken": null,
        "object": "list"
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgPolicyTokenQuery {
    token: String,
    email: Option<String>,
    organization_user_id: Option<String>,
}

/// Compatibility endpoint for Bitwarden Web Vault's `/#/accept-organization/` flow used by admin
/// invitation emails (`FAKE_ADMIN_UUID`). Real organizations are not ported yet.
#[worker::send]
async fn get_org_policies_token(
    _ip: RateLimitedClientIp,
    Path(org_id): Path<String>,
    Query(query): Query<OrgPolicyTokenQuery>,
    conn: DbConn,
) -> JsonResult {
    if org_id != FAKE_ADMIN_UUID {
        err!("Organization doesn't exist");
    }
    if let Some(ref org_user_id) = query.organization_user_id
        && org_user_id != FAKE_ADMIN_UUID
    {
        err!("Invalid invitation");
    }
    let claims = decode_invite(&query.token)?;
    if claims.member_id != FAKE_ADMIN_UUID || claims.org_id != FAKE_ADMIN_UUID {
        err!("Invalid invitation");
    }
    if let Some(ref email) = query.email
        && !claims.email.eq_ignore_ascii_case(email)
    {
        err!("Email does not match invitation");
    }
    let Some(user) = User::find_by_mail(&claims.email, &conn).await else {
        err!("Invitation is no longer valid");
    };
    if user.uuid != claims.sub {
        err!("Invitation is no longer valid");
    }
    Ok(Json(json!({
        "data": [],
        "object": "list",
        "continuationToken": null
    })))
}

#[derive(Deserialize)]
struct AcceptOrgInviteData {
    token: String,
}

/// Compatibility endpoint for Bitwarden Web Vault's post-login acceptance of admin invitation
/// emails (`FAKE_ADMIN_UUID`). Real organizations are not ported yet.
#[worker::send]
async fn accept_org_invite(
    Path((org_id, org_user_id)): Path<(String, String)>,
    headers: Headers,
    data: Json<AcceptOrgInviteData>,
) -> EmptyResult {
    if org_id != FAKE_ADMIN_UUID || org_user_id != FAKE_ADMIN_UUID {
        err!("Organization doesn't exist");
    }
    let claims = decode_invite(&data.token)?;
    if claims.member_id != FAKE_ADMIN_UUID
        || claims.org_id != FAKE_ADMIN_UUID
        || claims.sub != headers.user.uuid
        || !claims.email.eq_ignore_ascii_case(&headers.user.email)
    {
        err!("Invalid invitation");
    }
    Ok(())
}

#[worker::send]
async fn config() -> Json<Value> {
    let domain = CONFIG.domain();
    // Official available feature flags can be found here:
    // Server (v2026.2.1): https://github.com/bitwarden/server/blob/0e42725d0837bd1c0dabd864ff621a579959744b/src/Core/Constants.cs#L135
    // Client (v2026.2.1): https://github.com/bitwarden/clients/blob/f96380c3138291a028bdd2c7a5fee540d5c98ba5/libs/common/src/enums/feature-flag.enum.ts#L12
    // Android (v2026.2.1): https://github.com/bitwarden/android/blob/6902c19c0093fa476bbf74ccaa70c9f14afbb82f/core/src/main/kotlin/com/bitwarden/core/data/manager/model/FlagKey.kt#L31
    // iOS (v2026.2.1): https://github.com/bitwarden/ios/blob/cdd9ba1770ca2ffc098d02d12cc3208e3a830454/BitwardenShared/Core/Platform/Models/Enum/FeatureFlag.swift#L7
    let mut feature_states = parse_experimental_client_feature_flags(
        &CONFIG.experimental_client_feature_flags(),
        &FeatureFlagFilter::ValidOnly,
    );
    feature_states.insert("pm-19148-innovation-archive".to_owned(), true);

    Json(json!({
        // Note: The clients use this version to handle backwards compatibility concerns
        // This means they expect a version that closely matches the Bitwarden server version
        // We should make sure that we keep this updated when we support the new server features
        // Version history:
        // - Individual cipher key encryption: 2024.2.0
        // - Mobile app support for MasterPasswordUnlockData: 2025.8.0
        "version": "2026.6.0",
        "gitHash": option_env!("GIT_REV"),
        "server": {
          "name": "vwcf",
          "url": "https://github.com/vwcf/vwcf"
        },
        "settings": {
            "disableUserRegistration": CONFIG.is_signup_disabled(),
            // When enabled, this setting signals to clients that onboarding interstitials
            // (post-login welcome dialogs, extension install prompts, setup extension redirects, and premium upsell modals) should be suppressed
            "suppressOnboardingInterstitials": CONFIG.client_suppress_onboarding(),
        },
        "environment": {
          "vault": domain,
          "api": format!("{domain}/api"),
          "identity": format!("{domain}/identity"),
          "notifications": format!("{domain}/notifications"),
          "sso": "",
          "cloudRegion": null,
          "fillAssistRules": CONFIG.fill_assist_rules_url(),
        },
        // Bitwarden uses this for the self-hosted servers to indicate the default push technology
        "push": {
          "pushTechnology": 0,
          "vapidPublicKey": null
        },
        "featureStates": feature_states,
        // Not supported right now
        // Used for by clients to learn if the server requires extra work to establish a connection.
        // See: https://github.com/bitwarden/server/pull/6892 | https://github.com/bitwarden/server/commit/52955d1860b4dfb905f67bbe39d9b10bbd61ded0
        "communication": null,
        "object": "config",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_hibp_username_validates_and_percent_encodes() {
        assert_eq!(encode_hibp_username("alice+tag@example.com").unwrap(), "alice%2Btag%40example.com");
        assert_eq!(encode_hibp_username("  user_name-1.test  ").unwrap(), "user_name-1.test");
        assert!(encode_hibp_username("").is_err());
        assert!(encode_hibp_username("   ").is_err());
        assert!(encode_hibp_username(".").is_err());
        assert!(encode_hibp_username("..").is_err());
        assert!(encode_hibp_username("alice\n@example.com").is_err());
        assert!(encode_hibp_username(&"a".repeat(MAX_HIBP_USERNAME_LEN + 1)).is_err());

        let xss = encode_hibp_username("\"><script>alert(1)</script>").unwrap();
        let manual = hibp_manual_check_response(&xss);
        let desc = manual[0]["description"].as_str().unwrap();
        assert!(!desc.contains("<script>"));
        assert!(!desc.contains("\"><script>"));
        assert!(desc.contains("%22%3E%3Cscript%3Ealert%281%29%3C%2Fscript%3E"));
        assert_eq!(manual[0]["title"], "Manual HIBP Check");
        assert_eq!(manual[0]["logoPath"], "vw_static/hibp.png");
    }

    #[test]
    fn parse_hibp_response_handles_status_and_payload_cases() {
        let ok = parse_hibp_response(200, br#"[{"name":"ExampleBreach"}]"#).unwrap();
        assert_eq!(ok.0, json!([{ "name": "ExampleBreach" }]));

        assert!(parse_hibp_response(200, br#"{"not":"an array"}"#).is_err());
        assert!(parse_hibp_response(200, b"not json").is_err());

        let Ok(ok_404) = parse_hibp_response(404, b"") else {
            panic!("expected 200 [] for HIBP 404");
        };
        assert_eq!(ok_404.0, json!([]));

        let Err(err_429) = parse_hibp_response(429, b"") else {
            panic!("expected 429 error");
        };
        assert_eq!(
            axum::response::IntoResponse::into_response(err_429).status(),
            axum::http::StatusCode::TOO_MANY_REQUESTS
        );

        assert!(parse_hibp_response(401, b"").is_err());
        assert!(parse_hibp_response(302, b"").is_err());
        assert!(parse_hibp_response(500, b"").is_err());
    }
}
