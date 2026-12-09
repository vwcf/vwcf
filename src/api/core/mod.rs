pub mod accounts;

mod ciphers;
mod events;
mod folders;
mod sends;

pub use ciphers::{CipherData, CipherSyncData, CipherSyncType};
pub use events::{log_event, log_user_event};
pub(crate) use sends::SIZE_525_MB;
pub use sends::SendData;

use std::sync::LazyLock;

use axum::{Router, routing::get};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{Json, JsonResult, Notify, UpdateType},
    auth::Headers,
    db::DbConn,
    util::{FeatureFlagFilter, parse_experimental_client_feature_flags},
};

pub fn routes() -> Router {
    let eq_domains_routes = Router::new()
        .route("/settings/domains", get(get_settings_domains).post(post_settings_domains).put(put_settings_domains));
    let meta_routes = Router::new()
        .route("/alive", get(alive))
        .route("/now", get(now))
        .route("/version", get(version))
        .route("/config", get(config))
        .route("/webauthn", get(get_api_webauthn))
        .route("/two-factor", get(get_twofactor))
        .route("/emergency-access/trusted", get(get_emergency_access_empty))
        .route("/emergency-access/granted", get(get_emergency_access_empty));

    Router::new()
        .merge(accounts::routes())
        .merge(ciphers::routes())
        .merge(folders::routes())
        .merge(sends::routes())
        .merge(eq_domains_routes)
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

    let excluded_globals = data.excluded_global_equivalent_domains.unwrap_or_default();
    let equivalent_domains = data.equivalent_domains.unwrap_or_default();

    let mut user = headers.user;

    user.excluded_globals = to_string(&excluded_globals).unwrap_or_else(|_| "[]".to_owned());
    user.equivalent_domains = to_string(&equivalent_domains).unwrap_or_else(|_| "[]".to_owned());

    user.save(&conn).await?;

    nt.send_user_update(UpdateType::SyncSettings, &user, headers.device.push_uuid.as_ref(), &conn).await;

    Ok(Json(json!({})))
}

#[worker::send]
async fn put_settings_domains(data: Json<EquivDomainData>, headers: Headers, conn: DbConn, nt: Notify) -> JsonResult {
    post_settings_domains(data, headers, conn, nt).await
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
async fn get_twofactor(_headers: Headers) -> Json<Value> {
    // Two-step login is not ported yet; return an empty provider list so Settings -> Security loads cleanly.
    Json(json!({
        "data": [],
        "continuationToken": null,
        "object": "list"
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
