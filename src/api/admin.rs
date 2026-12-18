use std::sync::LazyLock;

use axum::{
    Router,
    extract::{FromRequestParts, Path, Query},
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{delete, get, post},
};
use chrono::Utc;
use serde_json::Value;
use worker::send::SendFuture;

use crate::{
    CONFIG, VERSION,
    api::{
        ApiResult, EmptyResult, Form, Json, JsonResult, Notify, core::accounts::delete_user_and_cleanup, render_404,
    },
    auth::{ClientIp, decode_admin, encode_jwt, generate_admin_claims},
    db::{
        DbConn, get_sql_server_version,
        models::{Attachment, AuthRequest, Cipher, Device, Invitation, TwoFactor, User, UserId},
        rows,
    },
    error::Error,
    mail,
    util::{
        FeatureFlagFilter, NumberOrString, format_naive_datetime_local, get_display_size, header_str, is_valid_email,
        parse_experimental_client_feature_flags,
    },
};

const COOKIE_NAME: &str = "VW_ADMIN";
const ADMIN_PATH: &str = "/admin";
const DT_FMT: &str = "%Y-%m-%d %H:%M:%S %Z";
const BASE_TEMPLATE: &str = "admin/base";
pub const FAKE_ADMIN_UUID: &str = "00000000-0000-0000-0000-000000000000";

#[cfg(target_arch = "wasm32")]
const DIAGNOSTICS_HTTP_TIMEOUT_MS: u32 = 5_000;
#[cfg(target_arch = "wasm32")]
const RELEASE_CACHE_TTL_SECS: i64 = 600;

static ACTIVE_WEB_RELEASE: LazyLock<String> = LazyLock::new(|| {
    #[derive(Deserialize)]
    struct UpstreamPin {
        #[serde(rename = "webVault")]
        web_vault: WebVaultPin,
    }
    #[derive(Deserialize)]
    struct WebVaultPin {
        version: String,
    }
    serde_json::from_str::<UpstreamPin>(include_str!("../../upstream.json"))
        .map_or_else(|_| "-".to_owned(), |p| p.web_vault.version.trim_start_matches('v').to_owned())
});

#[cfg(target_arch = "wasm32")]
struct CachedReleaseInfo {
    fetched_at: chrono::DateTime<Utc>,
    info: (String, String, String),
}

#[cfg(target_arch = "wasm32")]
static RELEASE_CACHE: LazyLock<std::sync::Mutex<Option<CachedReleaseInfo>>> =
    LazyLock::new(|| std::sync::Mutex::new(None));

pub fn routes() -> Router {
    Router::new()
        .route("/", get(admin_page).post(post_admin_login))
        .route("/logout", post(logout))
        .route("/invite", post(invite_user))
        .route("/test/smtp", post(test_smtp))
        .route("/users", get(get_users_json))
        .route("/users/overview", get(users_overview))
        .route("/users/by-mail/{mail}", get(get_user_by_mail_json))
        .route("/users/{user_id}", get(get_user_json))
        .route("/users/{user_id}/delete", post(delete_user))
        .route("/users/{user_id}/sso", delete(delete_sso_user))
        .route("/users/{user_id}/deauth", post(deauth_user))
        .route("/users/{user_id}/disable", post(disable_user))
        .route("/users/{user_id}/enable", post(enable_user))
        .route("/users/{user_id}/remove-2fa", post(remove_2fa))
        .route("/users/{user_id}/invite/resend", post(resend_user_invite))
        .route("/users/org_type", post(update_membership_type))
        .route("/users/update_revision", post(update_revision_users))
        .route("/organizations/overview", get(organizations_overview))
        .route("/organizations/{org_id}/delete", post(delete_organization))
        .route("/diagnostics", get(diagnostics))
        .route("/diagnostics/config", get(get_diagnostics_config))
        .route("/diagnostics/http", get(get_diagnostics_http))
        .route("/config", post(post_config))
        .route("/config/delete", post(delete_config))
        .route("/config/backup_db", post(backup_db))
        .fallback(admin_not_found)
}

fn admin_disabled() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "The admin panel is disabled, please configure the 'ADMIN_TOKEN' variable to enable it",
    )
        .into_response()
}

fn admin_path() -> String {
    format!("{}{ADMIN_PATH}", CONFIG.domain_path())
}

fn admin_url() -> String {
    format!("{}{}", CONFIG.domain_origin(), admin_path())
}

fn is_https_request(headers: &HeaderMap) -> bool {
    CONFIG.domain().starts_with("https://")
        || header_str(headers, "X-Forwarded-Proto").is_some_and(|v| v.eq_ignore_ascii_case("https"))
}

fn build_admin_cookie(value: &str, max_age_secs: i64, secure: bool) -> HeaderValue {
    let secure_attr = if secure {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{COOKIE_NAME}={value}; Path={}; Max-Age={max_age_secs}; HttpOnly; SameSite=Strict{secure_attr}",
        admin_path()
    );
    HeaderValue::from_str(&cookie).expect("Valid Set-Cookie header")
}

fn extract_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for raw in headers.get_all(header::COOKIE) {
        let Ok(raw) = raw.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            if let Some((k, v)) = pair.split_once('=')
                && k.trim() == name
            {
                return Some(v.trim());
            }
        }
    }
    None
}

fn admin_subpath(path: &str) -> &str {
    let domain_path = CONFIG.domain_path();
    let without_domain = if domain_path.is_empty() {
        path
    } else {
        path.strip_prefix(&domain_path).unwrap_or(path)
    };
    without_domain.strip_prefix("/admin").unwrap_or(without_domain)
}

fn wants_json(headers: &HeaderMap, path: &str) -> bool {
    if header_str(headers, header::ACCEPT.as_str()).is_some_and(|v| v.contains("application/json"))
        || header_str(headers, header::CONTENT_TYPE.as_str()).is_some_and(|v| v.contains("application/json"))
    {
        return true;
    }
    // Pure API endpoints under /admin (not the HTML overview/diagnostics/root pages)
    !matches!(admin_subpath(path), "" | "/" | "/users/overview" | "/organizations/overview" | "/diagnostics")
}

fn require_same_origin(headers: &HeaderMap) -> EmptyResult {
    if let Some(origin) = header_str(headers, header::ORIGIN.as_str()) {
        let expected = CONFIG.domain_origin();
        if expected.is_empty() || origin != expected {
            err_code!("Cross-origin request rejected", StatusCode::FORBIDDEN.as_u16());
        }
    }
    if let Some(fetch_site) = header_str(headers, "Sec-Fetch-Site")
        && !(fetch_site.eq_ignore_ascii_case("same-origin") || fetch_site.eq_ignore_ascii_case("none"))
    {
        err_code!("Cross-site request rejected", StatusCode::FORBIDDEN.as_u16());
    }
    Ok(())
}

fn require_json_content_type(headers: &HeaderMap) -> EmptyResult {
    require_same_origin(headers)?;
    let is_json = header_str(headers, header::CONTENT_TYPE.as_str())
        .is_some_and(|ct| ct.split(';').next().is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json")));
    if !is_json {
        err_code!("Content-Type must be application/json", StatusCode::UNSUPPORTED_MEDIA_TYPE.as_u16());
    }
    Ok(())
}

/// Restricts the optional `redirect` form parameter to known HTML subpages under `/admin/`.
fn sanitize_admin_redirect(redirect: Option<&str>) -> Option<&'static str> {
    match redirect?.trim() {
        "/users/overview" => Some("/users/overview"),
        "/organizations/overview" => Some("/organizations/overview"),
        "/diagnostics" => Some("/diagnostics"),
        _ => None,
    }
}

fn render_admin_login(msg: Option<&str>, redirect: Option<&str>) -> ApiResult<Html<String>> {
    let msg = msg.map(|msg| format!("Error: {msg}"));
    let json = json!({
        "page_content": "admin/login",
        "error": msg,
        "redirect": redirect,
        "urlpath": CONFIG.domain_path(),
        "logged_in": false,
    });

    let text = CONFIG.render_template(BASE_TEMPLATE, &json)?;
    Ok(Html(text))
}

#[derive(Serialize)]
struct AdminTemplateData {
    page_content: String,
    page_data: Option<Value>,
    logged_in: bool,
    urlpath: String,
    sso_enabled: bool,
    disable_admin_token: bool,
}

impl AdminTemplateData {
    fn new(page_content: &str, page_data: Value) -> Self {
        Self {
            page_content: String::from(page_content),
            page_data: Some(page_data),
            logged_in: true,
            urlpath: CONFIG.domain_path(),
            sso_enabled: CONFIG.sso_enabled(),
            disable_admin_token: CONFIG.disable_admin_token(),
        }
    }

    fn render(self) -> Result<String, Error> {
        CONFIG.render_template(BASE_TEMPLATE, &self)
    }
}

fn mail_transport_label() -> String {
    if !CONFIG.mail_enabled() {
        return "Disabled".to_owned();
    }
    if let Some(host) = CONFIG.smtp_host() {
        format!("SMTP ({host}:{})", CONFIG.smtp_port())
    } else if CONFIG.email_binding_available() {
        "Cloudflare Email Service (EMAIL binding)".to_owned()
    } else {
        "Disabled".to_owned()
    }
}

fn render_admin_page() -> ApiResult<Html<String>> {
    let admin_token_masked = match CONFIG.admin_token().as_deref() {
        Some(v) if v.starts_with("$argon2") => "$argon2id$***",
        Some(v) if !v.is_empty() => "***",
        _ => "",
    };
    let settings_json = json!({
        "config": CONFIG.prepare_json(),
        "can_backup": false,
        "admin_token_masked": admin_token_masked,
        "disable_admin_token": CONFIG.disable_admin_token(),
        "mail_enabled": CONFIG.mail_enabled(),
        "mail_transport": mail_transport_label(),
    });
    let text = AdminTemplateData::new("admin/settings", settings_json).render()?;
    Ok(Html(text))
}

fn validate_token_against(configured: Option<&str>, candidate: &str) -> bool {
    match configured {
        None => false,
        Some(t) if t.starts_with("$argon2") => {
            use argon2::password_hash::PasswordVerifier;
            match crate::config::validate_argon2_phc(t) {
                Ok(h) => argon2::Argon2::default().verify_password(candidate.trim().as_bytes(), &h).is_ok(),
                Err(e) => {
                    error!("{e}");
                    false
                }
            }
        }
        Some(t) => {
            use sha2::{Digest as _, Sha256};
            let trimmed = t.trim();
            if trimmed.is_empty() {
                return false;
            }
            // Compare fixed-length SHA-256 digests so token length is never leaked by comparison.
            let expected = Sha256::digest(trimmed.as_bytes());
            let provided = Sha256::digest(candidate.trim().as_bytes());
            crate::crypto::ct_eq(expected.as_slice(), provided.as_slice())
        }
    }
}

fn validate_token(token: &str) -> bool {
    validate_token_against(CONFIG.admin_token().as_deref(), token)
}

/// Extractor authenticating `/admin/*` routes via `VW_ADMIN` cookie (or `DISABLE_ADMIN_TOKEN`).
pub struct AdminToken {
    #[allow(dead_code, reason = "Used when organization event logging is ported")]
    ip: ClientIp,
}

impl<S: Send + Sync> FromRequestParts<S> for AdminToken {
    type Rejection = Response;

    fn from_request_parts(parts: &mut Parts, state: &S) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        SendFuture::new(async move {
            if !CONFIG.is_admin_enabled() {
                return Err(render_404());
            }

            let ip = ClientIp::from_request_parts(parts, state).await.map_err(IntoResponse::into_response)?;

            if !CONFIG.disable_admin_token() {
                let path = parts.uri.path();
                let json_req = wants_json(&parts.headers, path);
                let secure = is_https_request(&parts.headers);
                let redirect_sub = admin_subpath(path).strip_prefix('/').filter(|s| !s.is_empty());

                let Some(access_token) = extract_cookie(&parts.headers, COOKIE_NAME) else {
                    if json_req {
                        return Err(Error::new_msg("Authorization failed.")
                            .with_code(StatusCode::UNAUTHORIZED.as_u16())
                            .into_response());
                    }
                    let html = render_admin_login(None, redirect_sub).map_err(IntoResponse::into_response)?;
                    return Err((StatusCode::UNAUTHORIZED, html).into_response());
                };

                if decode_admin(access_token).is_err() {
                    error!("Invalid or expired admin JWT. IP: {}.", ip.ip);
                    let clear_cookie = build_admin_cookie("", 0, secure);
                    let mut resp = if json_req {
                        Error::new_msg("Authorization failed.")
                            .with_code(StatusCode::UNAUTHORIZED.as_u16())
                            .into_response()
                    } else {
                        let html = render_admin_login(None, redirect_sub).map_err(IntoResponse::into_response)?;
                        (StatusCode::UNAUTHORIZED, html).into_response()
                    };
                    resp.headers_mut().append(header::SET_COOKIE, clear_cookie);
                    return Err(resp);
                }
            }

            Ok(Self {
                ip,
            })
        })
    }
}

#[worker::send]
async fn admin_not_found() -> Response {
    render_404()
}

#[worker::send]
async fn admin_page(headers: HeaderMap, ip: ClientIp) -> Response {
    if !CONFIG.is_admin_enabled() {
        return admin_disabled();
    }

    if !CONFIG.disable_admin_token() {
        match extract_cookie(&headers, COOKIE_NAME) {
            None => {
                return render_admin_login(None, None).into_response();
            }
            Some(access_token) => {
                if decode_admin(access_token).is_err() {
                    error!("Invalid or expired admin JWT. IP: {}.", ip.ip);
                    let mut resp = (StatusCode::UNAUTHORIZED, render_admin_login(None, None)).into_response();
                    resp.headers_mut()
                        .append(header::SET_COOKIE, build_admin_cookie("", 0, is_https_request(&headers)));
                    return resp;
                }
            }
        }
    }

    render_admin_page().into_response()
}

#[derive(Deserialize)]
struct LoginForm {
    token: String,
    #[serde(default)]
    redirect: Option<String>,
}

#[worker::send]
async fn post_admin_login(headers: HeaderMap, ip: ClientIp, data: Form<LoginForm>) -> Response {
    if !CONFIG.is_admin_enabled() {
        return render_404();
    }
    if let Err(e) = require_same_origin(&headers) {
        return e.into_response();
    }

    let data = data.into_inner();
    let safe_redirect = sanitize_admin_redirect(data.redirect.as_deref());
    let redirect_attr = safe_redirect.and_then(|r| r.strip_prefix('/'));

    if crate::ratelimit::check_limit_admin(&ip.ip).await.is_err() {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            render_admin_login(Some("Too many requests, try again later."), redirect_attr),
        )
            .into_response();
    }

    if validate_token(&data.token) {
        let claims = match generate_admin_claims() {
            Ok(claims) => claims,
            Err(e) => return render_admin_login(Some(e.message()), redirect_attr).into_response(),
        };
        let jwt = encode_jwt(&claims).await;
        let max_age = i64::from(CONFIG.admin_session_lifetime()) * 60;
        let cookie = build_admin_cookie(&jwt, max_age, is_https_request(&headers));

        let target = match safe_redirect {
            Some(redirect) => format!("{}{redirect}", admin_path()),
            None => admin_path(),
        };
        let mut resp = Redirect::to(&target).into_response();
        resp.headers_mut().append(header::SET_COOKIE, cookie);
        resp
    } else {
        error!("Invalid admin token. IP: {}", ip.ip);
        (StatusCode::UNAUTHORIZED, render_admin_login(Some("Invalid admin token, please try again."), redirect_attr))
            .into_response()
    }
}

#[worker::send]
async fn logout(headers: HeaderMap, _token: AdminToken) -> Response {
    if let Err(e) = require_same_origin(&headers) {
        return e.into_response();
    }
    let mut resp = Redirect::to(&admin_path()).into_response();
    resp.headers_mut().append(header::SET_COOKIE, build_admin_cookie("", 0, is_https_request(&headers)));
    resp
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InviteData {
    email: String,
}

async fn get_user_or_404(user_id: &UserId, conn: &DbConn) -> ApiResult<User> {
    if let Some(user) = User::find_by_uuid(user_id, conn).await {
        Ok(user)
    } else {
        err_code!("User doesn't exist", StatusCode::NOT_FOUND.as_u16());
    }
}

#[worker::send]
async fn invite_user(headers: HeaderMap, _token: AdminToken, data: Json<InviteData>, conn: DbConn) -> JsonResult {
    require_json_content_type(&headers)?;

    if !CONFIG.invitations_allowed() {
        err!("Invitations are not allowed")
    }

    let data = data.into_inner();
    let email = data.email.trim();
    if !is_valid_email(email) {
        err!("Invalid email address")
    }

    let mut user = User::new(email, None);

    if CONFIG.mail_enabled() {
        // Atomically insert the pending user before sending the invite link so concurrent invites
        // return 409 and recipients never receive links for unsaved accounts.
        let results = conn
            .batch_results(vec![user.insert_new_query(&conn, false)?])
            .await
            .map_err(|e| e.with_code(StatusCode::INTERNAL_SERVER_ERROR.as_u16()))?;
        if !User::was_updated(&results[0])? {
            err_code!("User already exists", StatusCode::CONFLICT.as_u16());
        }
        mail::send_invite(&user, FAKE_ADMIN_UUID, FAKE_ADMIN_UUID, &CONFIG.invitation_org_name(), None)
            .await
            .map_err(|e| e.with_code(StatusCode::INTERNAL_SERVER_ERROR.as_u16()))?;
    } else {
        let invitation = Invitation::new(&user.email);
        let queries = vec![user.insert_new_query(&conn, false)?, invitation.save_query(&conn)?];
        let results =
            conn.batch_results(queries).await.map_err(|e| e.with_code(StatusCode::INTERNAL_SERVER_ERROR.as_u16()))?;
        if !User::was_updated(&results[0])? {
            err_code!("User already exists", StatusCode::CONFLICT.as_u16());
        }
    }

    Ok(Json(user.to_json_with_twofactor(false)))
}

#[worker::send]
async fn test_smtp(headers: HeaderMap, _token: AdminToken, data: Json<InviteData>) -> EmptyResult {
    require_json_content_type(&headers)?;
    let data = data.into_inner();

    if CONFIG.mail_enabled() {
        mail::send_test(&data.email).await
    } else {
        err!("Mail is not enabled")
    }
}

#[worker::send]
async fn get_users_json(_token: AdminToken, conn: DbConn) -> ApiResult<Json<Value>> {
    let results = conn
        .batch_results(vec![
            User::get_all_query(&conn),
            Device::last_active_by_user_query(&conn),
            TwoFactor::user_uuids_with_twofactor_query(&conn),
        ])
        .await?;
    let users = rows::<User>(&results[0])?;
    let last_active_map = Device::last_active_map_from_result(&results[1])?;
    let twofactor_users = TwoFactor::user_uuids_from_result(&results[2])?;

    let mut users_json = Vec::with_capacity(users.len());
    for u in users {
        let mut usr = u.to_json_with_twofactor(twofactor_users.contains(&u.uuid));
        usr["userEnabled"] = json!(u.enabled);
        usr["createdAt"] = json!(format_naive_datetime_local(&u.created_at, DT_FMT));
        usr["lastActive"] = match last_active_map.get(&u.uuid) {
            Some(dt) => json!(format_naive_datetime_local(dt, DT_FMT)),
            None => json!(None::<String>),
        };
        users_json.push(usr);
    }

    Ok(Json(Value::Array(users_json)))
}

#[worker::send]
async fn users_overview(_token: AdminToken, conn: DbConn) -> ApiResult<Html<String>> {
    let results = conn
        .batch_results(vec![
            User::get_all_query(&conn),
            Device::last_active_by_user_query(&conn),
            TwoFactor::user_uuids_with_twofactor_query(&conn),
            Cipher::counts_owned_by_user_query(&conn),
            Attachment::stats_by_user_query(&conn),
        ])
        .await?;
    let users = rows::<User>(&results[0])?;
    let last_active_map = Device::last_active_map_from_result(&results[1])?;
    let twofactor_users = TwoFactor::user_uuids_from_result(&results[2])?;
    let cipher_counts = Cipher::counts_map_from_result(&results[3])?;
    let attachment_stats = Attachment::stats_map_from_result(&results[4])?;

    let mut users_json = Vec::with_capacity(users.len());
    let mut invited_users: usize = 0;
    let mut disabled_users: usize = 0;
    let mut twofactor_count: usize = 0;
    let mut verified_users: usize = 0;
    let mut total_ciphers: i64 = 0;
    let mut total_attachments: i64 = 0;
    let mut total_attachment_bytes: i64 = 0;

    for u in users {
        let has_2fa = twofactor_users.contains(&u.uuid);
        let mut usr = u.to_json_with_twofactor(has_2fa);
        let cipher_count = cipher_counts.get(&u.uuid).copied().unwrap_or(0);
        let (att_count, att_size) = attachment_stats.get(&u.uuid).copied().unwrap_or((0, 0));

        if u.password_hash.is_empty() {
            invited_users += 1;
        }
        if !u.enabled {
            disabled_users += 1;
        }
        if has_2fa {
            twofactor_count += 1;
        }
        if u.verified() {
            verified_users += 1;
        }
        total_ciphers += cipher_count;
        total_attachments += att_count;
        total_attachment_bytes += att_size;

        usr["cipher_count"] = json!(cipher_count);
        usr["attachment_count"] = json!(att_count);
        usr["attachment_size"] = json!(get_display_size(att_size));
        usr["user_enabled"] = json!(u.enabled);
        usr["created_at"] = json!(format_naive_datetime_local(&u.created_at, DT_FMT));
        usr["last_active"] = match last_active_map.get(&u.uuid) {
            Some(dt) => json!(format_naive_datetime_local(dt, DT_FMT)),
            None => json!("Never"),
        };
        usr["sso_identifier"] = json!("");
        users_json.push(usr);
    }

    let page_data = json!({
        "users": users_json,
        "mail_enabled": CONFIG.mail_enabled(),
        "summary": {
            "total_users": users_json.len(),
            "invited_users": invited_users,
            "disabled_users": disabled_users,
            "twofactor_users": twofactor_count,
            "verified_users": verified_users,
            "total_ciphers": total_ciphers,
            "total_attachments": total_attachments,
            "total_attachment_size": get_display_size(total_attachment_bytes),
        },
    });

    let text = AdminTemplateData::new("admin/users", page_data).render()?;
    Ok(Html(text))
}

#[worker::send]
async fn get_user_by_mail_json(Path(mail): Path<String>, _token: AdminToken, conn: DbConn) -> JsonResult {
    if let Some(u) = User::find_by_mail(&mail, &conn).await {
        let mut usr = u.to_json(&conn).await?;
        usr["userEnabled"] = json!(u.enabled);
        usr["createdAt"] = json!(format_naive_datetime_local(&u.created_at, DT_FMT));
        usr["lastActive"] = match u.last_active(&conn).await {
            Some(dt) => json!(format_naive_datetime_local(&dt, DT_FMT)),
            None => json!(None::<String>),
        };
        Ok(Json(usr))
    } else {
        err_code!("User doesn't exist", StatusCode::NOT_FOUND.as_u16());
    }
}

#[worker::send]
async fn get_user_json(user_id: UserId, _token: AdminToken, conn: DbConn) -> JsonResult {
    let u = get_user_or_404(&user_id, &conn).await?;
    let mut usr = u.to_json(&conn).await?;
    usr["userEnabled"] = json!(u.enabled);
    usr["createdAt"] = json!(format_naive_datetime_local(&u.created_at, DT_FMT));
    usr["lastActive"] = match u.last_active(&conn).await {
        Some(dt) => json!(format_naive_datetime_local(&dt, DT_FMT)),
        None => json!(None::<String>),
    };
    Ok(Json(usr))
}

#[worker::send]
async fn delete_user(headers: HeaderMap, user_id: UserId, _token: AdminToken, conn: DbConn, nt: Notify) -> EmptyResult {
    require_json_content_type(&headers)?;
    let user = get_user_or_404(&user_id, &conn).await?;
    delete_user_and_cleanup(&user, &conn, &nt).await
}

#[worker::send]
async fn delete_sso_user(headers: HeaderMap, user_id: UserId, _token: AdminToken, conn: DbConn) -> EmptyResult {
    require_json_content_type(&headers)?;
    let _user = get_user_or_404(&user_id, &conn).await?;
    // SSO is not ported yet; remove any stray rows in `sso_users`.
    conn.query("DELETE FROM sso_users WHERE user_uuid = ?").bind(&user_id).execute().await?;
    Ok(())
}

#[worker::send]
async fn deauth_user(headers: HeaderMap, user_id: UserId, _token: AdminToken, conn: DbConn, nt: Notify) -> EmptyResult {
    require_json_content_type(&headers)?;
    let mut user = get_user_or_404(&user_id, &conn).await?;
    user.reset_security_stamp();

    let capture_push = CONFIG.push_enabled();
    let mut queries = Vec::with_capacity(4);
    let push_idx = capture_push.then(|| {
        queries.push(Device::find_push_uuids_by_user_query(&user.uuid, &conn));
        queries.len() - 1
    });
    queries.push(Device::delete_all_by_user_query(&user.uuid, &conn));
    queries.push(AuthRequest::delete_all_by_user_query(&user.uuid, &conn));
    let update_idx = queries.len();
    queries.push(User::update_security_stamp_query(&user.uuid, &user.security_stamp, &conn));

    let results = conn.batch_results(queries).await?;
    if !User::was_updated(&results[update_idx])? {
        err_code!("User doesn't exist", StatusCode::NOT_FOUND.as_u16());
    }
    let push_ids = match push_idx {
        Some(idx) => Device::push_uuids_from_result(&results[idx])?,
        None => Vec::new(),
    };
    nt.send_logout_and_unregister(&user, None, push_ids).await;
    Ok(())
}

#[worker::send]
async fn disable_user(
    headers: HeaderMap,
    user_id: UserId,
    _token: AdminToken,
    conn: DbConn,
    nt: Notify,
) -> EmptyResult {
    require_json_content_type(&headers)?;
    let mut user = get_user_or_404(&user_id, &conn).await?;
    user.reset_security_stamp();
    user.enabled = false;

    let capture_push = CONFIG.push_enabled();
    let mut queries = Vec::with_capacity(4);
    let push_idx = capture_push.then(|| {
        queries.push(Device::find_push_uuids_by_user_query(&user.uuid, &conn));
        queries.len() - 1
    });
    let update_idx = queries.len();
    queries.push(User::update_enabled_query(&user.uuid, false, Some(&user.security_stamp), &conn));
    queries.push(Device::delete_all_by_user_query(&user.uuid, &conn));
    queries.push(AuthRequest::delete_all_by_user_query(&user.uuid, &conn));

    let results = conn.batch_results(queries).await?;
    if !User::was_updated(&results[update_idx])? {
        err_code!("User doesn't exist", StatusCode::NOT_FOUND.as_u16());
    }
    let push_ids = match push_idx {
        Some(idx) => Device::push_uuids_from_result(&results[idx])?,
        None => Vec::new(),
    };
    nt.send_logout_and_unregister(&user, None, push_ids).await;
    Ok(())
}

#[worker::send]
async fn enable_user(headers: HeaderMap, user_id: UserId, _token: AdminToken, conn: DbConn) -> EmptyResult {
    require_json_content_type(&headers)?;
    let user = get_user_or_404(&user_id, &conn).await?;
    let results = conn.batch_results(vec![User::update_enabled_query(&user.uuid, true, None, &conn)]).await?;
    if !User::was_updated(&results[0])? {
        err_code!("User doesn't exist", StatusCode::NOT_FOUND.as_u16());
    }
    Ok(())
}

#[worker::send]
async fn remove_2fa(headers: HeaderMap, user_id: UserId, _token: AdminToken, conn: DbConn) -> EmptyResult {
    require_json_content_type(&headers)?;
    let user = get_user_or_404(&user_id, &conn).await?;
    let lower_email = user.email.to_lowercase();
    let queries = vec![
        TwoFactor::delete_all_by_user_query(&user.uuid, &conn),
        Device::clear_twofactor_remember_by_user_query(&user.uuid, &conn),
        conn.query("DELETE FROM twofactor_incomplete WHERE user_uuid = ?").bind(&user.uuid),
        conn.query("DELETE FROM twofactor_duo_ctx WHERE user_email = ?").bind(&lower_email),
        User::clear_totp_recover_query(&user.uuid, &conn),
    ];
    let results = conn.batch_results(queries).await?;
    if !User::was_updated(&results[4])? {
        err_code!("User doesn't exist", StatusCode::NOT_FOUND.as_u16());
    }
    Ok(())
}

#[worker::send]
async fn resend_user_invite(headers: HeaderMap, user_id: UserId, _token: AdminToken, conn: DbConn) -> EmptyResult {
    require_json_content_type(&headers)?;
    if !CONFIG.mail_enabled() {
        err!("Mail is not enabled")
    }
    let user = get_user_or_404(&user_id, &conn).await?;
    if !user.password_hash.is_empty() {
        err_code!("User already accepted invitation", StatusCode::BAD_REQUEST.as_u16());
    }

    mail::send_invite(&user, FAKE_ADMIN_UUID, FAKE_ADMIN_UUID, &CONFIG.invitation_org_name(), None).await
}

#[derive(Debug, Deserialize)]
#[allow(dead_code, reason = "Organizations are not ported yet")]
struct MembershipTypeData {
    user_type: NumberOrString,
    user_uuid: UserId,
    org_uuid: String,
}

#[worker::send]
async fn update_membership_type(
    headers: HeaderMap,
    _token: AdminToken,
    _data: Json<MembershipTypeData>,
) -> EmptyResult {
    require_json_content_type(&headers)?;
    // Organizations are not ported yet.
    err!("The specified user isn't member of the organization")
}

#[worker::send]
async fn update_revision_users(headers: HeaderMap, _token: AdminToken, conn: DbConn) -> EmptyResult {
    require_json_content_type(&headers)?;
    User::update_all_revisions(&conn).await
}

#[worker::send]
async fn organizations_overview(_token: AdminToken) -> ApiResult<Html<String>> {
    // Organizations are not ported yet, so render the overview with an empty list.
    let text = AdminTemplateData::new("admin/organizations", json!([])).render()?;
    Ok(Html(text))
}

#[worker::send]
async fn delete_organization(headers: HeaderMap, Path(_org_id): Path<String>, _token: AdminToken) -> EmptyResult {
    require_json_content_type(&headers)?;
    // Organizations are not ported yet.
    err!("Organization doesn't exist")
}

#[cfg(target_arch = "wasm32")]
async fn fetch_text(url: &str, accept: &str) -> Result<String, Error> {
    use worker::{AbortSignal, Fetch, Headers as WorkerHeaders, Method, RequestInit};

    SendFuture::new(async move {
        let headers = WorkerHeaders::new();
        headers.set("User-Agent", "vwcf")?;
        headers.set("Accept", accept)?;

        let mut init = RequestInit::new();
        init.with_method(Method::Get).with_headers(headers);
        let req = worker::Request::new_with_init(url, &init)?;
        let signal = AbortSignal::from(web_sys::AbortSignal::timeout_with_u32(DIAGNOSTICS_HTTP_TIMEOUT_MS));
        let mut resp = Fetch::Request(req).send_with_signal(&signal).await?;
        if !(200..300).contains(&resp.status_code()) {
            return Err(worker::Error::RustError(format!("HTTP {}", resp.status_code())));
        }
        resp.text().await
    })
    .await
    .map_err(Into::into)
}

#[cfg(target_arch = "wasm32")]
async fn get_release_info() -> (String, String, String) {
    #[derive(Deserialize)]
    struct GitRelease {
        tag_name: String,
    }
    #[derive(Deserialize)]
    struct GitCommit {
        sha: String,
    }

    let now = Utc::now();
    if let Ok(guard) = RELEASE_CACHE.lock()
        && let Some(cached) = guard.as_ref()
        && now - cached.fetched_at < chrono::TimeDelta::seconds(RELEASE_CACHE_TTL_SECS)
    {
        return cached.info.clone();
    }

    let (vw_rel, vw_commit, web_rel) = futures_util::join!(
        fetch_text("https://api.github.com/repos/vwcf/vwcf/releases/latest", "application/vnd.github+json"),
        fetch_text("https://api.github.com/repos/vwcf/vwcf/commits/main", "application/vnd.github+json"),
        fetch_text("https://api.github.com/repos/vwcf/vwcf_web_builds/releases/latest", "application/vnd.github+json"),
    );

    let latest_release = vw_rel
        .ok()
        .and_then(|s| serde_json::from_str::<GitRelease>(&s).ok())
        .map_or_else(|| "-".to_owned(), |r| r.tag_name.trim_start_matches('v').to_owned());
    let latest_commit = vw_commit.ok().and_then(|s| serde_json::from_str::<GitCommit>(&s).ok()).map_or_else(
        || "-".to_owned(),
        |mut c| {
            c.sha.truncate(8);
            c.sha
        },
    );
    let latest_web_release = web_rel
        .ok()
        .and_then(|s| serde_json::from_str::<GitRelease>(&s).ok())
        .map_or_else(|| "-".to_owned(), |r| r.tag_name.trim_start_matches('v').to_owned());

    let info = (latest_release, latest_commit, latest_web_release);
    if (info.0 != "-" || info.1 != "-" || info.2 != "-")
        && let Ok(mut guard) = RELEASE_CACHE.lock()
    {
        *guard = Some(CachedReleaseInfo {
            fetched_at: now,
            info: info.clone(),
        });
    }
    info
}

#[cfg(not(target_arch = "wasm32"))]
async fn get_release_info() -> (String, String, String) {
    ("-".to_owned(), "-".to_owned(), "-".to_owned())
}

#[cfg(target_arch = "wasm32")]
async fn get_dns_resolved() -> String {
    #[derive(Deserialize)]
    struct DohResponse {
        #[serde(rename = "Answer", default)]
        answer: Vec<DohAnswer>,
    }
    #[derive(Deserialize)]
    struct DohAnswer {
        #[serde(rename = "type")]
        rtype: u16,
        data: String,
    }

    for url in [
        "https://cloudflare-dns.com/dns-query?name=github.com&type=A",
        "https://dns.google/resolve?name=github.com&type=A",
    ] {
        if let Ok(body) = fetch_text(url, "application/dns-json").await
            && let Ok(parsed) = serde_json::from_str::<DohResponse>(&body)
            && let Some(ans) = parsed.answer.into_iter().find(|a| a.rtype == 1)
        {
            return ans.data;
        }
    }
    String::from("Unable to resolve domain name.")
}

#[cfg(not(target_arch = "wasm32"))]
async fn get_dns_resolved() -> String {
    String::from("Unable to resolve domain name.")
}

#[cfg(target_arch = "wasm32")]
async fn get_ntp_time() -> String {
    if let Ok(cf_trace) = fetch_text("https://cloudflare.com/cdn-cgi/trace", "text/plain").await {
        for line in cf_trace.lines() {
            if let Some((key, value)) = line.split_once('=')
                && key == "ts"
            {
                let ts = value.split_once('.').map_or(value, |(s, _)| s);
                if let Ok(dt) = chrono::DateTime::parse_from_str(ts, "%s") {
                    return dt.format("%Y-%m-%d %H:%M:%S UTC").to_string();
                }
                break;
            }
        }
    }
    String::from("Unable to fetch NTP time.")
}

#[cfg(not(target_arch = "wasm32"))]
async fn get_ntp_time() -> String {
    String::from("Unable to fetch NTP time.")
}

fn web_vault_compare(active: &str, latest: &str) -> i8 {
    use semver::Version;
    use std::cmp::Ordering;

    let active_semver = Version::parse(active).unwrap_or_else(|e| {
        warn!("Unable to parse active web-vault version '{active}': {e}");
        Version::parse("2025.1.1").unwrap()
    });
    let latest_semver = Version::parse(latest).unwrap_or_else(|e| {
        warn!("Unable to parse latest web-vault version '{latest}': {e}");
        Version::parse("2025.1.1").unwrap()
    });

    match active_semver.cmp(&latest_semver) {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

#[worker::send]
async fn diagnostics(headers: HeaderMap, _token: AdminToken, conn: DbConn) -> ApiResult<Html<String>> {
    let (db_version, (latest_vw_release, latest_vw_commit, latest_web_release), dns_resolved, ntp_time) =
        futures_util::join!(get_sql_server_version(&conn), get_release_info(), get_dns_resolved(), get_ntp_time());
    let has_http = ntp_time.contains("UTC")
        || latest_web_release != "-"
        || latest_vw_commit != "-"
        || latest_vw_release != "-"
        || !dns_resolved.starts_with("Unable");

    let active_web_release = ACTIVE_WEB_RELEASE.as_str();
    let web_vault_compare = web_vault_compare(active_web_release, &latest_web_release);

    let ip_header_config = CONFIG.ip_header();
    let ip_header_name = if headers.contains_key(&ip_header_config) {
        ip_header_config.as_str()
    } else if headers.contains_key("X-Client-IP") {
        "X-Client-IP"
    } else if headers.contains_key("X-Real-IP") {
        "X-Real-IP"
    } else if headers.contains_key("X-Forwarded-For") {
        "X-Forwarded-For"
    } else {
        ""
    };

    let invalid_feature_flags: Vec<String> = parse_experimental_client_feature_flags(
        &CONFIG.experimental_client_feature_flags(),
        &FeatureFlagFilter::InvalidOnly,
    )
    .into_keys()
    .collect();

    let server_time = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
    let host_os = if cfg!(target_arch = "wasm32") {
        "cloudflare-workers"
    } else {
        std::env::consts::OS
    };

    let diagnostics_json = json!({
        "dns_resolved": dns_resolved,
        "current_release": VERSION.unwrap_or("-"),
        "latest_release": latest_vw_release,
        "latest_commit": latest_vw_commit,
        "web_vault_enabled": CONFIG.web_vault_enabled(),
        "active_web_release": active_web_release,
        "latest_web_release": latest_web_release,
        "web_vault_compare": web_vault_compare,
        "running_within_container": false,
        "container_base_image": "Not applicable",
        "has_http_access": has_http,
        "ip_header_exists": !ip_header_name.is_empty(),
        "ip_header_match": ip_header_name == ip_header_config,
        "ip_header_name": ip_header_name,
        "ip_header_config": ip_header_config,
        "uses_proxy": false,
        "enable_websocket": CONFIG.enable_websocket(),
        "db_type": "SQLite (Cloudflare D1)",
        "db_version": db_version,
        "r2_configured": crate::storage::is_configured(),
        "mail_transport": mail_transport_label(),
        "admin_url": format!("{}/diagnostics", admin_url()),
        "overrides": "",
        "config_file_status": "NotFound",
        "template_overrides": "",
        "invalid_env_vars": "",
        "invalid_feature_flags": invalid_feature_flags,
        "host_arch": std::env::consts::ARCH,
        "host_os": host_os,
        "tz_env": "",
        "server_time_local": server_time,
        "server_time": server_time,
        "ntp_time": ntp_time,
    });

    let text = AdminTemplateData::new("admin/diagnostics", diagnostics_json).render()?;
    Ok(Html(text))
}

#[worker::send]
async fn get_diagnostics_config(_token: AdminToken) -> Json<Value> {
    Json(CONFIG.get_support_json())
}

#[derive(Deserialize)]
struct DiagnosticsHttpQuery {
    code: u16,
}

#[worker::send]
async fn get_diagnostics_http(Query(query): Query<DiagnosticsHttpQuery>, _token: AdminToken) -> EmptyResult {
    let code = if (400..=599).contains(&query.code) {
        query.code
    } else {
        StatusCode::BAD_REQUEST.as_u16()
    };
    err_code!(format!("Testing error {code} response"), code);
}

#[worker::send]
async fn post_config(headers: HeaderMap, _token: AdminToken) -> EmptyResult {
    require_json_content_type(&headers)?;
    err!("Settings are managed via Cloudflare Worker variables and secrets (wrangler.jsonc or Cloudflare dashboard)")
}

#[worker::send]
async fn delete_config(headers: HeaderMap, _token: AdminToken) -> EmptyResult {
    require_json_content_type(&headers)?;
    err!("Settings are managed via Cloudflare Worker variables and secrets (wrangler.jsonc or Cloudflare dashboard)")
}

#[worker::send]
async fn backup_db(headers: HeaderMap, _token: AdminToken) -> EmptyResult {
    require_json_content_type(&headers)?;
    err!("Database backups are managed via Cloudflare D1 Time Travel or `wrangler d1 export`")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_web_vault_compare() {
        assert_eq!(web_vault_compare("2025.12.0", "2025.12.1"), -1);
        assert_eq!(web_vault_compare("2025.12.1", "2025.12.1"), 0);
        assert_eq!(web_vault_compare("2025.12.2", "2025.12.1"), 1);

        assert_eq!(web_vault_compare("2025.12.0+build.1", "2025.12.1"), -1);
        assert_eq!(web_vault_compare("2025.12.1", "2025.12.1+build.1"), -1);
        assert_eq!(web_vault_compare("2025.12.1+build.1", "2025.12.1+build.1"), 0);
        assert_eq!(web_vault_compare("2025.12.1+build.3", "2025.12.1+build.2"), 1);
    }

    #[test]
    fn sanitize_admin_redirect_blocks_open_redirects_and_traversal() {
        assert_eq!(sanitize_admin_redirect(Some("/users/overview")), Some("/users/overview"));
        assert_eq!(sanitize_admin_redirect(Some("/organizations/overview")), Some("/organizations/overview"));
        assert_eq!(sanitize_admin_redirect(Some("/diagnostics")), Some("/diagnostics"));
        assert_eq!(sanitize_admin_redirect(None), None);
        assert_eq!(sanitize_admin_redirect(Some("")), None);
        assert_eq!(sanitize_admin_redirect(Some("users/overview")), None);
        assert_eq!(sanitize_admin_redirect(Some("//evil.com")), None);
        assert_eq!(sanitize_admin_redirect(Some("/\\evil.com")), None);
        assert_eq!(sanitize_admin_redirect(Some("/../api/config")), None);
        assert_eq!(sanitize_admin_redirect(Some("/logout")), None);
        assert_eq!(sanitize_admin_redirect(Some("/users\r\nSet-Cookie: x=1")), None);
        assert_eq!(sanitize_admin_redirect(Some("/users/über")), None);
        assert_eq!(admin_subpath("/admin/users/overview").strip_prefix('/'), Some("users/overview"));
        assert_eq!(admin_subpath("/users/overview").strip_prefix('/'), Some("users/overview"));
    }

    #[test]
    fn validate_token_supports_plaintext_and_argon2_phc() {
        assert!(validate_token_against(Some("my-secret-token"), "my-secret-token"));
        assert!(validate_token_against(Some(" my-secret-token "), "my-secret-token"));
        assert!(!validate_token_against(Some("my-secret-token"), "wrong-token"));
        assert!(!validate_token_against(Some(""), ""));
        assert!(!validate_token_against(None, "anything"));

        // Argon2id PHC verification with lightweight test params (m=256 KiB, t=1, p=1)
        use argon2::{Algorithm, Argon2, Params, Version, password_hash::PasswordHasher};
        let params = Params::new(256, 1, 1, None).unwrap();
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let hash = argon.hash_password_with_salt(b"correct-horse-battery", b"somesaltsomesalt").unwrap().to_string();
        assert!(hash.starts_with("$argon2id$"));
        assert!(validate_token_against(Some(&hash), "correct-horse-battery"));
        assert!(!validate_token_against(Some(&hash), "wrong-password"));
    }

    #[test]
    fn extract_cookie_reads_vw_admin_from_multiple_cookies() {
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_static("foo=bar; VW_ADMIN=jwt.tok.sig; other=1"));
        assert_eq!(extract_cookie(&headers, COOKIE_NAME), Some("jwt.tok.sig"));
        assert_eq!(extract_cookie(&headers, "MISSING"), None);
    }

    #[test]
    fn admin_templates_and_404_render_without_missing_keys() {
        assert!(render_admin_login(None, Some("users/overview")).is_ok());
        assert!(render_admin_login(Some("Invalid token"), None).is_ok());
        assert!(render_admin_page().is_ok());
        let users_html = AdminTemplateData::new(
            "admin/users",
            json!({
                "users": [
                    {
                        "id": "user-1",
                        "name": "Alice",
                        "email": "alice@example.com",
                        "_status": 0,
                        "user_enabled": true,
                        "twoFactorEnabled": true,
                        "emailVerified": true,
                        "cipher_count": 3,
                        "attachment_count": 1,
                        "attachment_size": "1.00 KiB",
                        "created_at": "2026-01-01 00:00:00 UTC",
                        "last_active": "2026-01-02 00:00:00 UTC",
                    },
                    {
                        "id": "user-2",
                        "name": "invite@example.com",
                        "email": "invite@example.com",
                        "_status": 1,
                        "user_enabled": true,
                        "twoFactorEnabled": false,
                        "emailVerified": true,
                        "cipher_count": 0,
                        "attachment_count": 0,
                        "attachment_size": "0.00 bytes",
                        "created_at": "2026-01-03 00:00:00 UTC",
                        "last_active": "Never",
                    },
                ],
                "mail_enabled": false,
                "summary": {
                    "total_users": 2,
                    "invited_users": 1,
                    "disabled_users": 0,
                    "twofactor_users": 1,
                    "verified_users": 2,
                    "total_ciphers": 3,
                    "total_attachments": 1,
                    "total_attachment_size": "1.00 KiB",
                },
            }),
        )
        .render()
        .unwrap();
        assert!(users_html.contains("Users"));
        assert!(users_html.contains("Revoke invitation"));
        assert!(!users_html.contains("Resend invite email"));
        let orgs_html = AdminTemplateData::new("admin/organizations", json!([])).render().unwrap();
        assert!(orgs_html.contains("Organizations"));
        let diag_html = AdminTemplateData::new(
            "admin/diagnostics",
            json!({
                "current_release": "0.1.0",
                "latest_release": "-",
                "latest_commit": "abcdef12",
                "active_web_release": "2026.10.1",
                "latest_web_release": "2026.10.1",
                "web_vault_compare": 0,
                "db_type": "SQLite (Cloudflare D1)",
                "db_version": "",
                "host_os": "cloudflare-workers",
                "host_arch": "wasm32",
                "r2_configured": false,
                "mail_transport": "Disabled",
                "ip_header_exists": false,
                "ip_header_name": "",
                "has_http_access": true,
                "dns_resolved": "140.82.121.3",
                "enable_websocket": true,
                "server_time": "2026-01-01 00:00:00 UTC",
                "ntp_time": "2026-01-01 00:00:00 UTC",
                "admin_url": "https://vault.example.com/admin/diagnostics",
                "invalid_feature_flags": "bad-flag",
            }),
        )
        .render()
        .unwrap();
        assert!(diag_html.contains("Diagnostics"));
        assert!(diag_html.contains("bad-flag"));
        let not_found_html = CONFIG.render_template("404", &json!({ "urlpath": "" })).unwrap();
        assert!(not_found_html.contains("return to the web-vault"));
    }
}
