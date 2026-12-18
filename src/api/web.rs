// The web vault is served as static assets (see wrangler.jsonc), except for its index.html,
// so its security headers follow the settings. These are the routes upstream serves with it.

use axum::{
    Router,
    body::Body,
    extract::Query,
    http::{HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{ApiResult, Json, RateLimitedClientIp, core::now},
    auth::decode_file_download,
    db::{
        DbConn,
        models::{AttachmentId, CipherId},
    },
    storage,
};

pub fn routes() -> Router {
    Router::new()
        .route("/", get(web_index))
        .route("/attachments/{cipher_id}/{attachment_id}", get(attachments))
        .route("/alive", get(alive).head(alive_head))
        .route("/app-id.json", get(app_id))
        .route("/.well-known/apple-app-site-association", get(apple_app_site_association))
}

/// Upstream's `Cached::long`
fn cached_long(content_type: &'static str, json: Json<Value>) -> Response {
    ([(header::CONTENT_TYPE, content_type), (header::CACHE_CONTROL, "public, immutable, max-age=604800")], json)
        .into_response()
}

#[worker::send]
async fn web_index() -> ApiResult<Response> {
    let index = crate::env().assets("ASSETS")?.fetch(format!("{}/", CONFIG.domain_origin()), None).await?;
    let mut response = index.map(Body::new);
    // Upstream's `Cached::short`
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=600"));
    Ok(response)
}

#[worker::send]
async fn app_id() -> Response {
    let content_type = "application/fido.trusted-apps+json";

    cached_long(
        content_type,
        Json(json!({
        "trustedFacets": [
            {
            "version": { "major": 1, "minor": 0 },
            "ids": [
                // Per <https://fidoalliance.org/specs/fido-v2.0-id-20180227/fido-appid-and-facets-v2.0-id-20180227.html#determining-the-facetid-of-a-calling-application>:
                //
                // "In the Web case, the FacetID MUST be the Web Origin [RFC6454]
                // of the web page triggering the FIDO operation, written as
                // a URI with an empty path. Default ports are omitted and any
                // path component is ignored."
                //
                // This leaves it unclear as to whether the path must be empty,
                // or whether it can be non-empty and will be ignored. To be on
                // the safe side, use a proper web origin (with empty path).
                &CONFIG.domain_origin(),
                "ios:bundle-id:com.8bit.bitwarden",
                "android:apk-key-hash:dUGFzUzf3lmHSLBDBIv+WaFyZMI" ]
            }]
        })),
    )
}

#[worker::send]
async fn apple_app_site_association() -> Response {
    cached_long(
        "application/json",
        Json(json!({
            "webcredentials": {
                "apps": [
                    "LTZ2PFU5D6.com.8bit.bitwarden",
                    "LTZ2PFU5D6.com.8bit.bitwarden.beta"
                ]
            }
        })),
    )
}

#[derive(Deserialize)]
struct AttachmentTokenQuery {
    token: String,
}

#[worker::send]
async fn attachments(
    _ip: RateLimitedClientIp,
    method: Method,
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    query: Result<Query<AttachmentTokenQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(claims) = decode_file_download(&query.token) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if claims.sub != cipher_id || claims.file_id != attachment_id {
        return StatusCode::NOT_FOUND.into_response();
    }

    storage::get_download_response(&storage::attachment_key(&cipher_id, &attachment_id), method == Method::HEAD)
        .await
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

// We use DbConn here to let the alive healthcheck also verify the database connection.
#[worker::send]
async fn alive(_conn: DbConn) -> Json<String> {
    now().await
}

#[worker::send]
async fn alive_head(_conn: DbConn) {}
