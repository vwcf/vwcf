pub mod core;
mod icons;
mod identity;
mod notifications;
mod push;
mod web;

use std::{
    future::Future,
    ops::Deref,
    sync::{Arc, LazyLock, Mutex},
};

use axum::{
    Router,
    body::Body,
    extract::{FromRequestParts, Request},
    http::{StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use worker::send::{SendFuture, SendWrapper};

pub use crate::api::{
    notifications::{NotificationHub, Notify, UpdateType},
    push::{
        push_cipher_update, push_folder_update, push_logout, push_logout_and_unregister, push_user_update,
        register_push_device, unregister_push_device,
    },
};
use crate::db::{DbConn, models::User};

// Type aliases for API methods results
pub type ApiResult<T> = Result<T, crate::error::Error>;
pub type JsonResult = ApiResult<Json<Value>>;
pub type EmptyResult = ApiResult<()>;

/// All routes, mounted like upstream's `main.rs` does.
pub fn router() -> Router {
    static ROUTER: LazyLock<Router> = LazyLock::new(|| {
        Router::new()
            .nest("/api", core::routes())
            .nest("/identity", identity::routes())
            .nest("/icons", icons::routes())
            .nest("/notifications", notifications::routes())
            .merge(web::routes())
            .fallback(not_found)
    });
    ROUTER.clone()
}

/// Routes the request. Its body and Worker context are moved into request extensions first,
/// so extractors can read them from any argument position, like Rocket's guards.
pub async fn handle(req: worker::HttpRequest, ctx: worker::Context) -> Response {
    use tower_service::Service;

    let (mut parts, body) = req.into_parts();
    parts.extensions.insert(RequestBody(Arc::new(Mutex::new(Some(SendWrapper(body))))));
    parts.extensions.insert(Arc::new(ctx));
    match router().call(Request::from_parts(parts, Body::empty())).await {
        Ok(response) => response,
        Err(infallible) => match infallible {},
    }
}

async fn not_found(parts: Parts) -> Response {
    if parts.uri.path().starts_with("/api/") {
        // Upstream's `api_not_found` catcher
        return Json(json!({
            "error": {
                "code": 404,
                "reason": "Not Found",
                "description": "The requested resource could not be found."
            }
        }))
        .with_status(StatusCode::NOT_FOUND);
    }
    StatusCode::NOT_FOUND.into_response()
}

#[derive(Clone)]
struct RequestBody(Arc<Mutex<Option<SendWrapper<worker::Body>>>>);

/// Reads the request body, at most `limit` bytes.
async fn take_body(parts: &Parts, limit: usize) -> ApiResult<axum::body::Bytes> {
    let body = parts.extensions.get::<RequestBody>().and_then(|b| b.0.lock().ok()?.take());
    let Some(SendWrapper(body)) = body else {
        err!("Request body already read")
    };
    match axum::body::to_bytes(Body::new(body), limit).await {
        Ok(bytes) => Ok(bytes),
        Err(e) => err_code!("Unable to read the request body", e.to_string(), StatusCode::PAYLOAD_TOO_LARGE.as_u16()),
    }
}

// Same limits as upstream's Rocket configuration
const JSON_LIMIT: usize = 20 * 1024 * 1024;
const FORM_LIMIT: usize = 32 * 1024;

/// A JSON request body or response, like Rocket's `Json`.
pub struct Json<T>(pub T);

impl<T> Json<T> {
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for Json<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Serialize> Json<T> {
    fn with_status(self, status: StatusCode) -> Response {
        let mut response = self.into_response();
        *response.status_mut() = status;
        response
    }
}

impl<T: Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        match serde_json::to_vec(&self.0) {
            Ok(body) => ([(header::CONTENT_TYPE, "application/json")], body).into_response(),
            Err(e) => crate::Error::from(e).into_response(),
        }
    }
}

impl<T: DeserializeOwned, S: Send + Sync> FromRequestParts<S> for Json<T> {
    type Rejection = crate::Error;

    fn from_request_parts(parts: &mut Parts, _state: &S) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        SendFuture::new(async move {
            let body = take_body(parts, JSON_LIMIT).await?;
            match serde_json::from_slice(&body) {
                Ok(value) => Ok(Json(value)),
                Err(e) => err_code!("Error parsing JSON", e.to_string(), StatusCode::UNPROCESSABLE_ENTITY.as_u16()),
            }
        })
    }
}

/// A form request body, like Rocket's `Form`. Field names are matched case-insensitively.
pub struct Form<T>(pub T);

impl<T> Form<T> {
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T: DeserializeOwned, S: Send + Sync> FromRequestParts<S> for Form<T> {
    type Rejection = crate::Error;

    fn from_request_parts(parts: &mut Parts, _state: &S) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        SendFuture::new(async move {
            let body = take_body(parts, FORM_LIMIT).await?;
            let fields: Vec<(String, String)> = match serde_urlencoded::from_bytes(&body) {
                Ok(fields) => fields,
                Err(e) => err!("Error parsing form", e.to_string()),
            };
            let fields: Vec<(String, String)> = fields.into_iter().map(|(k, v)| (k.to_lowercase(), v)).collect();
            let encoded = serde_urlencoded::to_string(&fields).unwrap_or_default();
            match serde_urlencoded::from_str(&encoded) {
                Ok(value) => Ok(Form(value)),
                Err(e) => err_code!("Error parsing form", e.to_string(), StatusCode::UNPROCESSABLE_ENTITY.as_u16()),
            }
        })
    }
}

/// Lets ID types be route parameters, like upstream's `UuidFromParam`: `cipher_id: CipherId`
/// reads the `{cipher_id}` path segment, which must be a UUID.
macro_rules! uuid_from_param {
    ($($id:ty => $name:literal),+ $(,)?) => {$(
        impl<S: Send + Sync> axum::extract::FromRequestParts<S> for $id {
            type Rejection = axum::response::Response;

            async fn from_request_parts(
                parts: &mut axum::http::request::Parts,
                state: &S,
            ) -> Result<Self, Self::Rejection> {
                use axum::response::IntoResponse;

                let params = axum::extract::RawPathParams::from_request_parts(parts, state)
                    .await
                    .map_err(IntoResponse::into_response)?;
                match params.iter().find(|(name, _)| *name == $name) {
                    Some((_, value)) if uuid::Uuid::parse_str(value).is_ok() => Ok(Self::from(value.to_owned())),
                    _ => Err(axum::http::StatusCode::NOT_FOUND.into_response()),
                }
            }
        }
    )+};
}

uuid_from_param! {
    crate::db::models::CipherId => "cipher_id",
    crate::db::models::FolderId => "folder_id",
    crate::db::models::UserId => "user_id",
}

/// Lets arbitrary non-empty ID types be route parameters, like upstream's `IdFromParam`.
macro_rules! id_from_param {
    ($($id:ty => $name:literal),+ $(,)?) => {$(
        impl<S: Send + Sync> axum::extract::FromRequestParts<S> for $id {
            type Rejection = axum::response::Response;

            async fn from_request_parts(
                parts: &mut axum::http::request::Parts,
                state: &S,
            ) -> Result<Self, Self::Rejection> {
                use axum::response::IntoResponse;

                let params = axum::extract::RawPathParams::from_request_parts(parts, state)
                    .await
                    .map_err(IntoResponse::into_response)?;
                match params.iter().find(|(name, _)| *name == $name) {
                    Some((_, value))
                        if !value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') =>
                    {
                        Ok(Self::from(value.to_owned()))
                    }
                    _ => Err(axum::http::StatusCode::NOT_FOUND.into_response()),
                }
            }
        }
    )+};
}

id_from_param! {
    crate::db::models::DeviceId => "device_id",
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordOrOtpData {
    #[serde(alias = "MasterPasswordHash")]
    master_password_hash: Option<String>,
    otp: Option<String>,
}

impl PasswordOrOtpData {
    pub async fn validate(&self, user: &User, _delete_if_valid: bool, _conn: &DbConn) -> EmptyResult {
        match (self.master_password_hash.as_deref(), self.otp.as_deref()) {
            (Some(pw_hash), None) => {
                if !user.check_valid_password(pw_hash).await {
                    err!("Invalid password");
                }
            }
            (None, Some(_otp)) => {
                // Protected action OTP (email) is not ported yet
                err!("Protected action OTP is not supported yet");
            }
            _ => err!("No validation provided"),
        }
        Ok(())
    }
}

// Fetch all valid Master Password Policies and merge them into one with all trues and largest numbers as one policy
// Organization policies are not ported yet, so there are none.
pub(crate) fn master_password_policy(_user: &User, _conn: &DbConn) -> Value {
    let mut mpp_json = json!({});

    // NOTE: Upstream still uses PascalCase here for `Object`!
    mpp_json["Object"] = json!("masterPasswordPolicy");
    mpp_json
}

// Identity responses use PascalCase keys like upstream, some clients (Android) only read those
fn identity_master_password_policy(user: &User, conn: &DbConn) -> Value {
    match master_password_policy(user, conn) {
        Value::Object(policy) => Value::Object(
            policy
                .into_iter()
                .map(|(mut key, value)| {
                    if let Some(first) = key.get_mut(..1) {
                        first.make_ascii_uppercase();
                    }
                    (key, value)
                })
                .collect(),
        ),
        policy => policy,
    }
}
