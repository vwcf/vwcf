//! vwcf: Vaultwarden on Cloudflare Workers.
//!
//! Ported files live at the same path as in upstream Vaultwarden and keep its names, so
//! upstream changes can be applied file by file. See CONTRIBUTING.md.

#[macro_use]
extern crate log;
#[macro_use]
extern crate serde;
#[macro_use]
extern crate serde_json;

#[macro_use]
mod error;
mod api;
mod auth;
mod config;
mod crypto;
mod db;
mod mail;
mod ratelimit;
mod storage;
mod util;

use std::sync::OnceLock;

use axum::response::IntoResponse;
use worker::{Context, Env, HttpRequest, ScheduleContext, ScheduledEvent, event};

pub use api::NotificationHub;
pub use config::CONFIG;
pub use error::{Error, MapResult};

/// The vwcf version, reported by `/api/version`.
pub const VERSION: Option<&str> = option_env!("CARGO_PKG_VERSION");

static ENV: OnceLock<Env> = OnceLock::new();

/// The Worker's bindings and variables. They are the same for every request of an isolate.
pub fn env() -> &'static Env {
    ENV.get().expect("The environment is set before handling a request")
}

#[event(fetch)]
async fn fetch(req: HttpRequest, env: Env, ctx: Context) -> worker::Result<worker::Response> {
    ENV.get_or_init(|| {
        util::init_logging();
        env
    });

    if let Err(e) = config::init(req.uri()).and_then(|()| auth::initialize_keys()) {
        error!("{e:?}");
        return Ok(worker::response_to_wasm(e.into_response())?.into());
    }

    let request = util::RequestInfo::new(&req);
    let mut response = match request.preflight_response() {
        Some(response) => response,
        None => api::handle(req, ctx).await,
    };
    request.finalize(&mut response);

    // Zero-copy streaming fast path for R2 object downloads (attachments and file Sends).
    if let Some(stream) = response.extensions_mut().remove::<storage::RawStreamBody>()
        && !request.is_head()
    {
        let headers = worker::Headers::new();
        for (name, value) in response.headers() {
            if let Ok(v) = value.to_str() {
                headers.append(name.as_str(), v)?;
            }
        }
        return Ok(worker::Response::from_body(worker::ResponseBody::Stream(stream.into_inner()))?
            .with_status(response.status().as_u16())
            .with_headers(headers));
    }

    Ok(worker::response_to_wasm(response)?.into())
}

#[event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    ENV.get_or_init(|| {
        util::init_logging();
        env
    });

    let config_ready = match config::init_for_scheduled() {
        Ok(ready) => ready,
        Err(e) => {
            error!("Error initializing config for scheduled run: {e:?}");
            false
        }
    };

    match db::DbConn::get() {
        Ok(conn) => {
            db::models::Send::purge(&conn).await;
            db::models::Cipher::purge_trash(&conn).await;
            db::models::AuthRequest::purge_expired_auth_requests(&conn).await;
            db::models::TwoFactorDuoContext::purge_expired_duo_contexts(&conn).await;
            let now = chrono::Utc::now().timestamp();
            db::models::TwoFactor::purge_expired_webauthn_challenges(
                now - api::core::two_factor::webauthn::WEBAUTHN_CHALLENGE_TTL_SECS,
                &conn,
            )
            .await;
            if let Some(email_ttl) = config::email_expiration_time_for_scheduled() {
                db::models::TwoFactor::purge_expired_email_challenges(now - email_ttl, &conn).await;
            }
            if config_ready {
                api::core::two_factor::send_incomplete_2fa_notifications(&conn).await;
            }
            if let Some(purge_ttl_secs) = config::incomplete_2fa_purge_ttl_secs_for_scheduled() {
                let stale_cutoff = chrono::Utc::now().naive_utc() - chrono::TimeDelta::seconds(purge_ttl_secs);
                db::models::TwoFactorIncomplete::purge_older_than(&stale_cutoff, &conn).await;
            }
        }
        Err(e) => error!("Error getting DB for scheduled purge: {e:?}"),
    }
}
