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
mod ratelimit;
mod util;

use std::sync::OnceLock;

use axum::response::IntoResponse;
use worker::{Context, Env, HttpRequest, event};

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
async fn fetch(req: HttpRequest, env: Env, ctx: Context) -> worker::Result<axum::http::Response<axum::body::Body>> {
    ENV.get_or_init(|| {
        util::init_logging();
        env
    });

    if let Err(e) = config::init(req.uri()).and_then(|()| auth::initialize_keys()) {
        error!("{e:?}");
        return Ok(e.into_response());
    }

    let request = util::RequestInfo::new(&req);
    let mut response = match request.preflight_response() {
        Some(response) => response,
        None => api::handle(req, ctx).await,
    };
    request.finalize(&mut response);
    Ok(response)
}
