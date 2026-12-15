// Port of upstream's `ratelimit.rs`, with the Workers Rate Limiting binding in place of
// in-memory limiters. Limits are set in wrangler.jsonc, per client IP (and per user account
// for second-factor login verification attempts).
use std::net::IpAddr;

use crate::{Error, db::models::UserId};

async fn is_allowed(binding: &str, key: String) -> bool {
    let outcome = match crate::env().rate_limiter(binding) {
        Ok(limiter) => limiter.limit(key).await,
        Err(e) => Err(e),
    };
    // Rate limiting is a safeguard on top of the authentication, so don't fail requests when it's unavailable
    outcome.inspect_err(|e| warn!("Rate limiter {binding} is unavailable: {e}")).map_or(true, |outcome| outcome.success)
}

pub async fn check_limit_unauthenticated(ip: &IpAddr) -> Result<(), Error> {
    if is_allowed("UNAUTHENTICATED_RATELIMIT", ip.to_string()).await {
        Ok(())
    } else {
        err_code!("Too many requests", 429);
    }
}

pub async fn check_limit_login(ip: &IpAddr) -> Result<(), Error> {
    if is_allowed("LOGIN_RATELIMIT", ip.to_string()).await {
        Ok(())
    } else {
        err_code!("Too many login requests", 429);
    }
}

/// Per-account rate limit for second-factor verification attempts, independent of source IP.
pub async fn check_limit_login_2fa(user_id: &UserId) -> Result<(), Error> {
    if is_allowed("LOGIN_RATELIMIT", format!("2fa:{user_id}")).await {
        Ok(())
    } else {
        err_code!("Too many login requests", 429);
    }
}

/// Per-IP rate limit for `/admin` login attempts.
pub async fn check_limit_admin(ip: &IpAddr) -> Result<(), Error> {
    if is_allowed("LOGIN_RATELIMIT", format!("admin:{ip}")).await {
        Ok(())
    } else {
        err_code!("Too many admin login requests", 429);
    }
}
