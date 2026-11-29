// Port of upstream's `ratelimit.rs`, with the Workers Rate Limiting binding in place of
// in-memory limiters. Limits are set in wrangler.jsonc, per client IP.
use std::net::IpAddr;

use crate::Error;

async fn is_allowed(binding: &str, ip: &IpAddr) -> bool {
    let outcome = match crate::env().rate_limiter(binding) {
        Ok(limiter) => limiter.limit(ip.to_string()).await,
        Err(e) => Err(e),
    };
    // Rate limiting is a safeguard on top of the authentication, so don't fail requests when it's unavailable
    outcome.inspect_err(|e| warn!("Rate limiter {binding} is unavailable: {e}")).map_or(true, |outcome| outcome.success)
}

pub async fn check_limit_unauthenticated(ip: &IpAddr) -> Result<(), Error> {
    if is_allowed("UNAUTHENTICATED_RATELIMIT", ip).await {
        Ok(())
    } else {
        err_code!("Too many requests", 429);
    }
}

pub async fn check_limit_login(ip: &IpAddr) -> Result<(), Error> {
    if is_allowed("LOGIN_RATELIMIT", ip).await {
        Ok(())
    } else {
        err_code!("Too many login requests", 429);
    }
}
