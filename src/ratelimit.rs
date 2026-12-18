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

/// Normalizes client IPs into rate-limit bucket keys: IPv4 (including IPv4-mapped IPv6) uses the
/// exact `/32` address, while global IPv6 addresses are grouped by `/64` prefix so rotating host
/// identifiers within a single allocation cannot bypass per-IP limits.
fn normalize_ip_key(ip: &IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

pub async fn check_limit_unauthenticated(ip: &IpAddr) -> Result<(), Error> {
    if is_allowed("UNAUTHENTICATED_RATELIMIT", normalize_ip_key(ip)).await {
        Ok(())
    } else {
        err_code!("Too many requests", 429);
    }
}

pub async fn check_limit_login(ip: &IpAddr) -> Result<(), Error> {
    if is_allowed("LOGIN_RATELIMIT", normalize_ip_key(ip)).await {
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

/// Per-account rate limit for authenticated password/OTP verification endpoints, limiting both
/// brute-force attempts and server-side PBKDF2 CPU consumption.
pub async fn check_limit_user_password(user_id: &UserId) -> Result<(), Error> {
    if is_allowed("UNAUTHENTICATED_RATELIMIT", format!("pw:{user_id}")).await {
        Ok(())
    } else {
        err_code!("Too many requests", 429);
    }
}

/// Per-IP rate limit for unauthenticated email-sending endpoints (password hint, delete-recover,
/// registration verification email), tighter than the general unauthenticated bucket.
pub async fn check_limit_email_ip(ip: &IpAddr) -> Result<(), Error> {
    if is_allowed("LOGIN_RATELIMIT", format!("mail:ip:{}", normalize_ip_key(ip))).await {
        Ok(())
    } else {
        err_code!("Too many requests", 429);
    }
}

/// Per-recipient rate limit for outbound emails so distributed IPs or authenticated accounts
/// cannot bomb a single email address.
pub async fn check_limit_email_recipient(email: &str) -> Result<(), Error> {
    if is_allowed("LOGIN_RATELIMIT", format!("mail:to:{}", email.trim().to_lowercase())).await {
        Ok(())
    } else {
        err_code!("Too many requests", 429);
    }
}

/// Per-account rate limit for heavy or outbound-calling authenticated endpoints (bulk vault
/// imports, verification emails, 2FA provider activations).
pub async fn check_limit_user_action(action: &str, user_id: &UserId) -> Result<(), Error> {
    if is_allowed("LOGIN_RATELIMIT", format!("{action}:{user_id}")).await {
        Ok(())
    } else {
        err_code!("Too many requests", 429);
    }
}

/// Per-account rate limit for R2 file upload endpoints to bound aborted multipart Class A ops.
pub async fn check_limit_user_upload(user_id: &UserId) -> Result<(), Error> {
    if is_allowed("UNAUTHENTICATED_RATELIMIT", format!("upload:{user_id}")).await {
        Ok(())
    } else {
        err_code!("Too many requests", 429);
    }
}

/// Per-IP and global rate limit for `/admin` login attempts.
pub async fn check_limit_admin(ip: &IpAddr) -> Result<(), Error> {
    let ip_ok = is_allowed("LOGIN_RATELIMIT", format!("admin:{}", normalize_ip_key(ip))).await;
    let global_ok = is_allowed("LOGIN_RATELIMIT", "admin:global".to_owned()).await;
    if ip_ok && global_ok {
        Ok(())
    } else {
        err_code!("Too many admin login requests", 429);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_ip_key_groups_ipv6_by_64_and_canonicalizes_mapped_v4() {
        assert_eq!(normalize_ip_key(&"203.0.113.5".parse().unwrap()), "203.0.113.5");
        assert_eq!(normalize_ip_key(&"::ffff:203.0.113.5".parse().unwrap()), "203.0.113.5");
        assert_eq!(normalize_ip_key(&"2001:db8:abcd:12::1".parse().unwrap()), "2001:db8:abcd:12::/64");
        assert_eq!(normalize_ip_key(&"2001:db8:abcd:12:ffff:ffff:ffff:ffff".parse().unwrap()), "2001:db8:abcd:12::/64");
    }
}
