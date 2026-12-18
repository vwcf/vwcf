// Only the redirect to an external icon service (`ICON_SERVICE`) is ported. Downloading
// icons on the server (`ICON_SERVICE=internal`) is not.

use std::net::IpAddr;

use axum::{
    Router,
    extract::Path,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use url::Host;

use crate::CONFIG;

const ICON_CACHE_TTL: u32 = 2_592_000; // Upstream's default `ICON_CACHE_TTL`
const ICON_CACHE_NEGTTL: u32 = 259_200; // Upstream's default `ICON_CACHE_NEGTTL`

pub fn routes() -> Router {
    Router::new().route("/{host}/icon.png", get(icon_external))
}

fn cached(response: impl IntoResponse, ttl: u32) -> Response {
    ([(header::CACHE_CONTROL, format!("public, immutable, max-age={ttl}"))], response).into_response()
}

async fn icon_external(Path(host): Path<String>) -> Response {
    let Ok(host) = get_valid_host(&host) else {
        warn!("Invalid host: {}", host.escape_debug());
        return cached(StatusCode::NOT_FOUND, ICON_CACHE_NEGTTL);
    };

    if should_block_host(&host) {
        warn!("Blocked address: {host}");
        return cached(StatusCode::NOT_FOUND, ICON_CACHE_NEGTTL);
    }

    let url = CONFIG._icon_service_url().replace("{}", &host.to_string());
    let Ok(code) = StatusCode::from_u16(CONFIG.icon_redirect_code()) else {
        error!("Unexpected redirect code {}", CONFIG.icon_redirect_code());
        return cached(StatusCode::NOT_FOUND, ICON_CACHE_NEGTTL);
    };
    cached((code, [(header::LOCATION, url)]), ICON_CACHE_TTL)
}

// From upstream's `http_client.rs`
fn get_valid_host(host: &str) -> Result<Host, ()> {
    let Ok(host) = Host::parse(host) else {
        return Err(());
    };

    // Some extra checks to validate hosts
    match host {
        Host::Domain(ref domain) => {
            // Host::parse() does not verify length or all possible invalid characters
            // We do some extra checks here to prevent issues
            if domain.len() > 253 || !domain.contains('.') {
                debug!("Domain validation error: '{domain}' is single-label or exceeds 253 characters");
                return Err(());
            }
            if !domain.split('.').all(|label| {
                !label.is_empty()
                    // Labels can't be longer than 63 chars
                    && label.len() <= 63
                    // Labels are not allowed to start or end with a hyphen `-`
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    // Only ASCII Alphanumeric characters are allowed
                    // We already received a punycoded domain back, so no unicode should exists here
                    && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            }) {
                debug!(
                    "Domain validation error: '{domain}' labels contain invalid characters or exceed the maximum length"
                );
                return Err(());
            }
        }
        Host::Ipv4(_) | Host::Ipv6(_) => {}
    }

    Ok(host)
}

/// Like upstream's default `HTTP_REQUEST_BLOCK_NON_GLOBAL_IPS=true`, addresses of private networks
/// and reserved local domains are not sent to the icon service.
fn should_block_host(host: &Host) -> bool {
    let ip = match host {
        Host::Ipv4(ip) => IpAddr::V4(*ip),
        Host::Ipv6(ip) => IpAddr::V6(*ip),
        Host::Domain(domain) => {
            return domain.eq_ignore_ascii_case("localhost")
                || domain.rsplit('.').next().is_some_and(|tld| {
                    tld.eq_ignore_ascii_case("localhost")
                        || tld.eq_ignore_ascii_case("local")
                        || tld.eq_ignore_ascii_case("internal")
                        || tld.eq_ignore_ascii_case("arpa")
                });
        }
    };
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_multicast()
                || octets[0] == 0 // "This network", 0.0.0.0/8
                || (octets[0] == 100 && (octets[1] & 0xc0) == 64) // Shared address space, 100.64.0.0/10
                || (octets[0] == 198 && (octets[1] & 0xfe) == 18) // Benchmarking, 198.18.0.0/15
                || octets[0] >= 240 // Reserved, 240.0.0.0/4
        }
        IpAddr::V6(ip) => {
            let segs = ip.segments();
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
                || (segs[0] == 0x2001 && segs[1] == 0x0db8) // Documentation, 2001:db8::/32
                || (segs[0] == 0x0064 && segs[1] == 0xff9b) // NAT64, 64:ff9b::/96
                || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0) // Discard, 100::/64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_host_validation_blocks_local_and_non_global_targets() {
        assert!(get_valid_host("localhost").is_err());
        assert!(get_valid_host("metadata").is_err());
        assert!(get_valid_host("example.com").is_ok());

        for blocked in [
            "foo.localhost",
            "printer.local",
            "metadata.google.internal",
            "1.0.0.127.in-addr.arpa",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "[::1]",
            "[ff02::1]",
            "[2001:db8::1]",
            "[64:ff9b::10.0.0.1]",
        ] {
            let host = get_valid_host(blocked).unwrap_or_else(|()| panic!("parse failed for {blocked}"));
            assert!(should_block_host(&host), "expected {blocked} to be blocked");
        }

        let public_v4 = get_valid_host("1.1.1.1").unwrap();
        assert!(!should_block_host(&public_v4));
        let public_domain = get_valid_host("example.com").unwrap();
        assert!(!should_block_host(&public_domain));
    }
}
