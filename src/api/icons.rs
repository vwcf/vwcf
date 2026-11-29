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
            if domain.len() > 253 {
                debug!("Domain validation error: '{domain}' exceeds 253 characters");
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

/// Like upstream's default `HTTP_REQUEST_BLOCK_NON_GLOBAL_IPS=true`, addresses of private networks are not
/// sent to the icon service.
fn should_block_host(host: &Host) -> bool {
    let ip = match host {
        Host::Ipv4(ip) => IpAddr::V4(*ip),
        Host::Ipv6(ip) => IpAddr::V6(*ip),
        Host::Domain(_) => return false,
    };
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64 // Shared address space, 100.64.0.0/10
        }
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unspecified() || ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}
