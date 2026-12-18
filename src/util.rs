//
// Web Headers and caching
//
use std::{collections::HashMap, fmt, pin::Pin, str::FromStr};

use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, Method, Response, StatusCode, Uri, header},
};
use chrono::{DateTime, NaiveDateTime};
use futures_util::Stream;
use serde::de::{self, DeserializeOwned, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use crate::{CONFIG, config::SUPPORTED_FEATURE_FLAGS};

/// What upstream's `AppHeaders` and `Cors` fairings need from a request, taken before the
/// request is routed.
pub struct RequestInfo {
    path: String,
    method: Method,
    origin: Option<String>,
    request_headers: Option<HeaderValue>,
    request_method: Option<HeaderValue>,
}

impl RequestInfo {
    pub fn new<B>(req: &axum::http::Request<B>) -> Self {
        let headers = req.headers();
        Self {
            path: req.uri().path().to_owned(),
            method: req.method().clone(),
            origin: header_str(headers, "Origin").map(str::to_owned),
            request_headers: headers.get("Access-Control-Request-Headers").cloned(),
            request_method: headers.get("Access-Control-Request-Method").cloned(),
        }
    }

    pub fn is_head(&self) -> bool {
        self.method == Method::HEAD
    }

    // Check a request's `Origin` header against the list of allowed origins.
    // If a match exists, return it. Otherwise, return None.
    fn allowed_origin(&self) -> Option<&str> {
        let origin = self.origin.as_deref()?;
        let safari_extension_origin = "file://";
        let desktop_custom_file_origin = "bw-desktop-file://bundle";

        (origin == CONFIG.domain_origin() || origin == safari_extension_origin || origin == desktop_custom_file_origin)
            .then_some(origin)
    }

    /// The response to a CORS preflight request.
    pub fn preflight_response(&self) -> Option<Response<Body>> {
        if self.method != Method::OPTIONS {
            return None;
        }
        let mut res = Response::new(Body::empty());
        let headers = res.headers_mut();
        let empty = HeaderValue::from_static("");
        headers.insert("Access-Control-Allow-Methods", self.request_method.clone().unwrap_or_else(|| empty.clone()));
        headers.insert("Access-Control-Allow-Headers", self.request_headers.clone().unwrap_or(empty));
        headers.insert("Access-Control-Allow-Credentials", HeaderValue::from_static("true"));
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
        Some(res)
    }

    /// Whether a GET response on this path is intended to be publicly edge-cacheable by
    /// Cloudflare CDN when no `Origin` header is present (omitting `Vary: Origin`, which
    /// otherwise disables edge caching).
    fn is_public_cacheable_get(&self) -> bool {
        self.method == Method::GET
            && self.origin.is_none()
            && (self.path.starts_with("/icons/")
                || self.path == "/"
                || self.path == "/app-id.json"
                || self.path == "/.well-known/apple-app-site-association")
    }

    /// Port of upstream's `Cors` and `AppHeaders` fairings.
    pub fn finalize(&self, res: &mut Response<Body>) {
        if !self.is_public_cacheable_get() {
            res.headers_mut().append(header::VARY, HeaderValue::from_static("Origin"));
        }
        if let Some(origin) = self.allowed_origin().and_then(|o| HeaderValue::from_str(o).ok()) {
            res.headers_mut().insert("Access-Control-Allow-Origin", origin);
        }
        if res.status() == StatusCode::SWITCHING_PROTOCOLS {
            return;
        }

        let is_image = res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("image/"));
        let headers = res.headers_mut();

        // NOTE: When modifying or adding security headers be sure to also update the diagnostic checks in `src/static/admin/assets/admin.js`
        set(
            headers,
            "Permissions-Policy",
            "accelerometer=(), ambient-light-sensor=(), autoplay=(), battery=(), camera=(), display-capture=(), document-domain=(), encrypted-media=(), execution-while-not-rendered=(), execution-while-out-of-viewport=(), fullscreen=(), geolocation=(), gyroscope=(), keyboard-map=(), magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), screen-wake-lock=(), sync-xhr=(), usb=(), web-share=(), xr-spatial-tracking=()",
        );
        set(headers, "Referrer-Policy", "same-origin");
        set(headers, "X-Content-Type-Options", "nosniff");
        set(headers, "X-Robots-Tag", "noindex, nofollow");

        // Obsolete in modern browsers, unsafe (XS-Leak), and largely replaced by CSP
        set(headers, "X-XSS-Protection", "0");

        // The `Cross-Origin-Resource-Policy` header should not be set on images or on the `icon_external` route.
        // Otherwise some clients, like the Bitwarden Desktop, will fail to download the icons
        if !(is_image || self.path.starts_with("/icons/")) {
            set(headers, "Cross-Origin-Resource-Policy", "same-origin");
        }

        let csp = if is_image {
            // Prevent scripts, frames, objects, etc., from loading with images, mainly for SVG images, since these could contain JavaScript and other unsafe items.
            // Even though we sanitize SVG images before storing and viewing them, it's better to prevent allowing these elements.
            String::from(
                "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'none'; frame-src 'none'; object-src 'none'",
            )
        } else {
            let allowed_iframe_ancestors = CONFIG.allowed_iframe_ancestors();
            let allowed_connect_src = CONFIG.allowed_connect_src();
            let icon_service_csp = CONFIG._icon_service_csp();
            build_app_csp(&allowed_iframe_ancestors, &allowed_connect_src, &icon_service_csp)
        };
        let csp_header = HeaderValue::from_str(&csp).unwrap_or_else(|e| {
            error!("Invalid Content-Security-Policy header value ({e}); falling back to default CSP");
            HeaderValue::from_str(&build_app_csp("", "", "")).expect("base CSP is valid")
        });
        headers.insert("Content-Security-Policy", csp_header);
        set(headers, "X-Frame-Options", "SAMEORIGIN");

        // Disable cache unless otherwise specified
        if !headers.contains_key(header::CACHE_CONTROL) {
            set(headers, "Cache-Control", "no-cache, no-store, max-age=0");
        }
    }
}

fn build_app_csp(allowed_iframe_ancestors: &str, allowed_connect_src: &str, icon_service_csp: &str) -> String {
    [
        "default-src 'none'",
        "font-src 'self'",
        "manifest-src 'self'",
        "base-uri 'self'",
        "form-action 'self'",
        "media-src 'self'",
        "object-src 'self' blob:",
        "script-src 'self' 'wasm-unsafe-eval'",
        "style-src 'self' 'unsafe-inline'",
        "child-src 'self' https://*.duosecurity.com https://*.duofederal.com",
        "frame-src 'self' https://*.duosecurity.com https://*.duofederal.com",
        &format!(
            "frame-ancestors 'self' chrome-extension://nngceckbapebfimnlniiiahkandclblb chrome-extension://jbkfoedolllekgbhcbcoahefnbanhhlh moz-extension://* {allowed_iframe_ancestors}"
        ),
        &format!("img-src 'self' data: https://haveibeenpwned.com {icon_service_csp}"),
        &format!(
            "connect-src 'self' https://api.pwnedpasswords.com https://api.2fa.directory https://app.simplelogin.io/api/ https://app.addy.io/api/ https://api.fastmail.com/ https://api.forwardemail.net {allowed_connect_src}"
        ),
    ]
    .into_iter()
    .map(str::trim)
    .collect::<Vec<_>>()
    .join("; ")
}

fn set(headers: &mut HeaderMap, name: &'static str, value: &'static str) {
    headers.insert(name, HeaderValue::from_static(value));
}

pub fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// Returns the first non-empty value for query parameter `name`, matching the key ASCII case-insensitively.
pub fn query_param_ci(uri: &Uri, name: &str) -> Option<String> {
    let query = uri.query()?;
    serde_urlencoded::from_str::<Vec<(String, String)>>(query)
        .ok()?
        .into_iter()
        .find(|(k, v)| k.eq_ignore_ascii_case(name) && !v.is_empty())
        .map(|(_, v)| v)
}

//
// Logging, to the Workers console
//
struct ConsoleLogger;

impl log::Log for ConsoleLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let message = format!("[{}][{}] {}", record.target(), record.level(), record.args());
        #[cfg(target_arch = "wasm32")]
        match record.level() {
            log::Level::Error => worker::console_error!("{message}"),
            log::Level::Warn => worker::console_warn!("{message}"),
            log::Level::Info => worker::console_log!("{message}"),
            log::Level::Debug | log::Level::Trace => worker::console_debug!("{message}"),
        }
        #[cfg(not(target_arch = "wasm32"))]
        eprintln!("{message}");
    }

    fn flush(&self) {}
}

pub fn init_logging() {
    static LOGGER: ConsoleLogger = ConsoleLogger;
    if log::set_logger(&LOGGER).is_ok() {
        log::set_max_level(log::LevelFilter::Info);
    }
}

pub fn get_uuid() -> String {
    uuid::Builder::from_random_bytes(crate::crypto::get_random_bytes::<16>()).into_uuid().to_string()
}

pub fn get_display_size(size: i64) -> String {
    const UNITS: [&str; 6] = ["bytes", "KB", "MB", "GB", "TB", "PB"];

    #[expect(clippy::cast_precision_loss, reason = "Human-readable file size display only needs two decimals")]
    let mut size = size as f64;
    let mut unit_counter = 0;

    while size > 1024.0 && unit_counter < UNITS.len() - 1 {
        size /= 1024.0;
        unit_counter += 1;
    }

    format!("{size:.2} {}", UNITS[unit_counter])
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum NumberOrString {
    Number(i64),
    String(String),
}

impl NumberOrString {
    #[expect(clippy::wrong_self_convention, reason = "Same method name as upstream")]
    pub fn into_i32(&self) -> Result<i32, crate::Error> {
        use std::num::ParseIntError as PIE;
        match self {
            NumberOrString::Number(n) => {
                if let Ok(n) = i32::try_from(*n) {
                    Ok(n)
                } else {
                    err!("Number does not fit in i32")
                }
            }
            NumberOrString::String(s) => {
                s.parse().map_err(|e: PIE| crate::Error::new("Can't convert to number", e.to_string()))
            }
        }
    }

    #[expect(clippy::wrong_self_convention, reason = "Same method name as upstream")]
    pub fn into_i64(&self) -> Result<i64, crate::Error> {
        use std::num::ParseIntError as PIE;
        match self {
            NumberOrString::Number(n) => Ok(*n),
            NumberOrString::String(s) => {
                s.parse().map_err(|e: PIE| crate::Error::new("Can't convert to number", e.to_string()))
            }
        }
    }

    pub fn into_string(self) -> String {
        match self {
            NumberOrString::Number(n) => n.to_string(),
            NumberOrString::String(s) => s,
        }
    }
}

//
// String util methods
//
#[inline]
pub fn upcase_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        None => String::new(),
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
    }
}

#[inline]
pub fn lcase_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        None => String::new(),
        Some(f) => f.to_lowercase().collect::<String>() + c.as_str(),
    }
}

pub fn try_parse_string<S, T>(string: Option<S>) -> Option<T>
where
    S: AsRef<str>,
    T: FromStr,
{
    if let Some(Ok(value)) = string.map(|s| s.as_ref().parse::<T>()) {
        Some(value)
    } else {
        None
    }
}

//
// Date util methods
//

/// Formats a UTC-offset `NaiveDateTime` in the format used by Bitwarden API
/// responses with "date" fields (`CreationDate`, `RevisionDate`, etc.).
pub fn format_date(dt: &NaiveDateTime) -> String {
    dt.and_utc().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

/// Formats a UTC `NaiveDateTime` with the given `strftime` format string.
/// Workers always run in UTC, so `%Z` formats as `UTC`.
pub fn format_naive_datetime_local(dt: &NaiveDateTime, fmt: &str) -> String {
    dt.and_utc().format(fmt).to_string()
}

/// Validates and formats a RFC3339 timestamp
/// If parsing fails it will return the start of the unix datetime
pub fn validate_and_format_date(dt: &str) -> String {
    match DateTime::parse_from_rfc3339(dt) {
        Ok(dt) => dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
        _ => String::from("1970-01-01T00:00:00.000000Z"),
    }
}

/// Reads an outbound `worker::Response` body up to `max_bytes`, failing closed if either the
/// `Content-Length` header or streamed payload exceeds the cap.
pub async fn read_worker_response_bounded(
    resp: &mut worker::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, worker::Error> {
    if let Ok(Some(len_hdr)) = resp.headers().get("content-length")
        && let Ok(len) = len_hdr.trim().parse::<usize>()
    {
        if len > max_bytes {
            return Err(worker::Error::RustError("Response body exceeds size limit".to_owned()));
        }
        if len == 0 {
            return Ok(Vec::new());
        }
    }

    let mut stream = resp.stream()?;
    let mut buf = Vec::new();
    while let Some(chunk) = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)).await {
        let chunk = chunk?;
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(worker::Error::RustError("Response body exceeds size limit".to_owned()));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Returns true or false if an email address is valid or not
///
/// Rejects RFC 5322 display text, domain literals, whitespace, control
/// characters, and envelope-breaking punctuation so addresses are safe to use
/// verbatim in SMTP commands and MIME headers.
pub fn is_valid_email(email: &str) -> bool {
    if email.is_empty()
        || email.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\\'))
    {
        return false;
    }
    let options = email_address::Options::default().without_display_text().without_domain_literal();
    let Ok(email) = email_address::EmailAddress::parse_with_options(email, options) else {
        return false;
    };
    let Ok(email_url) = url::Url::parse(&format!("https://{}", email.domain())) else {
        return false;
    };
    email_url.domain().is_some()
        && email_url.path() == "/"
        && email_url.query().is_none()
        && email_url.fragment().is_none()
        && email_url.port().is_none()
        && email_url.username().is_empty()
}

//
// Deserialization methods
//
pub type JsonMap = serde_json::Map<String, Value>;

#[derive(Serialize, Deserialize)]
pub struct LowerCase<T: DeserializeOwned> {
    #[serde(deserialize_with = "lowercase_deserialize")]
    #[serde(flatten)]
    pub data: T,
}

impl Default for LowerCase<Value> {
    fn default() -> Self {
        Self {
            data: Value::Null,
        }
    }
}

// https://github.com/serde-rs/serde/issues/586
pub fn lowercase_deserialize<'de, T, D>(deserializer: D) -> Result<T, D::Error>
where
    T: DeserializeOwned,
    D: Deserializer<'de>,
{
    let d = deserializer.deserialize_any(LowerCaseVisitor)?;
    T::deserialize(d).map_err(de::Error::custom)
}

struct LowerCaseVisitor;

impl<'de> Visitor<'de> for LowerCaseVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an object or an array")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut result_map = JsonMap::new();

        while let Some((key, value)) = map.next_entry()? {
            result_map.insert(process_json_key(key), convert_json_key_lcase_first(value));
        }

        Ok(Value::Object(result_map))
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut result_seq = Vec::<Value>::new();

        while let Some(value) = seq.next_element()? {
            result_seq.push(convert_json_key_lcase_first(value));
        }

        Ok(Value::Array(result_seq))
    }
}

// Inner function to handle a special case for the 'ssn' key.
// This key is part of the Identity Cipher (Social Security Number)
fn process_json_key(key: &str) -> String {
    match key.to_lowercase().as_ref() {
        "ssn" => "ssn".into(),
        _ => lcase_first(key),
    }
}

pub fn deser_opt_nonempty_str<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: From<String>,
{
    use serde::Deserialize;
    Ok(Option::<String>::deserialize(deserializer)?.and_then(|s| {
        if s.is_empty() {
            None
        } else {
            Some(T::from(s))
        }
    }))
}

pub fn convert_json_key_lcase_first(src_json: Value) -> Value {
    match src_json {
        Value::Array(elm) => {
            let mut new_array: Vec<Value> = Vec::with_capacity(elm.len());

            for obj in elm {
                new_array.push(convert_json_key_lcase_first(obj));
            }
            Value::Array(new_array)
        }

        Value::Object(obj) => {
            let mut json_map = JsonMap::new();
            for (key, value) in obj {
                match (key, value) {
                    (key, Value::Object(elm)) => {
                        let inner_value = convert_json_key_lcase_first(Value::Object(elm));
                        json_map.insert(process_json_key(&key), inner_value);
                    }

                    (key, Value::Array(elm)) => {
                        let mut inner_array: Vec<Value> = Vec::with_capacity(elm.len());

                        for inner_obj in elm {
                            inner_array.push(convert_json_key_lcase_first(inner_obj));
                        }

                        json_map.insert(process_json_key(&key), Value::Array(inner_array));
                    }

                    (key, value) => {
                        json_map.insert(process_json_key(&key), value);
                    }
                }
            }

            Value::Object(json_map)
        }

        value => value,
    }
}

pub enum FeatureFlagFilter {
    ValidOnly,
    InvalidOnly,
}

/// Parses the experimental client feature flags string into a HashMap.
pub fn parse_experimental_client_feature_flags(
    experimental_client_feature_flags: &str,
    filter_mode: &FeatureFlagFilter,
) -> HashMap<String, bool> {
    experimental_client_feature_flags
        .split(',')
        .map(str::trim)
        .filter(|flag| !flag.is_empty())
        .filter(|flag| match filter_mode {
            FeatureFlagFilter::ValidOnly => SUPPORTED_FEATURE_FLAGS.contains(flag),
            FeatureFlagFilter::InvalidOnly => !SUPPORTED_FEATURE_FLAGS.contains(flag),
        })
        .map(|flag| (flag.to_owned(), true))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_size_formats_units() {
        assert_eq!(get_display_size(0), "0.00 bytes");
        assert_eq!(get_display_size(512), "512.00 bytes");
        assert_eq!(get_display_size(1024), "1024.00 bytes");
        assert_eq!(get_display_size(1536), "1.50 KB");
        assert_eq!(get_display_size(2 * 1024 * 1024), "2.00 MB");
    }

    #[test]
    fn number_or_string_parses_both_variants() {
        let num: NumberOrString = serde_json::from_str("42").unwrap();
        let str_num: NumberOrString = serde_json::from_str("\"42\"").unwrap();
        let bad: NumberOrString = serde_json::from_str("\"abc\"").unwrap();
        let huge: NumberOrString = serde_json::from_str("5000000000").unwrap();

        assert_eq!(num.into_i32().unwrap(), 42);
        assert_eq!(num.into_i64().unwrap(), 42);
        assert_eq!(str_num.into_i32().unwrap(), 42);
        assert_eq!(str_num.into_i64().unwrap(), 42);
        assert!(bad.into_i32().is_err());
        assert!(bad.into_i64().is_err());
        assert!(huge.into_i32().is_err());
        assert_eq!(huge.into_i64().unwrap(), 5_000_000_000);
    }

    #[test]
    fn query_param_ci_matches_case_insensitively() {
        let upper: Uri = "/anonymous-hub?Token=abc-123".parse().unwrap();
        assert_eq!(query_param_ci(&upper, "token").as_deref(), Some("abc-123"));
        let lower: Uri = "/anonymous-hub?foo=bar&token=xyz-789".parse().unwrap();
        assert_eq!(query_param_ci(&lower, "token").as_deref(), Some("xyz-789"));
        let empty: Uri = "/anonymous-hub?Token=".parse().unwrap();
        assert_eq!(query_param_ci(&empty, "token"), None);
    }

    #[test]
    fn is_valid_email_rejects_display_text_and_smtp_injection() {
        assert!(is_valid_email("alice@example.com"));
        assert!(is_valid_email("alice+tag@sub.example.com"));
        assert!(!is_valid_email("Alice <alice@example.com>"));
        assert!(!is_valid_email("attacker@example.com>\r\nRCPT TO:<victim@example.com>"));
        assert!(!is_valid_email("\"evil\\r\\n\"@example.com"));
        assert!(!is_valid_email("alice@[127.0.0.1]"));
        assert!(!is_valid_email("alice @example.com"));
        assert!(!is_valid_email("alice@example.com\n"));
        assert!(!is_valid_email("alice@example.com:25"));
    }

    #[test]
    fn public_cacheable_get_omits_vary_origin_only_when_safe() {
        crate::config::init_defaults_for_test();

        let make = |method: Method, path: &str, origin: Option<&str>| RequestInfo {
            method,
            path: path.to_owned(),
            origin: origin.map(str::to_owned),
            request_method: None,
            request_headers: None,
        };

        for path in ["/icons/example.com/icon.png", "/", "/app-id.json", "/.well-known/apple-app-site-association"] {
            let mut res = Response::new(Body::empty());
            make(Method::GET, path, None).finalize(&mut res);
            assert!(res.headers().get(header::VARY).is_none(), "expected no Vary header on GET {path}");
        }

        // Requests with an Origin header, non-GET methods, or API paths keep Vary: Origin
        for (method, path, origin) in [
            (Method::GET, "/icons/example.com/icon.png", Some("https://vault.example.com")),
            (Method::POST, "/", None),
            (Method::GET, "/api/sync", None),
        ] {
            let mut res = Response::new(Body::empty());
            make(method, path, origin).finalize(&mut res);
            assert_eq!(res.headers().get(header::VARY).and_then(|v| v.to_str().ok()), Some("Origin"));
        }
    }
}
