//! Port of upstream's `config.rs`.
//!
//! Settings are read from the Worker's variables and secrets, which use the same names as
//! Vaultwarden's environment variables (`SIGNUPS_ALLOWED`, `DOMAIN`, ...). They are loaded
//! once per isolate. Settings for features vwcf does not support yet are fixed to "off".

use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::{LazyLock, OnceLock},
};

use axum::http::Uri;
use handlebars::{Context, Handlebars, Helper, HelperResult, Output, RenderContext, RenderErrorReason, Renderable};
use url::{Host, Url};

use crate::{error::Error, util::is_valid_email};

pub static CONFIG: Config = Config {
    items: OnceLock::new(),
};

pub struct Config {
    items: OnceLock<ConfigItems>,
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

fn auto_detect_domain(uri: &Uri) -> String {
    let authority = uri.authority().map_or("", axum::http::uri::Authority::as_str);
    let host = uri.authority().map_or("", axum::http::uri::Authority::host);
    // Force HTTPS for non-loopback hosts so an initial plain-HTTP probe cannot poison DOMAIN.
    let scheme = if is_loopback_host(host) {
        uri.scheme_str().unwrap_or("https")
    } else {
        "https"
    };
    format!("{scheme}://{authority}")
}

#[cfg(test)]
pub(crate) fn init_defaults_for_test() {
    let mut items = tests::default_items();
    items.domain = "https://vault.example.com".to_owned();
    CONFIG.items.set(items).ok();
}

/// Minimal push-relay configuration readable either from initialized `CONFIG` or directly from
/// `worker::Env` (e.g. when a Durable Object wakes on `alarm()` before any HTTP request).
#[derive(Clone)]
pub(crate) struct PushRelayConfig {
    pub relay_uri: String,
    pub identity_uri: String,
    pub installation_id: String,
    pub installation_key: String,
}

pub(crate) fn push_relay_config(env: &worker::Env) -> Option<PushRelayConfig> {
    if let Some(items) = CONFIG.items.get() {
        return items.push_enabled.then(|| PushRelayConfig {
            relay_uri: items.push_relay_uri.clone(),
            identity_uri: items.push_identity_uri.clone(),
            installation_id: items.push_installation_id.clone(),
            installation_key: items.push_installation_key.clone(),
        });
    }
    let mut items = ConfigItems::load(env).ok()?;
    if !items.push_enabled {
        return None;
    }
    trim_in_place(&mut items.push_relay_uri, true);
    trim_in_place(&mut items.push_identity_uri, true);
    trim_in_place(&mut items.push_installation_id, false);
    trim_in_place(&mut items.push_installation_key, false);
    if items.push_installation_id.is_empty() || items.push_installation_key.is_empty() {
        return None;
    }
    Some(PushRelayConfig {
        relay_uri: items.push_relay_uri,
        identity_uri: items.push_identity_uri,
        installation_id: items.push_installation_id,
        installation_key: items.push_installation_key,
    })
}

/// Loads the configuration on the first request. Without `DOMAIN`, the origin of that
/// request is used, which is the URL the Worker is reached at.
pub fn init(uri: &Uri) -> Result<(), Error> {
    if CONFIG.items.get().is_none() {
        let mut items = ConfigItems::load(crate::env())?;
        if items.domain.is_empty() {
            items.domain = auto_detect_domain(uri);
        } else {
            items.domain_set = true;
        }
        finalize_and_store_config(items)?;
    }
    Ok(())
}

/// Initializes configuration during a scheduled cron run when `DOMAIN` is configured.
/// Returns `Ok(false)` if `CONFIG` is not yet initialized and `DOMAIN` is unset, so the
/// isolate waits for an HTTP request to supply the Worker's origin instead of caching an empty URL.
pub fn init_for_scheduled() -> Result<bool, Error> {
    if CONFIG.items.get().is_some() {
        return Ok(true);
    }
    let mut items = ConfigItems::load(crate::env())?;
    if items.domain.is_empty() {
        return Ok(false);
    }
    items.domain_set = true;
    finalize_and_store_config(items)?;
    Ok(true)
}

/// Reads `EMAIL_EXPIRATION_TIME` for scheduled challenge purging even when `DOMAIN` is unset.
/// Returns `None` if the configured env var is invalid so email challenges are not purged early.
pub fn email_expiration_time_for_scheduled() -> Option<i64> {
    if let Some(items) = CONFIG.items.get() {
        return Some(i64::from(items.email_expiration_time));
    }
    match get_env::<u32>(crate::env(), "email_expiration_time") {
        Ok(Some(v)) if v >= 1 => Some(i64::from(v)),
        Ok(None) => Some(600),
        Ok(Some(_)) | Err(_) => None,
    }
}

/// Computes the stale purge TTL (in seconds) for `twofactor_incomplete` rows, ensuring it is never
/// shorter than the configured incomplete-2FA notification delay or email 2FA expiration window.
pub fn incomplete_2fa_purge_ttl_secs_for_scheduled() -> Option<i64> {
    let email_ttl = email_expiration_time_for_scheduled()?;
    let incomplete_mins = if let Some(items) = CONFIG.items.get() {
        i64::from(items.incomplete_2fa_time_limit)
    } else {
        match get_env::<u32>(crate::env(), "incomplete_2fa_time_limit") {
            Ok(Some(v)) => i64::from(v),
            Ok(None) => 3,
            Err(_) => return None,
        }
    };
    let active_window = incomplete_mins.saturating_mul(60).max(email_ttl);
    // Keep at least 24 hours, or active_window + 1 hour buffer when configured windows exceed 23h.
    Some(active_window.saturating_add(3600).max(24 * 3600))
}

/// Reads `TRASH_AUTO_DELETE_DAYS` for scheduled trash purging even when `DOMAIN` is unset.
/// Returns `None` if unset, `0`, or invalid so trashed ciphers are never purged unexpectedly.
pub fn trash_auto_delete_days_for_scheduled() -> Option<u16> {
    if let Some(items) = CONFIG.items.get() {
        return items.trash_auto_delete_days.filter(|&d| d != 0);
    }
    match get_env::<Option<u16>>(crate::env(), "trash_auto_delete_days") {
        Ok(Some(Some(d))) if d != 0 => Some(d),
        Ok(Some(_) | None) => None,
        Err(e) => {
            error!("Invalid TRASH_AUTO_DELETE_DAYS for scheduled run: {e:?}");
            None
        }
    }
}

fn finalize_and_store_config(mut items: ConfigItems) -> Result<(), Error> {
    items.domain.truncate(items.domain.trim_end_matches('/').len());
    items.signups_domains_whitelist = items.signups_domains_whitelist.trim().to_lowercase();
    trim_opt_in_place(&mut items.admin_token, false);
    trim_opt_in_place(&mut items.hibp_api_key, false);
    trim_in_place(&mut items.invitation_org_name, false);
    trim_in_place(&mut items.push_relay_uri, true);
    trim_in_place(&mut items.push_identity_uri, true);
    trim_in_place(&mut items.push_installation_id, false);
    trim_in_place(&mut items.push_installation_key, false);
    trim_opt_in_place(&mut items.yubico_client_id, false);
    trim_opt_in_place(&mut items.yubico_secret_key, false);
    trim_opt_in_place(&mut items.yubico_server, true);
    trim_opt_in_place(&mut items.duo_ikey, false);
    trim_opt_in_place(&mut items.duo_skey, false);
    trim_opt_in_place(&mut items.duo_host, false);
    trim_opt_in_place(&mut items.smtp_host, false);
    items.smtp_security = items.smtp_security.trim().to_lowercase();
    trim_in_place(&mut items.smtp_from, false);
    trim_in_place(&mut items.smtp_from_name, false);
    trim_opt_in_place(&mut items.smtp_username, false);
    trim_opt_in_place(&mut items.smtp_auth_mechanism, false);
    trim_opt_in_place(&mut items.helo_name, false);
    items.smtp_port = items.smtp_port_override.unwrap_or_else(|| default_smtp_port(&items.smtp_security));
    let has_mail = items.has_mail_transport();
    items.enable_email_2fa = items.enable_email_2fa_override.unwrap_or(has_mail);
    validate_config(&items)?;
    // Another request of this isolate may have finished loading first, with the same values
    CONFIG.items.set(items).ok();
    Ok(())
}

fn default_smtp_port(security: &str) -> u16 {
    if security == "force_tls" {
        465
    } else if security == "starttls" {
        587
    } else {
        25
    }
}

fn trim_in_place(s: &mut String, strip_trailing_slash: bool) {
    let end = if strip_trailing_slash {
        s.trim_end().trim_end_matches('/').len()
    } else {
        s.trim_end().len()
    };
    s.truncate(end);
    let lead = s.len() - s.trim_start().len();
    if lead > 0 {
        s.drain(..lead);
    }
}

fn trim_opt_in_place(opt: &mut Option<String>, strip_trailing_slash: bool) {
    if let Some(s) = opt {
        trim_in_place(s, strip_trailing_slash);
        if s.is_empty() {
            *opt = None;
        }
    }
}

trait ConfigValue: Sized {
    fn parse(value: &str) -> Option<Self>;
}

impl ConfigValue for String {
    fn parse(value: &str) -> Option<Self> {
        Some(value.to_owned())
    }
}

impl ConfigValue for bool {
    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        }
    }
}

macro_rules! number_config_value {
    ($($ty:ty),+) => {$(
        impl ConfigValue for $ty {
            fn parse(value: &str) -> Option<Self> {
                value.trim().parse().ok()
            }
        }
    )+};
}
number_config_value!(i32, i64, u8, u16, u32);

impl<T: ConfigValue> ConfigValue for Option<T> {
    fn parse(value: &str) -> Option<Self> {
        if value.trim().is_empty() {
            Some(None)
        } else {
            T::parse(value).map(Some)
        }
    }
}

macro_rules! make_config {
    ( $( $(#[doc = $doc:literal])+ $name:ident : $ty:ty = $default:expr; )+ ) => {
        struct ConfigItems {
            domain_set: bool,
            email_binding: bool,
            smtp_port_override: Option<u16>,
            smtp_port: u16,
            enable_email_2fa_override: Option<bool>,
            enable_email_2fa: bool,
            $( $name: $ty, )+
        }

        impl Default for ConfigItems {
            fn default() -> Self {
                Self {
                    domain_set: false,
                    email_binding: false,
                    smtp_port_override: None,
                    smtp_port: 587,
                    enable_email_2fa_override: None,
                    enable_email_2fa: false,
                    $( $name: $default, )+
                }
            }
        }

        impl ConfigItems {
            fn load(env: &worker::Env) -> Result<Self, Error> {
                #[cfg(target_arch = "wasm32")]
                let email_binding = env.send_email("EMAIL").is_ok();
                #[cfg(not(target_arch = "wasm32"))]
                let email_binding = false;

                Ok(Self {
                    domain_set: false,
                    email_binding,
                    smtp_port_override: get_env::<Option<u16>>(env, "smtp_port")?.flatten(),
                    smtp_port: 587,
                    enable_email_2fa_override: get_env::<Option<bool>>(env, "_enable_email_2fa")?.flatten(),
                    enable_email_2fa: false,
                    $( $name: get_env(env, stringify!($name))?.unwrap_or_else(|| $default), )+
                })
            }

            fn has_mail_transport(&self) -> bool {
                self._enable_smtp && (self.smtp_host.is_some() || self.email_binding)
            }
        }

        impl Config {
            fn items(&self) -> &ConfigItems {
                #[cfg(test)]
                {
                    self.items.get_or_init(ConfigItems::default)
                }
                #[cfg(not(test))]
                {
                    self.items.get().expect("The configuration is loaded before handling a request")
                }
            }

            $(
                $(#[doc = $doc])+
                pub fn $name(&self) -> $ty {
                    self.items().$name.clone()
                }
            )+
        }
    };
}

/// Reads a variable or secret by its upper case name.
fn get_env<T: ConfigValue>(env: &worker::Env, name: &str) -> Result<Option<T>, Error> {
    let key = name.to_uppercase();
    let Some(value) = env.var(&key).or_else(|_| env.secret(&key)).ok().map(|v| v.to_string()) else {
        return Ok(None);
    };
    let Some(value) = T::parse(&value) else {
        err!(format!("`{key}` has an invalid value"))
    };
    Ok(Some(value))
}

make_config! {
    /// Domain URL |> The URL used to access the server, including 'https://'. Defaults to the URL of the Worker.
    domain:                 String = String::new();
    /// Admin token |> Token used to access the `/admin` panel (plaintext secret or Argon2 PHC string). Unset disables the admin panel.
    admin_token:            Option<String> = None;
    /// Disable admin token |> Allow access to `/admin` without an admin token (use only when protected externally, e.g. Cloudflare Access).
    disable_admin_token:    bool = false;
    /// Admin session lifetime (minutes) |> How many minutes an admin panel session cookie remains valid (min 1).
    admin_session_lifetime: u16 = 20;
    /// Allow new signups |> Controls whether new users can register
    signups_allowed:        bool = true;
    /// Allow invitations |> Controls whether invited users can register when `SIGNUPS_ALLOWED` is `false`.
    invitations_allowed:    bool = true;
    /// Invitation organization name |> Organization name shown in admin invitation emails.
    invitation_org_name:    String = "Vaultwarden".to_owned();
    /// Email domain whitelist |> Allow signups only from this list of comma-separated domains, even when signups are otherwise disabled
    signups_domains_whitelist: String = String::new();
    /// Require email verification on signups |> Requires verifying email before registration finishes or logging in when mail is enabled.
    signups_verify:         bool = false;
    /// Verification email resend interval (seconds) |> Automatically resend verification email on login attempt after this many seconds.
    signups_verify_resend_time: u32 = 3_600;
    /// Verification email resend limit |> Max automatic verification emails sent on login attempts (0 means no limit).
    signups_verify_resend_limit: u16 = 6;
    /// Invitation expiration (hours) |> Number of hours before email verification and account deletion recovery links expire (min 1).
    invitation_expiration_hours: u32 = 120;
    /// Allow email change |> Controls whether users can change their email address.
    email_change_allowed:   bool = true;
    /// Require new device emails |> If enabled, login fails when the new-device notification email cannot be sent.
    require_device_email:   bool = false;
    /// Incomplete 2FA notification delay (minutes) |> Minutes before an abandoned 2FA login triggers an email alert (0 disables).
    incomplete_2fa_time_limit: u16 = 3;
    /// Show password hints without email |> When mail is disabled, return the password hint directly in the API response.
    show_password_hint:     bool = false;
    /// Enable mail |> Master toggle for outbound email (both SMTP and Cloudflare Email Service binding).
    _enable_smtp:           bool = true;
    /// SMTP host |> Hostname of the SMTP server to connect to over Workers TCP sockets.
    smtp_host:              Option<String> = None;
    /// SMTP security |> `"starttls"` (default, port 587), `"force_tls"` (implicit TLS, port 465), or `"off"` (plain TCP, port 25).
    smtp_security:          String = "starttls".to_owned();
    /// From email address |> Sender email address used for all outgoing emails (required for SMTP and Cloudflare Email Service).
    smtp_from:              String = String::new();
    /// From display name |> Sender display name used in outgoing emails.
    smtp_from_name:         String = "Vaultwarden".to_owned();
    /// SMTP username |> Username for SMTP authentication (must be paired with `SMTP_PASSWORD`).
    smtp_username:          Option<String> = None;
    /// SMTP password |> Password for SMTP authentication (must be paired with `SMTP_USERNAME`).
    smtp_password:          Option<String> = None;
    /// SMTP auth mechanisms |> Comma-separated list from `Plain`, `Login`, `Xoauth2`. Defaults to `Plain,Login`.
    smtp_auth_mechanism:    Option<String> = None;
    /// SMTP timeout (seconds) |> Connection and command timeout in seconds for SMTP sessions.
    smtp_timeout:           u16 = 15;
    /// EHLO domain name |> Domain sent in the SMTP `EHLO` command. Defaults to the `DOMAIN` hostname.
    helo_name:              Option<String> = None;
    /// Embed images in emails |> Attach header/footer logos as inline `cid:` attachments instead of linking to `/vw_static/`.
    smtp_embed_images:      bool = true;
    /// Email 2FA / OTP token size |> Number of digits in email verification tokens (min 6).
    email_token_size:       u8 = 6;
    /// Email 2FA / OTP expiration (seconds) |> Maximum lifetime in seconds for an email 2FA or protected-action OTP code.
    email_expiration_time:  u32 = 600;
    /// Email 2FA / OTP attempts limit |> Max wrong code attempts before the token is invalidated.
    email_attempts_limit:   u8 = 3;
    /// Password iterations |> Number of server-side passwords hashing iterations for the password hash.
    /// The default for new users. If changed, it will be updated during login for existing users.
    /// Upstream defaults to 600000; vwcf defaults to 100000, the most the Workers runtime hashes natively.
    password_iterations:    i32 = 100_000;
    /// HIBP API key |> HaveIBeenPwned API key, request at https://haveibeenpwned.com/API/Key
    hibp_api_key:           Option<String> = None;
    /// Disable 2FA remember |> Disables the option to remember 2FA login for a device.
    disable_2fa_remember:   bool = false;
    /// 2FA remember duration (days) |> Number of days a remembered 2FA device stays valid (1..=90).
    two_factor_remember_days: i64 = 30;
    /// Disable authenticator time drifted codes to be valid |> Enabling this only allows the current TOTP code to be valid.
    authenticator_disable_time_drift: bool = false;
    /// Enable Yubico OTP |> Controls whether YubiKey OTP two-step login is enabled when credentials are set.
    _enable_yubico:         bool = true;
    /// Yubico Client ID |> Client ID for YubiKey OTP verification (https://upgrade.yubico.com/getapikey/).
    yubico_client_id:       Option<String> = None;
    /// Yubico Secret Key |> Secret key for YubiKey OTP verification.
    yubico_secret_key:      Option<String> = None;
    /// Yubico Server |> Custom Yubico OTP validation server URL.
    yubico_server:          Option<String> = None;
    /// Enable global Duo |> Controls whether global Duo credentials are enabled.
    _enable_duo:            bool = true;
    /// Duo Client ID (IKEY) |> Global Duo Web SDK v4 Client ID.
    duo_ikey:               Option<String> = None;
    /// Duo Client Secret (SKEY) |> Global Duo Web SDK v4 Client Secret.
    duo_skey:               Option<String> = None;
    /// Duo API Hostname |> Global Duo API hostname (e.g. `api-xxxxxxxx.duosecurity.com`).
    duo_host:               Option<String> = None;
    /// Allow password hints |> Controls whether users can set or show password hints. This setting applies globally to all users.
    password_hints_allowed: bool = true;
    /// Allow Sends |> Controls whether users are allowed to create Bitwarden Sends.
    sends_allowed:          bool = true;
    /// Per-user attachment storage limit (KB) |> Max kilobytes of attachment storage allowed per user. Set to 0 to disable attachments.
    user_attachment_limit:  Option<i64> = None;
    /// Per-user Send storage limit (KB) |> Max kilobytes of Send file storage allowed per user. Set to 0 to disable file Sends.
    user_send_limit:        Option<i64> = None;
    /// Enable WebSocket notifications |> Controls whether clients can connect to `/notifications/hub` for live sync.
    enable_websocket:       bool = true;
    /// Enable push notifications |> Enable mobile push notifications through Bitwarden's push relay service.
    push_enabled:           bool = false;
    /// Push relay URI |> Base URL for the Bitwarden push relay (`https://push.bitwarden.com` or `https://push.bitwarden.eu`).
    push_relay_uri:         String = "https://push.bitwarden.com".to_owned();
    /// Push identity URI |> Base URL for the Bitwarden identity server (`https://identity.bitwarden.com` or `https://identity.bitwarden.eu`).
    push_identity_uri:      String = "https://identity.bitwarden.com".to_owned();
    /// Push installation ID |> Installation ID from https://bitwarden.com/host/ (or https://bitwarden.eu/host/).
    push_installation_id:   String = String::new();
    /// Push installation key |> Installation key from https://bitwarden.com/host/ (or https://bitwarden.eu/host/).
    push_installation_key:  String = String::new();
    /// Control whether clients onboarding interstitials are suppressed |> post-login welcome dialogs, extension install prompts, setup extension redirects, and premium upsell modals
    client_suppress_onboarding: bool = true;
    /// Fill Assist Rules URL |> HTTPS URL for the server-wide Fill Assist rules feed base directory.
    fill_assist_rules_url:  String = "https://fillassist.bitwarden.com".to_owned();
    /// Icon service |> The predefined icon services are: bitwarden, duckduckgo, google.
    /// To specify a custom icon service, set a URL template with exactly one instance of `{}`,
    /// which is replaced with the domain. For example: `https://icon.example.com/domain/{}`.
    icon_service:           String = "bitwarden".to_owned();
    /// Icon redirect code |> The HTTP status code to use for redirects to an external icon service.
    /// The supported codes are 301 (legacy permanent), 302 (legacy temporary), 307 (temporary), and 308 (permanent).
    icon_redirect_code:     u16 = 302;
    /// Customize the enabled feature flags on the clients |> This is a comma separated list of feature flags to enable.
    experimental_client_feature_flags: String = String::new();
    /// Increase note size limit (Know the risks!) |> Sets the secure note size limit to 100_000 instead of the default 10_000.
    increase_note_size_limit: bool = false;
    /// Trash auto-delete days |> Number of days to wait before permanently deleting trashed items (unset or 0 disables).
    trash_auto_delete_days: Option<u16> = None;
    /// Allowed iframe ancestors |> Additional CSP `frame-ancestors` values, space-separated.
    allowed_iframe_ancestors: String = String::new();
    /// Allowed connect-src |> Additional CSP `connect-src` values, space-separated.
    allowed_connect_src:    String = String::new();
}

impl Config {
    /// Domain Set |> Indicates if the domain is set by the admin. Otherwise the URL of the Worker is used.
    pub fn domain_set(&self) -> bool {
        self.items().domain_set
    }

    /// Domain origin |> Domain URL origin (in https://example.com:8443/path, https://example.com:8443 is the origin)
    pub fn domain_origin(&self) -> String {
        extract_url_origin(&self.items().domain)
    }

    /// Domain path |> Domain URL path (in https://example.com:8443/path, /path is the path)
    pub fn domain_path(&self) -> String {
        extract_url_path(&self.items().domain)
    }

    pub fn _icon_service_url(&self) -> String {
        generate_icon_service_url(&self.items().icon_service)
    }

    pub fn _icon_service_csp(&self) -> String {
        generate_icon_service_csp(&self.items().icon_service, &self._icon_service_url())
    }

    pub fn _max_note_size(&self) -> usize {
        if self.items().increase_note_size_limit {
            100_000
        } else {
            10_000
        }
    }

    pub fn is_webauthn_2fa_supported(&self) -> bool {
        Url::parse(&self.domain()).ok().and_then(|u| u.domain().map(|_| ())).is_some()
    }

    pub fn smtp_port(&self) -> u16 {
        self.items().smtp_port
    }

    pub fn email_binding_available(&self) -> bool {
        self.items().email_binding
    }

    pub fn mail_enabled(&self) -> bool {
        self.items().has_mail_transport()
    }

    pub fn _enable_email_2fa(&self) -> bool {
        self.items().enable_email_2fa
    }

    pub fn _smtp_img_src(&self) -> String {
        generate_smtp_img_src(self.items().smtp_embed_images, &self.items().domain)
    }

    pub fn is_admin_token_set(&self) -> bool {
        self.items().admin_token.as_ref().is_some_and(|t| !t.is_empty())
    }

    pub fn is_admin_enabled(&self) -> bool {
        self.disable_admin_token() || self.is_admin_token_set()
    }

    #[expect(clippy::unused_self, reason = "Same accessor signature as upstream")]
    pub fn web_vault_enabled(&self) -> bool {
        true
    }

    #[expect(clippy::unused_self, reason = "Same accessor signature as upstream")]
    pub fn ip_header(&self) -> String {
        String::from("CF-Connecting-IP")
    }

    #[expect(clippy::unused_self, reason = "Same method signature as upstream")]
    pub fn render_template<T: serde::Serialize>(&self, name: &str, data: &T) -> Result<String, Error> {
        TEMPLATES.render(name, data).map_err(Into::into)
    }

    /// Prepares the grouped settings structure rendered by `admin/settings.hbs`.
    /// On Cloudflare Workers settings are managed via Worker variables and secrets, so all items are
    /// read-only and secret values are masked (while preserving the `$argon2` prefix check in `admin.js`).
    pub fn prepare_json(&self) -> serde_json::Value {
        prepare_json_for(self.items())
    }

    /// Returns a privacy-masked JSON snapshot of the configuration for `/admin/diagnostics/config`.
    pub fn get_support_json(&self) -> serde_json::Value {
        get_support_json_for(self.items())
    }
}

fn prepare_json_for(items: &ConfigItems) -> serde_json::Value {
    let def = ConfigItems::default();

    let mask_secret = |opt: &Option<String>| -> serde_json::Value {
        match opt.as_deref() {
            Some(v) if !v.is_empty() => json!("***"),
            _ => serde_json::Value::Null,
        }
    };
    let mask_secret_str = |val: &str| -> serde_json::Value {
        if val.is_empty() {
            json!("")
        } else {
            json!("***")
        }
    };
    let masked_admin_token = match items.admin_token.as_deref() {
        Some(v) if v.starts_with("$argon2") => json!("$argon2id$***"),
        Some(v) if !v.is_empty() => json!("***"),
        _ => serde_json::Value::Null,
    };

    let elem = |name: &'static str,
                label: &'static str,
                description: &'static str,
                ty: &'static str,
                value: serde_json::Value,
                default: serde_json::Value| {
        let has_value = match &value {
            serde_json::Value::Null => false,
            serde_json::Value::String(s) => !s.is_empty(),
            _ => true,
        };
        json!({
            "editable": false,
            "name": name,
            "env_name": name.to_uppercase(),
            "value": value,
            "has_value": has_value,
            "default": default,
            "type": ty,
            "doc": { "name": label, "description": description },
            "overridden": false,
        })
    };

    json!([
        {
            "group": "general",
            "grouptoggle": "",
            "groupdoc": "General & Signups",
            "elements": [
                elem("domain", "Domain URL", "The URL used to access the server, including 'https://'.", "text", json!(items.domain), json!(def.domain)),
                elem("admin_token", "Admin token", "Token for accessing the admin panel (masked).", "password", masked_admin_token, serde_json::Value::Null),
                elem("disable_admin_token", "Disable admin token", "Allow access to /admin without a token.", "checkbox", json!(items.disable_admin_token), json!(def.disable_admin_token)),
                elem("admin_session_lifetime", "Admin session lifetime (minutes)", "Minutes before an admin session expires.", "number", json!(items.admin_session_lifetime), json!(def.admin_session_lifetime)),
                elem("signups_allowed", "Allow new signups", "Controls whether new users can register.", "checkbox", json!(items.signups_allowed), json!(def.signups_allowed)),
                elem("signups_domains_whitelist", "Email domain whitelist", "Comma-separated domains allowed to register.", "text", json!(items.signups_domains_whitelist), json!(def.signups_domains_whitelist)),
                elem("signups_verify", "Require email verification on signups", "Requires email verification before login.", "checkbox", json!(items.signups_verify), json!(def.signups_verify)),
                elem("invitations_allowed", "Allow invitations", "Controls whether invited users can register.", "checkbox", json!(items.invitations_allowed), json!(def.invitations_allowed)),
                elem("invitation_org_name", "Invitation organization name", "Name shown in admin invitation emails.", "text", json!(items.invitation_org_name), json!(def.invitation_org_name)),
                elem("invitation_expiration_hours", "Invitation expiration (hours)", "Hours before verification/invite links expire.", "number", json!(items.invitation_expiration_hours), json!(def.invitation_expiration_hours)),
                elem("email_change_allowed", "Allow email change", "Controls whether users can change their email.", "checkbox", json!(items.email_change_allowed), json!(def.email_change_allowed)),
                elem("password_hints_allowed", "Allow password hints", "Controls whether users can set password hints.", "checkbox", json!(items.password_hints_allowed), json!(def.password_hints_allowed)),
                elem("show_password_hint", "Show password hints without email", "Return hints directly in API response when email is disabled.", "checkbox", json!(items.show_password_hint), json!(def.show_password_hint)),
                elem("password_iterations", "Password iterations", "Server-side PBKDF2 password hash iterations.", "number", json!(items.password_iterations), json!(def.password_iterations)),
                elem("hibp_api_key", "HIBP API key", "HaveIBeenPwned API key for breach reports (masked).", "password", mask_secret(&items.hibp_api_key), serde_json::Value::Null),
            ]
        },
        {
            "group": "two_factor",
            "grouptoggle": "",
            "groupdoc": "Two-Step Login (2FA)",
            "elements": [
                elem("disable_2fa_remember", "Disable 2FA remember", "Disables remembering 2FA on devices.", "checkbox", json!(items.disable_2fa_remember), json!(def.disable_2fa_remember)),
                elem("two_factor_remember_days", "2FA remember duration (days)", "Days a remembered 2FA device stays valid.", "number", json!(items.two_factor_remember_days), json!(def.two_factor_remember_days)),
                elem("authenticator_disable_time_drift", "Disable TOTP time drift", "Only allow current 30-second TOTP step.", "checkbox", json!(items.authenticator_disable_time_drift), json!(def.authenticator_disable_time_drift)),
                elem("_enable_email_2fa", "Enable email 2FA", "Enable email two-step login.", "checkbox", json!(items.enable_email_2fa), json!(false)),
                elem("email_token_size", "Email token size", "Digits in email 2FA and protected-action codes.", "number", json!(items.email_token_size), json!(def.email_token_size)),
                elem("email_expiration_time", "Email token expiration (seconds)", "Lifetime of email OTP codes.", "number", json!(items.email_expiration_time), json!(def.email_expiration_time)),
                elem("email_attempts_limit", "Email token attempts limit", "Max failed attempts for email OTP codes.", "number", json!(items.email_attempts_limit), json!(def.email_attempts_limit)),
                elem("_enable_yubico", "Enable Yubico OTP", "Enable YubiKey OTP 2FA when credentials are set.", "checkbox", json!(items._enable_yubico), json!(def._enable_yubico)),
                elem("yubico_client_id", "Yubico Client ID", "Yubico Cloud API client ID.", "text", json!(items.yubico_client_id), serde_json::Value::Null),
                elem("yubico_secret_key", "Yubico Secret Key", "Yubico Cloud API secret key (masked).", "password", mask_secret(&items.yubico_secret_key), serde_json::Value::Null),
                elem("yubico_server", "Yubico Server", "Custom Yubico validation server URL.", "text", json!(items.yubico_server), serde_json::Value::Null),
                elem("_enable_duo", "Enable global Duo", "Enable global Duo Web SDK v4 credentials.", "checkbox", json!(items._enable_duo), json!(def._enable_duo)),
                elem("duo_host", "Duo API Hostname", "Global Duo API hostname.", "text", json!(items.duo_host), serde_json::Value::Null),
                elem("duo_ikey", "Duo Client ID (IKEY)", "Global Duo Client ID.", "text", json!(items.duo_ikey), serde_json::Value::Null),
                elem("duo_skey", "Duo Client Secret (SKEY)", "Global Duo Client Secret (masked).", "password", mask_secret(&items.duo_skey), serde_json::Value::Null),
            ]
        },
        {
            "group": "smtp",
            "grouptoggle": "",
            "groupdoc": "Email / SMTP",
            "elements": [
                elem("_enable_smtp", "Enable mail", "Master toggle for outbound email.", "checkbox", json!(items._enable_smtp), json!(def._enable_smtp)),
                elem("smtp_host", "SMTP host", "SMTP server hostname (leave unset to use Cloudflare EMAIL binding).", "text", json!(items.smtp_host), serde_json::Value::Null),
                elem("smtp_security", "SMTP security", "TLS mode: starttls, force_tls, or off.", "text", json!(items.smtp_security), json!(def.smtp_security)),
                elem("smtp_port", "SMTP port", "SMTP server port.", "number", json!(items.smtp_port), json!(587)),
                elem("smtp_from", "From email address", "Sender email address for outgoing mail.", "text", json!(items.smtp_from), json!(def.smtp_from)),
                elem("smtp_from_name", "From display name", "Sender display name for outgoing mail.", "text", json!(items.smtp_from_name), json!(def.smtp_from_name)),
                elem("smtp_username", "SMTP username", "Username for SMTP authentication.", "text", json!(items.smtp_username), serde_json::Value::Null),
                elem("smtp_password", "SMTP password", "Password for SMTP authentication (masked).", "password", mask_secret(&items.smtp_password), serde_json::Value::Null),
                elem("smtp_auth_mechanism", "SMTP auth mechanisms", "Preferred SMTP AUTH mechanisms.", "text", json!(items.smtp_auth_mechanism), serde_json::Value::Null),
                elem("smtp_timeout", "SMTP timeout (seconds)", "SMTP socket timeout in seconds.", "number", json!(items.smtp_timeout), json!(def.smtp_timeout)),
                elem("helo_name", "EHLO domain name", "Domain sent in SMTP EHLO.", "text", json!(items.helo_name), serde_json::Value::Null),
                elem("smtp_embed_images", "Embed images in emails", "Embed header/footer logos as inline CID attachments.", "checkbox", json!(items.smtp_embed_images), json!(def.smtp_embed_images)),
                elem("require_device_email", "Require new device emails", "Fail logins from new devices if notification email fails.", "checkbox", json!(items.require_device_email), json!(def.require_device_email)),
                elem("incomplete_2fa_time_limit", "Incomplete 2FA delay (minutes)", "Minutes before abandoned 2FA login triggers an alert email.", "number", json!(items.incomplete_2fa_time_limit), json!(def.incomplete_2fa_time_limit)),
            ]
        },
        {
            "group": "sync_push",
            "grouptoggle": "",
            "groupdoc": "Live Sync & Mobile Push",
            "elements": [
                elem("enable_websocket", "Enable WebSocket notifications", "Enable live sync over WebSockets.", "checkbox", json!(items.enable_websocket), json!(def.enable_websocket)),
                elem("push_enabled", "Enable push notifications", "Enable mobile push notifications via Bitwarden push relay.", "checkbox", json!(items.push_enabled), json!(def.push_enabled)),
                elem("push_relay_uri", "Push relay URI", "Bitwarden push relay base URL.", "text", json!(items.push_relay_uri), json!(def.push_relay_uri)),
                elem("push_identity_uri", "Push identity URI", "Bitwarden identity server URL for push relay.", "text", json!(items.push_identity_uri), json!(def.push_identity_uri)),
                elem("push_installation_id", "Push installation ID", "Bitwarden push relay installation ID.", "text", json!(items.push_installation_id), json!(def.push_installation_id)),
                elem("push_installation_key", "Push installation key", "Bitwarden push relay installation key (masked).", "password", mask_secret_str(&items.push_installation_key), json!("")),
            ]
        },
        {
            "group": "storage",
            "grouptoggle": "",
            "groupdoc": "Storage & Limits",
            "elements": [
                elem("sends_allowed", "Allow Sends", "Controls whether users can create Bitwarden Sends.", "checkbox", json!(items.sends_allowed), json!(def.sends_allowed)),
                elem("user_attachment_limit", "Per-user attachment limit (KB)", "Max KB of attachments per user (0 disables).", "number", json!(items.user_attachment_limit), json!(def.user_attachment_limit)),
                elem("user_send_limit", "Per-user Send limit (KB)", "Max KB of file Sends per user (0 disables).", "number", json!(items.user_send_limit), json!(def.user_send_limit)),
                elem("increase_note_size_limit", "Increase note size limit", "Allow secure notes up to 100,000 characters.", "checkbox", json!(items.increase_note_size_limit), json!(def.increase_note_size_limit)),
                elem("trash_auto_delete_days", "Trash auto-delete days", "Days before trashed items are permanently deleted (unset or 0 disables).", "number", json!(items.trash_auto_delete_days), json!(def.trash_auto_delete_days)),
            ]
        },
        {
            "group": "client",
            "grouptoggle": "",
            "groupdoc": "Clients & Website Icons",
            "elements": [
                elem("icon_service", "Icon service", "Website icon redirect service.", "text", json!(items.icon_service), json!(def.icon_service)),
                elem("icon_redirect_code", "Icon redirect code", "HTTP status code for icon redirects.", "number", json!(items.icon_redirect_code), json!(def.icon_redirect_code)),
                elem("client_suppress_onboarding", "Suppress client onboarding", "Hide onboarding dialogs and upsells in clients.", "checkbox", json!(items.client_suppress_onboarding), json!(def.client_suppress_onboarding)),
                elem("fill_assist_rules_url", "Fill Assist Rules URL", "HTTPS URL for Fill Assist rules feed.", "text", json!(items.fill_assist_rules_url), json!(def.fill_assist_rules_url)),
                elem("experimental_client_feature_flags", "Experimental client feature flags", "Comma-separated feature flags enabled on clients.", "text", json!(items.experimental_client_feature_flags), json!(def.experimental_client_feature_flags)),
            ]
        }
    ])
}

fn get_support_json_for(items: &ConfigItems) -> serde_json::Value {
    const PRIVACY_CONFIG: &[&str] = &[
        "allowed_connect_src",
        "allowed_iframe_ancestors",
        "domain_origin",
        "domain_path",
        "domain",
        "duo_ikey",
        "duo_host",
        "helo_name",
        "push_installation_id",
        "signups_domains_whitelist",
        "_smtp_img_src",
        "smtp_from_name",
        "smtp_from",
        "smtp_host",
        "smtp_username",
        "yubico_client_id",
        "yubico_server",
    ];

    let mask_pass = |opt: &Option<String>| -> serde_json::Value {
        match opt.as_deref() {
            Some(v) if !v.is_empty() => json!("***"),
            _ => serde_json::Value::Null,
        }
    };

    let mut map = serde_json::Map::new();
    map.insert("domain".into(), json!(items.domain));
    map.insert("domain_origin".into(), json!(extract_url_origin(&items.domain)));
    map.insert("domain_path".into(), json!(extract_url_path(&items.domain)));
    map.insert("domain_set".into(), json!(items.domain_set));
    map.insert("admin_token".into(), mask_pass(&items.admin_token));
    map.insert("disable_admin_token".into(), json!(items.disable_admin_token));
    map.insert("admin_session_lifetime".into(), json!(items.admin_session_lifetime));
    map.insert("signups_allowed".into(), json!(items.signups_allowed));
    map.insert("signups_domains_whitelist".into(), json!(items.signups_domains_whitelist));
    map.insert("signups_verify".into(), json!(items.signups_verify));
    map.insert("signups_verify_resend_time".into(), json!(items.signups_verify_resend_time));
    map.insert("signups_verify_resend_limit".into(), json!(items.signups_verify_resend_limit));
    map.insert("invitations_allowed".into(), json!(items.invitations_allowed));
    map.insert("invitation_org_name".into(), json!(items.invitation_org_name));
    map.insert("invitation_expiration_hours".into(), json!(items.invitation_expiration_hours));
    map.insert("email_change_allowed".into(), json!(items.email_change_allowed));
    map.insert("require_device_email".into(), json!(items.require_device_email));
    map.insert("incomplete_2fa_time_limit".into(), json!(items.incomplete_2fa_time_limit));
    map.insert("password_hints_allowed".into(), json!(items.password_hints_allowed));
    map.insert("show_password_hint".into(), json!(items.show_password_hint));
    map.insert("sends_allowed".into(), json!(items.sends_allowed));
    map.insert("user_attachment_limit".into(), json!(items.user_attachment_limit));
    map.insert("user_send_limit".into(), json!(items.user_send_limit));
    map.insert("password_iterations".into(), json!(items.password_iterations));
    map.insert("hibp_api_key".into(), mask_pass(&items.hibp_api_key));
    map.insert("disable_2fa_remember".into(), json!(items.disable_2fa_remember));
    map.insert("two_factor_remember_days".into(), json!(items.two_factor_remember_days));
    map.insert("authenticator_disable_time_drift".into(), json!(items.authenticator_disable_time_drift));
    map.insert("_enable_yubico".into(), json!(items._enable_yubico));
    map.insert("yubico_client_id".into(), json!(items.yubico_client_id));
    map.insert("yubico_secret_key".into(), mask_pass(&items.yubico_secret_key));
    map.insert("yubico_server".into(), json!(sanitize_support_url(items.yubico_server.as_deref().unwrap_or(""))));
    map.insert("_enable_duo".into(), json!(items._enable_duo));
    map.insert("duo_host".into(), json!(items.duo_host));
    map.insert("duo_ikey".into(), json!(items.duo_ikey));
    map.insert("duo_skey".into(), mask_pass(&items.duo_skey));
    map.insert("_enable_smtp".into(), json!(items._enable_smtp));
    map.insert("email_binding_available".into(), json!(items.email_binding));
    map.insert("smtp_host".into(), json!(items.smtp_host));
    map.insert("smtp_security".into(), json!(items.smtp_security));
    map.insert("smtp_port".into(), json!(items.smtp_port));
    map.insert("smtp_from".into(), json!(items.smtp_from));
    map.insert("smtp_from_name".into(), json!(items.smtp_from_name));
    map.insert("smtp_username".into(), json!(items.smtp_username));
    map.insert("smtp_password".into(), mask_pass(&items.smtp_password));
    map.insert("smtp_auth_mechanism".into(), json!(items.smtp_auth_mechanism));
    map.insert("smtp_timeout".into(), json!(items.smtp_timeout));
    map.insert("helo_name".into(), json!(items.helo_name));
    map.insert("smtp_embed_images".into(), json!(items.smtp_embed_images));
    map.insert("_smtp_img_src".into(), json!(generate_smtp_img_src(items.smtp_embed_images, &items.domain)));
    map.insert("_enable_email_2fa".into(), json!(items.enable_email_2fa));
    map.insert("email_token_size".into(), json!(items.email_token_size));
    map.insert("email_expiration_time".into(), json!(items.email_expiration_time));
    map.insert("email_attempts_limit".into(), json!(items.email_attempts_limit));
    map.insert("enable_websocket".into(), json!(items.enable_websocket));
    map.insert("push_enabled".into(), json!(items.push_enabled));
    map.insert("push_relay_uri".into(), json!(sanitize_support_url(&items.push_relay_uri)));
    map.insert("push_identity_uri".into(), json!(sanitize_support_url(&items.push_identity_uri)));
    map.insert("push_installation_id".into(), json!(items.push_installation_id));
    map.insert(
        "push_installation_key".into(),
        if items.push_installation_key.is_empty() {
            json!("")
        } else {
            json!("***")
        },
    );
    map.insert("icon_service".into(), json!(sanitize_support_url(&items.icon_service)));
    map.insert("icon_redirect_code".into(), json!(items.icon_redirect_code));
    map.insert("client_suppress_onboarding".into(), json!(items.client_suppress_onboarding));
    map.insert("fill_assist_rules_url".into(), json!(sanitize_support_url(&items.fill_assist_rules_url)));
    map.insert("experimental_client_feature_flags".into(), json!(items.experimental_client_feature_flags));
    map.insert("increase_note_size_limit".into(), json!(items.increase_note_size_limit));
    map.insert("trash_auto_delete_days".into(), json!(items.trash_auto_delete_days));
    map.insert("allowed_iframe_ancestors".into(), json!(items.allowed_iframe_ancestors));
    map.insert("allowed_connect_src".into(), json!(items.allowed_connect_src));

    for mask_key in PRIVACY_CONFIG {
        if let Some(value) = map.get_mut(*mask_key)
            && let Some(s) = value.as_str()
        {
            *value = privacy_mask(s).into();
        }
    }

    serde_json::Value::Object(map)
}

/// Features that are not ported yet
#[expect(clippy::unused_self, reason = "Same accessors as upstream")]
impl Config {
    pub fn sso_enabled(&self) -> bool {
        false
    }

    pub fn sso_only(&self) -> bool {
        false
    }

    pub fn emergency_access_allowed(&self) -> bool {
        false
    }

    pub fn org_events_enabled(&self) -> bool {
        false
    }
}

impl Config {
    /// Tests whether an email's domain is allowed. A domain is allowed if it
    /// is in signups_domains_whitelist, or if no whitelist is set (so there
    /// are no domain restrictions in effect).
    pub fn is_email_domain_allowed(&self, email: &str) -> bool {
        let e: Vec<&str> = email.rsplitn(2, '@').collect();
        if e.len() != 2 || e[0].is_empty() || e[1].is_empty() {
            warn!("Failed to parse email address '{}'", email.escape_debug());
            return false;
        }
        let email_domain = e[0].to_lowercase();
        let whitelist = self.signups_domains_whitelist();

        whitelist.is_empty() || whitelist.split(',').any(|d| d.trim() == email_domain)
    }

    /// Tests whether signup is allowed for an email address, taking into
    /// account the signups_allowed and signups_domains_whitelist settings.
    pub fn is_signup_allowed(&self, email: &str) -> bool {
        if self.signups_domains_whitelist().is_empty() {
            self.signups_allowed()
        } else {
            // The whitelist setting overrides the signups_allowed setting.
            self.is_email_domain_allowed(email)
        }
    }

    // The registration link should be hidden if
    //  - Signup is not allowed and email whitelist is empty unless mail is disabled and invitations are allowed
    //  - The SSO is activated and password login is disabled.
    pub fn is_signup_disabled(&self) -> bool {
        (!self.signups_allowed()
            && self.signups_domains_whitelist().is_empty()
            && (self.mail_enabled() || !self.invitations_allowed()))
            || (self.sso_enabled() && self.sso_only())
    }
}

fn validate_config(cfg: &ConfigItems) -> Result<(), Error> {
    if cfg.domain_set || !cfg.domain.is_empty() {
        if !(cfg.domain.starts_with("http://") || cfg.domain.starts_with("https://")) {
            err!(
                "DOMAIN variable needs to contain the protocol (http, https). Use 'http[s]://bw.example.com' instead of 'bw.example.com'"
            );
        }
        if cfg.domain.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '<' | '>')) {
            err!("DOMAIN contains invalid characters");
        }
        let Ok(domain_url) = Url::parse(&cfg.domain) else {
            err!("DOMAIN is not a valid URL");
        };
        if !domain_url.has_host()
            || !domain_url.username().is_empty()
            || domain_url.password().is_some()
            || domain_url.query().is_some()
            || domain_url.fragment().is_some()
        {
            err!("DOMAIN must be a valid origin URL without credentials, query parameters, or fragments");
        }
        if !extract_url_path(&cfg.domain).is_empty() {
            err!("DOMAIN can't contain a path, vwcf is served from the root of its domain");
        }
    }

    if !(100_000..=MAX_PASSWORD_ITERATIONS).contains(&cfg.password_iterations) {
        err!("PASSWORD_ITERATIONS must be between 100000 and 2000000. The default is 100000!");
    }

    if !(1..=90).contains(&cfg.two_factor_remember_days) {
        err!("`TWO_FACTOR_REMEMBER_DAYS` must be between 1 and 90 days");
    }

    if cfg.invitation_expiration_hours < 1 {
        err!("`INVITATION_EXPIRATION_HOURS` has a minimum duration of 1 hour");
    }

    if !(1..=1440).contains(&cfg.admin_session_lifetime) {
        err!("`ADMIN_SESSION_LIFETIME` must be between 1 and 1440 minutes");
    }

    if let Some(token) = &cfg.admin_token
        && token.starts_with("$argon2")
        && let Err(e) = validate_argon2_phc(token)
    {
        err!(e);
    }

    if let Some(api_key) = &cfg.hibp_api_key
        && !api_key.bytes().all(|b| b.is_ascii_graphic())
    {
        err!("`HIBP_API_KEY` contains invalid characters");
    }

    if cfg._enable_smtp {
        match cfg.smtp_security.as_str() {
            "off" | "starttls" | "force_tls" => (),
            _ => err!(
                "`SMTP_SECURITY` is invalid. It needs to be one of the following options: starttls, force_tls or off"
            ),
        }

        if cfg.smtp_timeout < 1 {
            err!("`SMTP_TIMEOUT` must be at least 1 second");
        }

        if cfg.smtp_port == 0 {
            err!("`SMTP_PORT` must be between 1 and 65535");
        }

        if cfg.smtp_from_name.bytes().any(|b| b.is_ascii_control()) {
            err!("`SMTP_FROM_NAME` must not contain control characters");
        }

        if let Some(host) = &cfg.smtp_host {
            if host.is_empty() || host.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
                err!("`SMTP_HOST` contains invalid characters");
            }
            if cfg.smtp_username.is_some() != cfg.smtp_password.is_some() {
                err!("Both `SMTP_USERNAME` and `SMTP_PASSWORD` need to be set to enable SMTP authentication");
            }
        }

        if let Some(helo) = &cfg.helo_name
            && (helo.is_empty() || helo.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()))
        {
            err!("`HELO_NAME` contains invalid characters");
        }

        if cfg.has_mail_transport() {
            if cfg.smtp_from.is_empty() {
                err!("`SMTP_FROM` must be set to enable email sending");
            }
            if !is_valid_email(&cfg.smtp_from) {
                err!(format!("SMTP_FROM '{}' is not a valid email address", cfg.smtp_from));
            }
        } else if !cfg.smtp_from.is_empty() {
            err!("Both `SMTP_HOST` (or an `EMAIL` binding) and `SMTP_FROM` need to be set for email support");
        }
    }

    if cfg.enable_email_2fa && !cfg.has_mail_transport() {
        err!("To enable email 2FA, a mail transport must be configured");
    }

    if (cfg.enable_email_2fa || cfg.has_mail_transport()) && cfg.email_token_size < 6 {
        err!("`EMAIL_TOKEN_SIZE` has a minimum size of 6");
    }

    if cfg.email_expiration_time < 1 {
        err!("`EMAIL_EXPIRATION_TIME` must be at least 1 second");
    }

    if cfg.email_attempts_limit < 1 {
        err!("`EMAIL_ATTEMPTS_LIMIT` must be at least 1");
    }

    if cfg._enable_yubico {
        if cfg.yubico_client_id.is_some() != cfg.yubico_secret_key.is_some() {
            err!("Both `YUBICO_CLIENT_ID` and `YUBICO_SECRET_KEY` must be set for Yubikey OTP support");
        }
        if let Some(yubico_server) = &cfg.yubico_server {
            validate_https_or_loopback_uri("YUBICO_SERVER", yubico_server)?;
        }
    }

    if cfg._enable_duo && (cfg.duo_host.is_some() || cfg.duo_ikey.is_some() || cfg.duo_skey.is_some()) {
        if !(cfg.duo_host.is_some() && cfg.duo_ikey.is_some() && cfg.duo_skey.is_some()) {
            err!("All Duo options need to be set for global Duo support");
        }
        if let Some(host) = &cfg.duo_host
            && !is_valid_duo_host(host)
        {
            err!("`DUO_HOST` must be a valid Duo API hostname (`*.duosecurity.com` or `*.duofederal.com`)");
        }
    }

    let valid_fill_assist_rules_url = Url::parse(&cfg.fill_assist_rules_url).is_ok_and(|url| {
        url.scheme() == "https"
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && cfg.fill_assist_rules_url.trim() == cfg.fill_assist_rules_url
    });
    if !valid_fill_assist_rules_url {
        err!(
            "`FILL_ASSIST_RULES_URL` must be a valid HTTPS URL without credentials, query parameters, fragments, or surrounding whitespace."
        );
    }

    let whitelist = &cfg.signups_domains_whitelist;
    if !whitelist.is_empty() && whitelist.split(',').any(|d| d.trim().is_empty()) {
        err!("`SIGNUPS_DOMAINS_WHITELIST` contains empty tokens");
    }

    let icon_service = cfg.icon_service.as_str();
    match icon_service {
        "bitwarden" | "duckduckgo" | "google" => (),
        "internal" => err!("The internal icon service is not available on vwcf yet, use another `ICON_SERVICE`"),
        _ => {
            if icon_service.chars().any(|c| c.is_control() || c.is_whitespace() || c == ';') {
                err!("`ICON_SERVICE` contains invalid characters");
            }
            if !(icon_service.starts_with("https://") || icon_service.starts_with("http://")) {
                err!(format!("Icon service URL `{icon_service}` must start with \"https://\""))
            }
            match icon_service.matches("{}").count() {
                1 => (), // nominal
                0 => err!(format!("Icon service URL `{icon_service}` has no placeholder \"{{}}\"")),
                _ => err!(format!("Icon service URL `{icon_service}` has more than one placeholder \"{{}}\"")),
            }
            let (prefix, _) = icon_service.split_once("{}").expect("checked count == 1");
            if !prefix.find("://").is_some_and(|i| prefix[i + 3..].contains('/')) {
                err!("`ICON_SERVICE` placeholder `{}` must appear in the path or query, not the host");
            }
            let sample = icon_service.replace("{}", "example.com");
            let Ok(url) = Url::parse(&sample) else {
                err!("Invalid URL format for `ICON_SERVICE`.");
            };
            let is_loopback = matches!(
                url.host(),
                Some(Host::Domain("localhost") | Host::Ipv4(Ipv4Addr::LOCALHOST) | Host::Ipv6(Ipv6Addr::LOCALHOST))
            );
            if url.scheme() != "https" && !(url.scheme() == "http" && is_loopback) {
                err!("`ICON_SERVICE` must use `https://`");
            }
            if !url.has_host() || !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
                err!("Invalid URL format for `ICON_SERVICE`.");
            }
        }
    }

    if cfg.allowed_iframe_ancestors.chars().any(|c| c.is_control() || c == ';') {
        err!("`ALLOWED_IFRAME_ANCESTORS` must not contain `;` or control characters");
    }
    if cfg.allowed_connect_src.chars().any(|c| c.is_control() || c == ';') {
        err!("`ALLOWED_CONNECT_SRC` must not contain `;` or control characters");
    }

    // Check if the icon redirect code is valid
    match cfg.icon_redirect_code {
        301 | 302 | 307 | 308 => (),
        _ => err!("Only HTTP 301/302 and 307/308 redirects are supported"),
    }

    if cfg.push_enabled {
        if cfg.push_installation_id.trim().is_empty() || cfg.push_installation_key.trim().is_empty() {
            err!(
                "Misconfigured Push Notification service: set `PUSH_INSTALLATION_ID` and `PUSH_INSTALLATION_KEY` from https://bitwarden.com/host/"
            );
        }

        validate_https_or_loopback_uri("PUSH_RELAY_URI", &cfg.push_relay_uri)?;
        validate_https_or_loopback_uri("PUSH_IDENTITY_URI", &cfg.push_identity_uri)?;
    }

    // Keep `(limit * 1024)` strictly within JS `Number.MAX_SAFE_INTEGER` (2^53 - 1) for D1 binds.
    #[expect(clippy::items_after_statements, reason = "Keep this close to where it is used")]
    const MAX_FILESIZE_KB: i64 = (1i64 << 43) - 1;

    if let Some(limit) = cfg.user_attachment_limit
        && !(0i64..=MAX_FILESIZE_KB).contains(&limit)
    {
        err!("`USER_ATTACHMENT_LIMIT` is out of bounds");
    }

    if let Some(limit) = cfg.user_send_limit
        && !(0i64..=MAX_FILESIZE_KB).contains(&limit)
    {
        err!("`USER_SEND_LIMIT` is out of bounds");
    }

    Ok(())
}

fn validate_https_or_loopback_uri(name: &str, value: &str) -> Result<(), Error> {
    let Ok(url) = Url::parse(value) else {
        err!(format!("Invalid URL format for `{name}`."))
    };
    let is_loopback = matches!(
        url.host(),
        Some(Host::Domain("localhost") | Host::Ipv4(Ipv4Addr::LOCALHOST) | Host::Ipv6(Ipv6Addr::LOCALHOST))
    );
    if url.scheme() != "https" && !(url.scheme() == "http" && is_loopback) {
        err!(format!("`{name}` must start with 'https://'."))
    }
    if !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || value.trim() != value
        || value.bytes().any(|b| b.is_ascii_control())
    {
        err!(format!("Invalid URL format for `{name}`."))
    }
    Ok(())
}

/// Validates a Duo API hostname (`*.duosecurity.com` or `*.duofederal.com`, matching Duo's
/// documented API domains and the web vault's CSP, without scheme, port, path, userinfo,
/// control characters, or percent-encoding).
pub fn is_valid_duo_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.ends_with('.')
        || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return false;
    }
    let Ok(url) = Url::parse(&format!("https://{host}/")) else {
        return false;
    };
    let Some(domain) = url.domain() else {
        return false;
    };
    if !domain.eq_ignore_ascii_case(host)
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || domain.ends_with('.')
    {
        return false;
    }
    let Some(prefix) = domain.strip_suffix(".duosecurity.com").or_else(|| domain.strip_suffix(".duofederal.com"))
    else {
        return false;
    };
    !prefix.is_empty()
        && prefix.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Extracts an RFC 6454 web origin from a URL.
fn extract_url_origin(url: &str) -> String {
    match Url::parse(url) {
        Ok(u) => u.origin().ascii_serialization(),
        Err(e) => {
            error!("Error validating domain: {e}");
            String::new()
        }
    }
}

/// Extracts the path from a URL.
/// All trailing '/' chars are trimmed, even if the path is a lone '/'.
fn extract_url_path(url: &str) -> String {
    match Url::parse(url) {
        Ok(u) => u.path().trim_end_matches('/').to_owned(),
        Err(_) => {
            // We already print it in the method above, no need to do it again
            String::new()
        }
    }
}

fn generate_smtp_img_src(embed_images: bool, domain: &str) -> String {
    if embed_images {
        String::from("cid:")
    } else {
        format!("{domain}/vw_static/")
    }
}

fn privacy_mask(value: &str) -> String {
    let mut n: u16 = 0;
    let mut colon_match = false;
    value
        .chars()
        .map(|c| {
            n += 1;
            match c {
                ':' if n <= 11 => {
                    colon_match = true;
                    c
                }
                '/' if n <= 13 && colon_match => c,
                ',' => c,
                _ => '*',
            }
        })
        .collect::<String>()
}

static TEMPLATES: LazyLock<Handlebars<'static>> = LazyLock::new(load_templates);

fn load_templates() -> Handlebars<'static> {
    let mut hb = Handlebars::new();
    hb.set_strict_mode(true);
    hb.register_helper("case", Box::new(case_helper));
    hb.register_helper("to_json", Box::new(to_json));

    macro_rules! reg {
        ($name:expr) => {{
            let template = include_str!(concat!("static/templates/", $name, ".hbs"));
            hb.register_template_string($name, template).expect("Valid vendored template");
        }};
        ($name:expr, $ext:expr) => {{
            reg!($name);
            reg!(concat!($name, $ext));
        }};
    }

    reg!("email/email_header");
    reg!("email/email_footer");
    reg!("email/email_footer_text");

    reg!("email/change_email_existing", ".html");
    reg!("email/change_email_invited", ".html");
    reg!("email/change_email", ".html");
    reg!("email/delete_account", ".html");
    reg!("email/incomplete_2fa_login", ".html");
    reg!("email/new_device_logged_in", ".html");
    reg!("email/protected_action", ".html");
    reg!("email/pw_hint_none", ".html");
    reg!("email/pw_hint_some", ".html");
    reg!("email/recover_twofactor", ".html");
    reg!("email/register_verify_email", ".html");
    reg!("email/send_org_invite", ".html");
    reg!("email/smtp_test", ".html");
    reg!("email/twofactor_email", ".html");
    reg!("email/verify_email", ".html");
    reg!("email/welcome_must_verify", ".html");
    reg!("email/welcome", ".html");

    macro_rules! reg_admin {
        ($name:expr, $file:expr) => {{
            let template = include_str!(concat!("static/admin/templates/", $file));
            hb.register_template_string($name, template).expect("Valid vwcf admin template");
        }};
    }

    reg_admin!("admin/base", "base.hbs");
    reg_admin!("admin/login", "login.hbs");
    reg_admin!("admin/settings", "settings.hbs");
    reg_admin!("admin/users", "users.hbs");
    reg_admin!("admin/organizations", "organizations.hbs");
    reg_admin!("admin/diagnostics", "diagnostics.hbs");
    reg_admin!("404", "404.hbs");

    hb
}

fn case_helper<'reg, 'rc>(
    h: &Helper<'rc>,
    r: &'reg Handlebars<'_>,
    ctx: &'rc Context,
    rc: &mut RenderContext<'reg, 'rc>,
    out: &mut dyn Output,
) -> HelperResult {
    let param =
        h.param(0).ok_or_else(|| RenderErrorReason::Other(String::from("Param not found for helper \"case\"")))?;
    let value = param.value().clone();

    if h.params().iter().skip(1).any(|x| x.value() == &value) {
        h.template().map_or(Ok(()), |t| t.render(r, ctx, rc, out))
    } else {
        Ok(())
    }
}

fn to_json<'reg, 'rc>(
    h: &Helper<'rc>,
    _r: &'reg Handlebars<'_>,
    _ctx: &'rc Context,
    _rc: &mut RenderContext<'reg, 'rc>,
    out: &mut dyn Output,
) -> HelperResult {
    let param = h
        .param(0)
        .ok_or_else(|| RenderErrorReason::Other(String::from("Expected 1 parameter for \"to_json\"")))?
        .value();
    let json = serde_json::to_string(param)
        .map_err(|e| RenderErrorReason::Other(format!("Can't serialize parameter to JSON: {e}")))?;
    // Escape HTML-sensitive characters so values containing `</script>` cannot break out of
    // `<script type="application/json">` elements.
    let safe_json = json.replace('<', "\\u003c").replace('>', "\\u003e").replace('&', "\\u0026");
    out.write(&safe_json)?;
    Ok(())
}

/// Upper bound on server-side PBKDF2 iterations so a misconfigured value cannot exhaust
/// Workers CPU time on every login (still allows Vaultwarden's 600,000+ on Workers Paid).
pub const MAX_PASSWORD_ITERATIONS: i32 = 2_000_000;

/// Maximum Argon2 PHC parameters accepted for `ADMIN_TOKEN` on Cloudflare Workers (128 MiB isolate
/// cap; `66_000` KiB accommodates Vaultwarden's documented `-k 65540` example with headroom).
pub const MAX_ARGON2_MEMORY_KIB: u32 = 66_000;
pub const MAX_ARGON2_TIME_COST: u32 = 10;
pub const MAX_ARGON2_PARALLELISM: u32 = 4;

/// Parses and validates an Argon2 PHC string for `ADMIN_TOKEN`, enforcing algorithm validity and
/// Cloudflare Workers resource bounds so misconfigured hashes fail fast at startup and login.
pub fn validate_argon2_phc(token: &str) -> Result<argon2::password_hash::phc::PasswordHash, String> {
    let hash = argon2::password_hash::phc::PasswordHash::new(token)
        .map_err(|e| format!("The configured Argon2 PHC in `ADMIN_TOKEN` is invalid: {e}"))?;
    argon2::Algorithm::try_from(hash.algorithm.as_str())
        .map_err(|e| format!("The configured Argon2 algorithm in `ADMIN_TOKEN` is unsupported: {e}"))?;
    let params = argon2::Params::try_from(&hash)
        .map_err(|e| format!("The configured Argon2 PHC parameters in `ADMIN_TOKEN` are invalid: {e}"))?;
    if params.m_cost() > MAX_ARGON2_MEMORY_KIB
        || params.t_cost() > MAX_ARGON2_TIME_COST
        || params.p_cost() > MAX_ARGON2_PARALLELISM
    {
        return Err(format!(
            "The configured Argon2 PHC in `ADMIN_TOKEN` exceeds Cloudflare Workers resource limits \
             (m={} KiB, t={}, p={}; max m={}, t={}, p={})",
            params.m_cost(),
            params.t_cost(),
            params.p_cost(),
            MAX_ARGON2_MEMORY_KIB,
            MAX_ARGON2_TIME_COST,
            MAX_ARGON2_PARALLELISM,
        ));
    }
    Ok(hash)
}

/// Strips embedded credentials and query strings from URLs before exposing them in support output.
fn sanitize_support_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.contains("://") {
        return trimmed.to_owned();
    }
    let Ok(mut url) = Url::parse(trimmed) else {
        return String::from("***");
    };
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    url.to_string()
}

/// Generate the correct URL for the icon service.
/// This will be used within icons.rs to call the external icon service.
fn generate_icon_service_url(icon_service: &str) -> String {
    match icon_service {
        "internal" => String::new(),
        "bitwarden" => "https://icons.bitwarden.net/{}/icon.png".to_owned(),
        "duckduckgo" => "https://icons.duckduckgo.com/ip3/{}.ico".to_owned(),
        "google" => "https://www.google.com/s2/favicons?domain={}&sz=32".to_owned(),
        _ => icon_service.to_owned(),
    }
}

/// Generate the CSP string needed to allow redirected icon fetching
fn generate_icon_service_csp(icon_service: &str, icon_service_url: &str) -> String {
    // We split on the first '{', since that is the variable delimiter for an icon service URL.
    // Everything up until the first '{' should be fixed and can be used as an CSP string.
    let csp_string = match icon_service_url.split_once('{') {
        Some((c, _)) => c.to_owned(),
        None => String::new(),
    };

    // Because Google does a second redirect to there gstatic.com domain, we need to add an extra csp string.
    match icon_service {
        "google" => csp_string + " https://*.gstatic.com/favicon",
        _ => csp_string,
    }
}

// Official available feature flags can be found here:
// Server (v2026.2.1): https://github.com/bitwarden/server/blob/0e42725d0837bd1c0dabd864ff621a579959744b/src/Core/Constants.cs#L135
// Client (v2026.2.1): https://github.com/bitwarden/clients/blob/f96380c3138291a028bdd2c7a5fee540d5c98ba5/libs/common/src/enums/feature-flag.enum.ts#L12
// Android (v2026.2.1): https://github.com/bitwarden/android/blob/6902c19c0093fa476bbf74ccaa70c9f14afbb82f/core/src/main/kotlin/com/bitwarden/core/data/manager/model/FlagKey.kt#L31
// iOS (v2026.2.1): https://github.com/bitwarden/ios/blob/cdd9ba1770ca2ffc098d02d12cc3208e3a830454/BitwardenShared/Core/Platform/Models/Enum/FeatureFlag.swift#L7
pub const SUPPORTED_FEATURE_FLAGS: &[&str] = &[
    // Auth Team
    "pm-5594-safari-account-switching",
    "pm-32413-multi-client-password-management",
    // Autofill Team
    "undetermined-cipher-scenario-logic",
    "enable-basic-auth-response",
    "fill-assist-targeting-rules",
    "ssh-agent-v2",
    "windows-desktop-autotype",
    "windows-desktop-autotype-ga",
    // Key Management Team
    "biometrics-sdk-ipc",
    "windows-native-credential-sync",
    // Mobile Team
    "pm-34171-card-scanner",
    // Platform Team
    "pm-30529-webauthn-related-origins",
    // Vault Team
    "pm-32009-new-item-types",
];

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn default_items() -> ConfigItems {
        ConfigItems {
            domain: "https://vault.example.com".to_owned(),
            ..ConfigItems::default()
        }
    }

    #[test]
    fn validate_config_accepts_defaults_and_rejects_invalid() {
        let defaults = default_items();
        assert!(defaults.client_suppress_onboarding);
        assert!(defaults.enable_websocket);
        assert!(validate_config(&defaults).is_ok());

        let mut bad = default_items();
        bad.password_iterations = 99_999;
        assert!(validate_config(&bad).is_err());

        let mut bad = default_items();
        bad.domain_set = true;
        bad.domain = "https://vault.example.com/subpath".to_owned();
        assert!(validate_config(&bad).is_err());

        let mut bad = default_items();
        bad.icon_service = "internal".to_owned();
        assert!(validate_config(&bad).is_err());

        // Custom ICON_SERVICE and CSP directive injection validation
        let mut icon_ok = default_items();
        icon_ok.icon_service = "https://icons.example.com/{}/icon.png".to_owned();
        assert!(validate_config(&icon_ok).is_ok());

        for bad_icon in [
            "https://{}/favicon.ico",
            "http://icons.example.com/{}/icon.png",
            "https://icons.example.com/{}/icon.png; script-src 'unsafe-inline'",
            "https://user:pass@icons.example.com/{}/icon.png",
        ] {
            let mut bad = default_items();
            bad.icon_service = bad_icon.to_owned();
            assert!(validate_config(&bad).is_err(), "expected `{bad_icon}` to be rejected");
        }

        let mut bad_csp = default_items();
        bad_csp.allowed_iframe_ancestors = "https://a.example.com; script-src 'unsafe-inline'".to_owned();
        assert!(validate_config(&bad_csp).is_err());

        let mut bad_connect = default_items();
        bad_connect.allowed_connect_src = "https://a.example.com\r\nX-Injected: 1".to_owned();
        assert!(validate_config(&bad_connect).is_err());

        // ADMIN_SESSION_LIFETIME bounds (1..=1440)
        let mut bad_life = default_items();
        bad_life.admin_session_lifetime = 0;
        assert!(validate_config(&bad_life).is_err());
        bad_life.admin_session_lifetime = 1441;
        assert!(validate_config(&bad_life).is_err());
        bad_life.admin_session_lifetime = 1440;
        assert!(validate_config(&bad_life).is_ok());

        // DOMAIN strict validation & auto-detect HTTPS enforcement
        for bad_domain in [
            "https://user@vault.example.com",
            "https://vault.example.com?foo=bar",
            "https://vault.example.com#frag",
            "https://vault.example.com\"onclick=alert(1)",
        ] {
            let mut bad = default_items();
            bad.domain_set = true;
            bad.domain = bad_domain.to_owned();
            assert!(validate_config(&bad).is_err(), "expected `{bad_domain}` to be rejected");
        }
        assert_eq!(auto_detect_domain(&"http://vault.example.com/api".parse().unwrap()), "https://vault.example.com");
        assert_eq!(auto_detect_domain(&"http://127.0.0.1:8788/api".parse().unwrap()), "http://127.0.0.1:8788");
        assert_eq!(auto_detect_domain(&"http://localhost:8788/api".parse().unwrap()), "http://localhost:8788");

        let mut bad = default_items();
        bad.icon_redirect_code = 200;
        assert!(validate_config(&bad).is_err());

        let mut push_ok = default_items();
        push_ok.push_enabled = true;
        push_ok.push_installation_id = "inst-id".to_owned();
        push_ok.push_installation_key = "inst-key".to_owned();
        assert!(validate_config(&push_ok).is_ok());

        let mut push_eu = default_items();
        push_eu.push_enabled = true;
        push_eu.push_installation_id = "inst-id".to_owned();
        push_eu.push_installation_key = "inst-key".to_owned();
        push_eu.push_relay_uri = "https://push.bitwarden.eu".to_owned();
        push_eu.push_identity_uri = "https://identity.bitwarden.eu".to_owned();
        assert!(validate_config(&push_eu).is_ok());

        let mut push_loopback = default_items();
        push_loopback.push_enabled = true;
        push_loopback.push_installation_id = "inst-id".to_owned();
        push_loopback.push_installation_key = "inst-key".to_owned();
        push_loopback.push_relay_uri = "http://127.0.0.1:8789".to_owned();
        push_loopback.push_identity_uri = "http://localhost:8789".to_owned();
        assert!(validate_config(&push_loopback).is_ok());

        let mut push_ipv6_loopback = default_items();
        push_ipv6_loopback.push_enabled = true;
        push_ipv6_loopback.push_installation_id = "inst-id".to_owned();
        push_ipv6_loopback.push_installation_key = "inst-key".to_owned();
        push_ipv6_loopback.push_relay_uri = "http://[::1]:8789".to_owned();
        assert!(validate_config(&push_ipv6_loopback).is_ok());

        let mut push_missing_creds = default_items();
        push_missing_creds.push_enabled = true;
        assert!(validate_config(&push_missing_creds).is_err());

        let mut push_blank_creds = default_items();
        push_blank_creds.push_enabled = true;
        push_blank_creds.push_installation_id = "   ".to_owned();
        push_blank_creds.push_installation_key = "inst-key".to_owned();
        assert!(validate_config(&push_blank_creds).is_err());

        for bad_uri in [
            "http://push.bitwarden.com",
            "http://localhost.evil.com",
            "https://user:pass@push.bitwarden.com",
            "https://push.bitwarden.com?foo=bar",
            "https://push.bitwarden.com#frag",
            "not a url",
        ] {
            let mut bad_push = default_items();
            bad_push.push_enabled = true;
            bad_push.push_installation_id = "inst-id".to_owned();
            bad_push.push_installation_key = "inst-key".to_owned();
            bad_push.push_relay_uri = bad_uri.to_owned();
            assert!(validate_config(&bad_push).is_err(), "expected `{bad_uri}` to be rejected");
        }

        // Disabled push ignores invalid push URIs and missing credentials
        let mut push_disabled = default_items();
        push_disabled.push_enabled = false;
        push_disabled.push_relay_uri = "http://not-https.example.com".to_owned();
        assert!(validate_config(&push_disabled).is_ok());

        let mut uri = "  https://push.bitwarden.eu///  ".to_owned();
        trim_in_place(&mut uri, true);
        assert_eq!(uri, "https://push.bitwarden.eu");

        let mut key = "  secret-key/\n".to_owned();
        trim_in_place(&mut key, false);
        assert_eq!(key, "secret-key/");

        assert_eq!(Option::<i64>::parse(""), Some(None));
        assert_eq!(Option::<i64>::parse("  "), Some(None));
        assert_eq!(Option::<i64>::parse("1024"), Some(Some(1024)));
        assert_eq!(Option::<i64>::parse("not-a-num"), None);

        let mut limits_ok = default_items();
        limits_ok.user_attachment_limit = Some(0);
        limits_ok.user_send_limit = Some(51_200);
        assert!(validate_config(&limits_ok).is_ok());

        for mut bad_limits in [
            ConfigItems {
                user_attachment_limit: Some(-1),
                ..default_items()
            },
            ConfigItems {
                user_send_limit: Some(-1),
                ..default_items()
            },
            ConfigItems {
                user_attachment_limit: Some(1i64 << 43),
                ..default_items()
            },
            ConfigItems {
                user_send_limit: Some(1i64 << 43),
                ..default_items()
            },
        ] {
            bad_limits.domain = "https://vault.example.com".to_owned();
            assert!(validate_config(&bad_limits).is_err());
        }

        // Two-factor remember days bounds (1..=90)
        for valid_days in [1, 30, 90] {
            let mut ok = default_items();
            ok.two_factor_remember_days = valid_days;
            assert!(validate_config(&ok).is_ok());
        }
        for bad_days in [0, -1, 91] {
            let mut bad = default_items();
            bad.two_factor_remember_days = bad_days;
            assert!(validate_config(&bad).is_err());
        }

        // Yubico credentials pairing and custom server URI
        let mut yubi_ok = default_items();
        yubi_ok.yubico_client_id = Some("12345".to_owned());
        yubi_ok.yubico_secret_key = Some("c2VjcmV0".to_owned());
        yubi_ok.yubico_server = Some("https://api.yubico.com/wsapi/2.0/verify".to_owned());
        assert!(validate_config(&yubi_ok).is_ok());

        let mut yubi_loopback = yubi_ok;
        yubi_loopback.yubico_server = Some("http://127.0.0.1:8790/verify".to_owned());
        assert!(validate_config(&yubi_loopback).is_ok());

        let mut yubi_half = default_items();
        yubi_half.yubico_client_id = Some("12345".to_owned());
        assert!(validate_config(&yubi_half).is_err());

        let mut yubi_bad_server = default_items();
        yubi_bad_server.yubico_server = Some("http://api.yubico.com/verify".to_owned());
        assert!(validate_config(&yubi_bad_server).is_err());

        let mut yubi_ctrl = default_items();
        yubi_ctrl.yubico_client_id = Some("12345".to_owned());
        yubi_ctrl.yubico_secret_key = Some("c2VjcmV0".to_owned());
        yubi_ctrl.yubico_server = Some("https://api.yubico.com/\r\nverify".to_owned());
        assert!(validate_config(&yubi_ctrl).is_err());

        // Duo global credentials all-or-nothing and hostname validation
        let mut duo_ok = default_items();
        duo_ok.duo_host = Some("api-1234.duosecurity.com".to_owned());
        duo_ok.duo_ikey = Some("DI1234".to_owned());
        duo_ok.duo_skey = Some("secret".to_owned());
        assert!(validate_config(&duo_ok).is_ok());

        let mut duo_partial = default_items();
        duo_partial.duo_host = Some("api-1234.duosecurity.com".to_owned());
        assert!(validate_config(&duo_partial).is_err());

        let too_long_duo_host =
            format!("{}.{}.{}.{}.duosecurity.com", "a".repeat(60), "b".repeat(60), "c".repeat(60), "d".repeat(60));
        for bad_host in [
            "",
            "https://api.duosecurity.com",
            "api.duosecurity.com/path",
            "api.duosecurity.com:8443",
            "user@api.duosecurity.com",
            "127.0.0.1",
            "localhost",
            "evil.example.com",
            "internal.corp",
            "duosecurity.com",
            "duofederal.com",
            "evilduosecurity.com",
            "api-1234.duosecurity.com.evil.com",
            "api-1234.duosecurity.com.",
            "-bad.duosecurity.com",
            "bad-.duosecurity.com",
            "api..duosecurity.com",
            "api-\r\n1234.duosecurity.com",
            "api\t1234.duosecurity.com",
            "api%2d1234.duosecurity.com",
            " api.duosecurity.com",
            too_long_duo_host.as_str(),
        ] {
            assert!(!is_valid_duo_host(bad_host), "expected `{bad_host}` to be rejected");
        }
        assert!(is_valid_duo_host("api-1234.duosecurity.com"));
        assert!(is_valid_duo_host("api-1234.duofederal.com"));
        assert!(is_valid_duo_host("API-1234.duosecurity.com"));

        // WebAuthn support depends on domain having a DNS hostname
        let cfg_domain = Config {
            items: OnceLock::new(),
        };
        cfg_domain.items.set(default_items()).ok();
        assert!(cfg_domain.is_webauthn_2fa_supported());

        let cfg_ip = Config {
            items: OnceLock::new(),
        };
        let mut ip_items = default_items();
        ip_items.domain = "https://127.0.0.1:8788".to_owned();
        cfg_ip.items.set(ip_items).ok();
        assert!(!cfg_ip.is_webauthn_2fa_supported());
    }

    #[test]
    fn signup_disabled_follows_signups_allowed_and_whitelist() {
        let cfg = Config {
            items: OnceLock::new(),
        };
        let mut items = default_items();
        items.signups_allowed = false;
        items.invitations_allowed = false;
        cfg.items.set(items).ok();

        assert!(cfg.is_signup_disabled());
        assert!(!cfg.is_signup_allowed("alice@example.com"));

        // When mail is disabled and invitations are allowed, the signup link stays visible so invited users can register.
        let cfg_inv = Config {
            items: OnceLock::new(),
        };
        let mut inv_items = default_items();
        inv_items.signups_allowed = false;
        inv_items.invitations_allowed = true;
        cfg_inv.items.set(inv_items).ok();
        assert!(!cfg_inv.is_signup_disabled());

        // When mail is enabled, invitations come by email link so the signup link is hidden even with invitations allowed.
        let cfg_mail = Config {
            items: OnceLock::new(),
        };
        let mut mail_items = default_items();
        mail_items.signups_allowed = false;
        mail_items.invitations_allowed = true;
        mail_items.smtp_host = Some("smtp.example.com".to_owned());
        mail_items.smtp_from = "vault@example.com".to_owned();
        cfg_mail.items.set(mail_items).ok();
        assert!(cfg_mail.is_signup_disabled());
    }

    #[test]
    fn validate_mail_config_accepts_smtp_and_email_binding_and_rejects_invalid() {
        // SMTP transport with valid host + from
        let mut smtp_ok = default_items();
        smtp_ok.smtp_host = Some("smtp.example.com".to_owned());
        smtp_ok.smtp_from = "vault@example.com".to_owned();
        smtp_ok.smtp_username = Some("user".to_owned());
        smtp_ok.smtp_password = Some("pass".to_owned());
        assert!(validate_config(&smtp_ok).is_ok());

        // Cloudflare EMAIL binding without SMTP_HOST
        let mut binding_ok = default_items();
        binding_ok.email_binding = true;
        binding_ok.smtp_from = "vault@example.com".to_owned();
        binding_ok.enable_email_2fa = true;
        assert!(validate_config(&binding_ok).is_ok());

        // EMAIL binding missing SMTP_FROM
        let mut binding_no_from = default_items();
        binding_no_from.email_binding = true;
        assert!(validate_config(&binding_no_from).is_err());

        // SMTP_FROM without SMTP_HOST or EMAIL binding
        let mut from_only = default_items();
        from_only.smtp_from = "vault@example.com".to_owned();
        assert!(validate_config(&from_only).is_err());

        // SMTP_HOST without SMTP_FROM
        let mut host_only = default_items();
        host_only.smtp_host = Some("smtp.example.com".to_owned());
        assert!(validate_config(&host_only).is_err());

        // Invalid SMTP_FROM email
        let mut bad_from = default_items();
        bad_from.smtp_host = Some("smtp.example.com".to_owned());
        bad_from.smtp_from = "not-an-email".to_owned();
        assert!(validate_config(&bad_from).is_err());

        // Unpaired SMTP_USERNAME / SMTP_PASSWORD
        let mut half_auth = default_items();
        half_auth.smtp_host = Some("smtp.example.com".to_owned());
        half_auth.smtp_from = "vault@example.com".to_owned();
        half_auth.smtp_username = Some("user".to_owned());
        assert!(validate_config(&half_auth).is_err());

        // Invalid SMTP_SECURITY
        let mut bad_sec = default_items();
        bad_sec.smtp_security = "ssl".to_owned();
        assert!(validate_config(&bad_sec).is_err());

        // Email 2FA without mail transport
        let mut bad_2fa = default_items();
        bad_2fa.enable_email_2fa = true;
        assert!(validate_config(&bad_2fa).is_err());

        // Short EMAIL_TOKEN_SIZE
        let mut short_tok = default_items();
        short_tok.email_binding = true;
        short_tok.smtp_from = "vault@example.com".to_owned();
        short_tok.email_token_size = 5;
        assert!(validate_config(&short_tok).is_err());

        // Default port mapping
        assert_eq!(default_smtp_port("starttls"), 587);
        assert_eq!(default_smtp_port("force_tls"), 465);
        assert_eq!(default_smtp_port("off"), 25);

        // Image source
        assert_eq!(generate_smtp_img_src(true, "https://vault.example.com"), "cid:");
        assert_eq!(generate_smtp_img_src(false, "https://vault.example.com"), "https://vault.example.com/vw_static/");
    }

    #[test]
    fn validate_argon2_phc_enforces_workers_bounds_and_allows_upstream_example() {
        // Vaultwarden's documented CLI example uses m=65540, t=3, p=4
        let upstream_example =
            "$argon2id$v=19$m=65540,t=3,p=4$c29tZXNhbHRzb21lc2FsdA$YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo";
        assert!(validate_argon2_phc(upstream_example).is_ok());

        // Oversized memory, iterations, parallelism, or unknown algorithm are rejected
        assert!(
            validate_argon2_phc(
                "$argon2id$v=19$m=131072,t=3,p=4$c29tZXNhbHRzb21lc2FsdA$YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo"
            )
            .is_err()
        );
        assert!(
            validate_argon2_phc(
                "$argon2id$v=19$m=1024,t=20,p=1$c29tZXNhbHRzb21lc2FsdA$YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo"
            )
            .is_err()
        );
        assert!(
            validate_argon2_phc(
                "$argon2id$v=19$m=1024,t=1,p=8$c29tZXNhbHRzb21lc2FsdA$YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo"
            )
            .is_err()
        );
        assert!(
            validate_argon2_phc(
                "$argon2foo$v=19$m=1024,t=1,p=1$c29tZXNhbHRzb21lc2FsdA$YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo"
            )
            .is_err()
        );

        // validate_config fails fast on oversized Argon2 ADMIN_TOKEN
        let mut oversized = default_items();
        oversized.admin_token = Some(
            "$argon2id$v=19$m=131072,t=3,p=4$c29tZXNhbHRzb21lc2FsdA$YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo".to_owned(),
        );
        assert!(validate_config(&oversized).is_err());

        // Support URL sanitization strips credentials and query parameters
        assert_eq!(
            sanitize_support_url("https://user:secret@push.example.com/path?api_key=123#frag"),
            "https://push.example.com/path"
        );
        assert_eq!(sanitize_support_url("bitwarden"), "bitwarden");
    }

    #[test]
    fn validate_config_bounds_password_iterations() {
        let mut paid = default_items();
        paid.password_iterations = 600_000;
        assert!(validate_config(&paid).is_ok());

        let mut at_max = default_items();
        at_max.password_iterations = 2_000_000;
        assert!(validate_config(&at_max).is_ok());

        let mut too_high = default_items();
        too_high.password_iterations = 2_000_001;
        assert!(validate_config(&too_high).is_err());
    }

    #[test]
    fn validate_and_mask_hibp_api_key_and_trash_auto_delete_days() {
        let mut cfg = default_items();
        assert_eq!(cfg.trash_auto_delete_days, None);
        assert_eq!(cfg.hibp_api_key, None);

        cfg.hibp_api_key = Some("valid-hibp-key-123".to_owned());
        cfg.trash_auto_delete_days = Some(0);
        assert!(validate_config(&cfg).is_ok());

        cfg.trash_auto_delete_days = Some(30);
        assert!(validate_config(&cfg).is_ok());

        for bad in [
            "bad key",
            "bad\nkey",
            "bad\rkey",
            "bad\tkey",
            "bad\x00key",
            "bad\u{200b}key",
            "bad\u{00a0}key",
            "bad\u{00e9}key",
        ] {
            let mut invalid = default_items();
            invalid.hibp_api_key = Some(bad.to_owned());
            assert!(validate_config(&invalid).is_err(), "expected rejection for {bad:?}");
        }

        // Ensure HIBP_API_KEY is masked deterministically in both prepare_json and get_support_json.
        let mut secret_cfg = default_items();
        secret_cfg.domain = "https://vault.example.com".to_owned();
        secret_cfg.hibp_api_key = Some("super-secret-hibp-token".to_owned());
        secret_cfg.trash_auto_delete_days = Some(30);
        let support = get_support_json_for(&secret_cfg);
        let prepare = prepare_json_for(&secret_cfg);
        assert!(!support.to_string().contains("super-secret-hibp-token"));
        assert!(!prepare.to_string().contains("super-secret-hibp-token"));
        assert_eq!(support["hibp_api_key"], json!("***"));
        assert_eq!(support["trash_auto_delete_days"], json!(30));
        let general = prepare.as_array().unwrap().iter().find(|g| g["group"] == "general").unwrap();
        let hibp_elem = general["elements"].as_array().unwrap().iter().find(|e| e["name"] == "hibp_api_key").unwrap();
        assert_eq!(hibp_elem["value"], json!("***"));
        let storage = prepare.as_array().unwrap().iter().find(|g| g["group"] == "storage").unwrap();
        let trash_elem =
            storage["elements"].as_array().unwrap().iter().find(|e| e["name"] == "trash_auto_delete_days").unwrap();
        assert_eq!(trash_elem["value"], json!(30));
    }
}
