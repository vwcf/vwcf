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
use handlebars::Handlebars;
use url::{Host, Url};

use crate::{error::Error, util::is_valid_email};

pub static CONFIG: Config = Config {
    items: OnceLock::new(),
};

pub struct Config {
    items: OnceLock<ConfigItems>,
}

/// Loads the configuration on the first request. Without `DOMAIN`, the origin of that
/// request is used, which is the URL the Worker is reached at.
pub fn init(uri: &Uri) -> Result<(), Error> {
    if CONFIG.items.get().is_none() {
        let mut items = ConfigItems::load(crate::env())?;
        if items.domain.is_empty() {
            items.domain =
                format!("{}://{}", uri.scheme_str().unwrap_or("https"), uri.authority().map_or("", |a| a.as_str()));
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

fn finalize_and_store_config(mut items: ConfigItems) -> Result<(), Error> {
    items.domain.truncate(items.domain.trim_end_matches('/').len());
    items.signups_domains_whitelist = items.signups_domains_whitelist.trim().to_lowercase();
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
    /// Allow new signups |> Controls whether new users can register
    signups_allowed:        bool = true;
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

    #[expect(clippy::unused_self, reason = "Same method signature as upstream")]
    pub fn render_template<T: serde::Serialize>(&self, name: &str, data: &T) -> Result<String, Error> {
        EMAIL_TEMPLATES.render(name, data).map_err(Into::into)
    }
}

/// Features that are not ported yet
#[expect(clippy::unused_self, reason = "Same accessors as upstream")]
impl Config {
    pub fn invitations_allowed(&self) -> bool {
        false
    }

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
    if !cfg.domain_set || !cfg.domain.starts_with("http") {
        if cfg.domain_set {
            err!(
                "DOMAIN variable needs to contain the protocol (http, https). Use 'http[s]://bw.example.com' instead of 'bw.example.com'"
            );
        }
    } else if !extract_url_path(&cfg.domain).is_empty() {
        err!("DOMAIN can't contain a path, vwcf is served from the root of its domain");
    }

    if cfg.password_iterations < 100_000 {
        err!("PASSWORD_ITERATIONS should be at least 100000 or higher. The default is 100000!");
    }

    if !(1..=90).contains(&cfg.two_factor_remember_days) {
        err!("`TWO_FACTOR_REMEMBER_DAYS` must be between 1 and 90 days");
    }

    if cfg.invitation_expiration_hours < 1 {
        err!("`INVITATION_EXPIRATION_HOURS` has a minimum duration of 1 hour");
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
            if !icon_service.starts_with("http") {
                err!(format!("Icon service URL `{icon_service}` must start with \"http\""))
            }
            match icon_service.matches("{}").count() {
                1 => (), // nominal
                0 => err!(format!("Icon service URL `{icon_service}` has no placeholder \"{{}}\"")),
                _ => err!(format!("Icon service URL `{icon_service}` has more than one placeholder \"{{}}\"")),
            }
        }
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

    #[expect(clippy::items_after_statements, reason = "Keep this close to where it is used")]
    const MAX_FILESIZE_KB: i64 = i64::MAX >> 10;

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

static EMAIL_TEMPLATES: LazyLock<Handlebars<'static>> = LazyLock::new(load_email_templates);

fn load_email_templates() -> Handlebars<'static> {
    let mut hb = Handlebars::new();
    hb.set_strict_mode(true);

    macro_rules! reg {
        ($name:expr) => {{
            let template = include_str!(concat!("static/templates/", $name, ".hbs"));
            hb.register_template_string($name, template).expect("Valid vendored email template");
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
    reg!("email/smtp_test", ".html");
    reg!("email/twofactor_email", ".html");
    reg!("email/verify_email", ".html");
    reg!("email/welcome_must_verify", ".html");
    reg!("email/welcome", ".html");

    hb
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

    fn default_items() -> ConfigItems {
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
                user_attachment_limit: Some((i64::MAX >> 10) + 1),
                ..default_items()
            },
            ConfigItems {
                user_send_limit: Some((i64::MAX >> 10) + 1),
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
        cfg.items.set(items).ok();

        assert!(cfg.is_signup_disabled());
        assert!(!cfg.is_signup_allowed("alice@example.com"));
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
}
