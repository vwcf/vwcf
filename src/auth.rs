// JWT handling
//
// Tokens are RS256 like upstream. The key is the `RSA_KEY` secret, the contents of a
// Vaultwarden `rsa_key.pem`. Tokens are signed with WebCrypto, which runs natively, and
// verified with jsonwebtoken, like upstream.
pub mod two_factor;

mod send;
pub use send::{SendHeaders, SendTokens};

use std::{
    future::Future,
    net::IpAddr,
    sync::{LazyLock, OnceLock},
};

use axum::{
    extract::FromRequestParts,
    http::{Method, request::Parts},
};
use chrono::{DateTime, TimeDelta, Utc};
use data_encoding::BASE64URL_NOPAD;
use hmac::{KeyInit, Mac};
use jsonwebtoken::{Algorithm, DecodingKey, errors::ErrorKind};
use serde::{de::DeserializeOwned, ser::Serialize};
use worker::send::SendFuture;

use crate::{
    CONFIG,
    api::ApiResult,
    db::{
        DbConn, first_row,
        models::{
            AttachmentId, CipherId, Device, DeviceId, DeviceType, SendFileId, SendId, User, UserId, UserStampException,
        },
    },
    error::Error,
    util::header_str,
};

type HmacSha256 = hmac::Hmac<sha2::Sha256>;

const JWT_ALGORITHM: Algorithm = Algorithm::RS256;

// Limit when BitWarden consider the token as expired
pub static BW_EXPIRATION: LazyLock<TimeDelta> = LazyLock::new(|| TimeDelta::try_minutes(5).unwrap());

pub static DEFAULT_REFRESH_VALIDITY: LazyLock<TimeDelta> = LazyLock::new(|| TimeDelta::try_days(30).unwrap());
pub static MOBILE_REFRESH_VALIDITY: LazyLock<TimeDelta> = LazyLock::new(|| TimeDelta::try_days(90).unwrap());
pub static DEFAULT_ACCESS_VALIDITY: LazyLock<TimeDelta> = LazyLock::new(|| TimeDelta::try_hours(2).unwrap());
/// The JOSE header jsonwebtoken writes for `Header::new(Algorithm::RS256)`
const JWT_HEADER: &str = r#"{"typ":"JWT","alg":"RS256"}"#;

pub static JWT_LOGIN_ISSUER: LazyLock<String> = LazyLock::new(|| format!("{}|login", CONFIG.domain_origin()));
static JWT_INVITE_ISSUER: LazyLock<String> = LazyLock::new(|| format!("{}|invite", CONFIG.domain_origin()));
static JWT_ADMIN_ISSUER: LazyLock<String> = LazyLock::new(|| format!("{}|admin", CONFIG.domain_origin()));
pub(crate) static JWT_SEND_ISSUER: LazyLock<String> = LazyLock::new(|| format!("{}|send", CONFIG.domain_origin()));
static JWT_FILE_DOWNLOAD_ISSUER: LazyLock<String> =
    LazyLock::new(|| format!("{}|file_download", CONFIG.domain_origin()));
static JWT_REGISTER_VERIFY_ISSUER: LazyLock<String> =
    LazyLock::new(|| format!("{}|register_verify", CONFIG.domain_origin()));
static JWT_DELETE_ISSUER: LazyLock<String> = LazyLock::new(|| format!("{}|delete", CONFIG.domain_origin()));
static JWT_VERIFYEMAIL_ISSUER: LazyLock<String> = LazyLock::new(|| format!("{}|verifyemail", CONFIG.domain_origin()));
static JWT_2FA_REMEMBER_ISSUER: LazyLock<String> = LazyLock::new(|| format!("{}|2faremember", CONFIG.domain_origin()));

struct Keys {
    /// PKCS#8 DER of the private key, imported into WebCrypto to sign
    #[cfg_attr(not(target_arch = "wasm32"), expect(dead_code, reason = "Only used in the Workers runtime"))]
    private_pkcs8: Vec<u8>,
    public: DecodingKey,
    prelogin_kdf: Vec<u8>,
    admin_fp_key: Vec<u8>,
}

static KEYS: OnceLock<Keys> = OnceLock::new();

#[cfg(target_arch = "wasm32")]
thread_local! {
    static SIGNING_KEY: std::cell::RefCell<Option<web_sys::CryptoKey>> = const { std::cell::RefCell::new(None) };
}

pub fn initialize_keys() -> Result<(), Error> {
    use rsa::{
        PrivateKey,
        pkcs1::DecodeRsaPrivateKey,
        pkcs8::{DecodePrivateKey, EncodePrivateKey},
        traits::PublicKeyParts,
    };

    if KEYS.get().is_some() {
        return Ok(());
    }

    let Ok(pem) = crate::env().secret("RSA_KEY").map(|s| s.to_string()) else {
        err!("The RSA_KEY secret is not set. Run `pnpm run setup` to create it.")
    };
    // Same bytes as upstream's rsa_key.pem file, which OpenSSL writes with a trailing newline
    let priv_key_buffer = format!("{}\n", pem.trim());

    let Ok(priv_key) =
        PrivateKey::from_pkcs1_pem(&priv_key_buffer).or_else(|_| PrivateKey::from_pkcs8_pem(&priv_key_buffer))
    else {
        err!("The RSA_KEY secret is not a PEM encoded RSA private key")
    };
    let Ok(private_pkcs8) = priv_key.to_pkcs8_der() else {
        err!("Unable to encode the RSA private key")
    };
    let public = DecodingKey::from_rsa_raw_components(&priv_key.n_bytes(), &priv_key.e_bytes());

    let prelogin_kdf = derive_prelogin_kdf_key(priv_key_buffer.as_bytes());
    let admin_fp_key = derive_key(priv_key_buffer.as_bytes(), b"admin-token-fp");

    KEYS.set(Keys {
        private_pkcs8: private_pkcs8.as_bytes().to_vec(),
        public,
        prelogin_kdf,
        admin_fp_key,
    })
    .ok();
    Ok(())
}

// Derived from the RSA key, so it stays the same across restarts without storing another secret
fn derive_key(priv_key_pem: &[u8], purpose: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(priv_key_pem).expect("HMAC accepts any key size");
    mac.update(purpose);
    mac.finalize().into_bytes().to_vec()
}

fn derive_prelogin_kdf_key(priv_key_pem: &[u8]) -> Vec<u8> {
    derive_key(priv_key_pem, b"prelogin-kdf")
}

fn admin_token_fingerprint_with_key(key: &[u8], admin_token: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(admin_token.as_bytes());
    BASE64URL_NOPAD.encode(&mac.finalize().into_bytes())
}

fn prelogin_kdf_index_with_key(key: &[u8], email: &str, len: usize) -> usize {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(email.as_bytes());
    let tag = mac.finalize().into_bytes();
    usize::from(u16::from_be_bytes([tag[0], tag[1]])) % len
}

fn keys() -> &'static Keys {
    KEYS.get().expect("Keys are initialized before handling a request")
}

/// Returns an index in `0..len` derived from the email, the same for every request
pub fn prelogin_kdf_index(email: &str, len: usize) -> usize {
    prelogin_kdf_index_with_key(&keys().prelogin_kdf, email, len)
}

pub async fn encode_jwt<T: Serialize>(claims: &T) -> String {
    let payload = serde_json::to_vec(claims).expect("Claims serialize to JSON");
    let message = format!("{}.{}", BASE64URL_NOPAD.encode(JWT_HEADER.as_bytes()), BASE64URL_NOPAD.encode(&payload));
    let signature = sign(message.as_bytes()).await.unwrap_or_else(|e| panic!("Error encoding jwt {e:?}"));
    format!("{message}.{}", BASE64URL_NOPAD.encode(&signature))
}

#[cfg(target_arch = "wasm32")]
async fn sign(message: &[u8]) -> Result<Vec<u8>, Error> {
    use crate::crypto::webcrypto;

    if let Some(key) = SIGNING_KEY.with_borrow(Clone::clone) {
        return webcrypto::sign_rs256(&key, message).await;
    }
    let key = webcrypto::import_rs256_key(&keys().private_pkcs8).await?;
    SIGNING_KEY.set(Some(key.clone()));
    webcrypto::sign_rs256(&key, message).await
}

#[cfg(not(target_arch = "wasm32"))]
async fn sign(_message: &[u8]) -> Result<Vec<u8>, Error> {
    unimplemented!("Tokens are only signed in the Workers runtime")
}

pub fn decode_jwt<T: DeserializeOwned>(token: &str, issuer: String) -> Result<T, Error> {
    let mut validation = jsonwebtoken::Validation::new(JWT_ALGORITHM);
    validation.leeway = 30; // 30 seconds
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.set_issuer(&[issuer]);

    let token = token.replace(char::is_whitespace, "");
    match jsonwebtoken::decode(&token, &keys().public, &validation) {
        Ok(d) => Ok(d.claims),
        Err(err) => match *err.kind() {
            ErrorKind::InvalidToken => err!("Token is invalid"),
            ErrorKind::InvalidIssuer => err!("Issuer is invalid"),
            ErrorKind::ExpiredSignature => err!("Token has expired"),
            _ => err!(format!("Error decoding JWT: {:?}", err)),
        },
    }
}

pub fn decode_refresh(token: &str) -> Result<RefreshJwtClaims, Error> {
    decode_jwt(token, JWT_LOGIN_ISSUER.to_string())
}

pub fn decode_login(token: &str) -> Result<LoginJwtClaims, Error> {
    decode_jwt(token, JWT_LOGIN_ISSUER.to_string())
}

pub fn decode_send(token: &str) -> Result<BasicJwtClaims, Error> {
    decode_jwt(token, JWT_SEND_ISSUER.to_string())
}

pub fn decode_file_download(token: &str) -> Result<FileDownloadClaims, Error> {
    decode_jwt(token, JWT_FILE_DOWNLOAD_ISSUER.to_string())
}

pub fn decode_register_verify(token: &str) -> Result<RegisterVerifyClaims, Error> {
    decode_jwt(token, JWT_REGISTER_VERIFY_ISSUER.to_string())
}

pub fn decode_delete(token: &str) -> Result<BasicJwtClaims, Error> {
    decode_jwt(token, JWT_DELETE_ISSUER.to_string())
}

pub fn decode_verify_email(token: &str) -> Result<VerifyEmailJwtClaims, Error> {
    decode_jwt(token, JWT_VERIFYEMAIL_ISSUER.to_string())
}

pub fn decode_invite(token: &str) -> Result<InviteJwtClaims, Error> {
    decode_jwt(token, JWT_INVITE_ISSUER.to_string())
}

pub fn decode_admin(token: &str) -> Result<AdminJwtClaims, Error> {
    let claims: AdminJwtClaims = decode_jwt(token, JWT_ADMIN_ISSUER.to_string())?;
    if claims.sub != "admin_panel" {
        err!("Invalid admin token subject");
    }
    let Some(admin_token) = CONFIG.admin_token().filter(|t| !t.is_empty()) else {
        err!("Admin token is not configured");
    };
    let expected_fp = admin_token_fingerprint_with_key(&keys().admin_fp_key, &admin_token);
    if !crate::crypto::ct_eq(&claims.tok_fp, expected_fp) {
        err!("Admin session invalidated by token rotation");
    }
    Ok(claims)
}

pub fn decode_2fa_remember(token: &str) -> Result<TwoFactorRememberClaims, Error> {
    decode_jwt(token, JWT_2FA_REMEMBER_ISSUER.to_string())
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LoginJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: UserId,

    pub premium: bool,
    pub name: String,
    pub email: String,
    pub email_verified: bool,

    // ---
    // Disabled these keys to be added to the JWT since they could cause the JWT to get too large
    // Also These key/value pairs are not used anywhere by either Vaultwarden or Bitwarden Clients
    // Because these might get used in the future, and they are added by the Bitwarden Server, lets keep it, but then commented out
    // See: https://github.com/dani-garcia/vaultwarden/issues/4156
    // ---
    // pub orgowner: Vec<String>,
    // pub orgadmin: Vec<String>,
    // pub orguser: Vec<String>,
    // pub orgmanager: Vec<String>,

    // user security_stamp
    pub sstamp: String,
    // device uuid
    pub device: DeviceId,
    // what kind of device, like FirefoxBrowser or Android derived from DeviceType
    pub devicetype: String,
    // the type of client_id, like web, cli, desktop, browser or mobile
    pub client_id: String,

    // [ "api", "offline_access" ]
    pub scope: Vec<String>,
    // [ "Application" ]
    pub amr: Vec<String>,
}

impl LoginJwtClaims {
    pub fn new(
        device: &Device,
        user: &User,
        nbf: i64,
        exp: i64,
        scope: Vec<String>,
        client_id: Option<String>,
        now: DateTime<Utc>,
    ) -> Self {
        if exp <= (now + *BW_EXPIRATION).timestamp() {
            warn!("Raise access_token lifetime to more than 5min.");
        }

        // Create the JWT claims struct, to send to the client
        Self {
            nbf,
            exp,
            iss: JWT_LOGIN_ISSUER.to_string(),
            sub: user.uuid.clone(),
            premium: true,
            name: user.name.clone(),
            email: user.email.clone(),
            email_verified: user.verified(),
            sstamp: user.security_stamp.clone(),
            device: device.uuid.clone(),
            devicetype: DeviceType::from_i32(device.atype).to_string(),
            client_id: client_id.unwrap_or("undefined".to_owned()),
            scope,
            amr: vec!["Application".into()],
        }
    }

    pub fn default(device: &Device, user: &User, auth_method: &AuthMethod, client_id: Option<String>) -> Self {
        let time_now = Utc::now();
        Self::new(
            device,
            user,
            time_now.timestamp(),
            (time_now + *DEFAULT_ACCESS_VALIDITY).timestamp(),
            auth_method.scope_vec(),
            client_id,
            time_now,
        )
    }

    pub async fn token(&self) -> String {
        encode_jwt(&self).await
    }

    pub fn expires_in(&self) -> i64 {
        self.exp - Utc::now().timestamp()
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FileDownloadClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: CipherId,

    pub file_id: AttachmentId,
}

pub fn generate_file_download_claims(cipher_id: CipherId, file_id: AttachmentId) -> FileDownloadClaims {
    let time_now = Utc::now();
    FileDownloadClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + TimeDelta::try_minutes(1).unwrap()).timestamp(),
        iss: JWT_FILE_DOWNLOAD_ISSUER.to_string(),
        sub: cipher_id,
        file_id,
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BasicJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: String,
}

impl BasicJwtClaims {
    pub fn expires_in(&self) -> i64 {
        self.exp - Utc::now().timestamp()
    }

    pub async fn token(&self) -> String {
        encode_jwt(&self).await
    }
}

pub fn generate_send_claims(send_id: &SendId, file_id: &SendFileId) -> BasicJwtClaims {
    let time_now = Utc::now();
    BasicJwtClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + TimeDelta::try_minutes(2).unwrap()).timestamp(),
        iss: JWT_SEND_ISSUER.to_string(),
        sub: format!("{send_id}/{file_id}"),
    }
}

fn calculate_invite_expire_hours(time_now: &DateTime<Utc>) -> Result<DateTime<Utc>, Error> {
    let hours = i64::from(CONFIG.invitation_expiration_hours());
    let Some(hours_delta) = TimeDelta::try_hours(hours) else {
        err!("Unable to calculate time delta for invitation expiration. Check `INVITATION_EXPIRATION_HOURS`.");
    };
    let Some(exp) = time_now.checked_add_signed(hours_delta) else {
        err!("Unable to calculate invitation expiration. Check `INVITATION_EXPIRATION_HOURS`.");
    };
    Ok(exp)
}

pub fn generate_delete_claims(uuid: String) -> Result<BasicJwtClaims, Error> {
    let time_now = Utc::now();
    let exp = calculate_invite_expire_hours(&time_now)?;
    Ok(BasicJwtClaims {
        nbf: time_now.timestamp(),
        exp: exp.timestamp(),
        iss: JWT_DELETE_ISSUER.to_string(),
        sub: uuid,
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VerifyEmailJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: String,
    // Email bound at issuance time
    pub email: String,
}

pub fn generate_verify_email_claims(user_id: &UserId, email: &str) -> Result<VerifyEmailJwtClaims, Error> {
    let time_now = Utc::now();
    let exp = calculate_invite_expire_hours(&time_now)?;
    Ok(VerifyEmailJwtClaims {
        nbf: time_now.timestamp(),
        exp: exp.timestamp(),
        iss: JWT_VERIFYEMAIL_ISSUER.to_string(),
        sub: user_id.to_string(),
        email: email.to_lowercase(),
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct InviteJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: UserId,

    pub email: String,
    pub org_id: String,
    pub member_id: String,
    pub invited_by_email: Option<String>,
}

pub fn generate_invite_claims(
    user_id: UserId,
    email: String,
    org_id: String,
    member_id: String,
    invited_by_email: Option<String>,
) -> Result<InviteJwtClaims, Error> {
    let time_now = Utc::now();
    let exp = calculate_invite_expire_hours(&time_now)?;
    Ok(InviteJwtClaims {
        nbf: time_now.timestamp(),
        exp: exp.timestamp(),
        iss: JWT_INVITE_ISSUER.to_string(),
        sub: user_id,
        email,
        org_id,
        member_id,
        invited_by_email,
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AdminJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: String,
    // HMAC-SHA256 fingerprint of the configured ADMIN_TOKEN so rotation invalidates existing sessions
    pub tok_fp: String,
}

pub fn generate_admin_claims() -> Result<AdminJwtClaims, Error> {
    let Some(admin_token) = CONFIG.admin_token().filter(|t| !t.is_empty()) else {
        err!("Admin token is not configured");
    };
    let time_now = Utc::now();
    let lifetime_minutes = i64::from(CONFIG.admin_session_lifetime());
    let Some(minutes_delta) = TimeDelta::try_minutes(lifetime_minutes) else {
        err!("Unable to calculate time delta for admin session lifetime. Check `ADMIN_SESSION_LIFETIME`.");
    };
    let Some(exp) = time_now.checked_add_signed(minutes_delta) else {
        err!("Unable to calculate admin session lifetime. Check `ADMIN_SESSION_LIFETIME`.");
    };
    Ok(AdminJwtClaims {
        nbf: time_now.timestamp(),
        exp: exp.timestamp(),
        iss: JWT_ADMIN_ISSUER.to_string(),
        sub: "admin_panel".to_owned(),
        tok_fp: admin_token_fingerprint_with_key(&keys().admin_fp_key, &admin_token),
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterVerifyClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: String,

    pub name: Option<String>,
    pub verified: bool,
}

pub fn generate_register_verify_claims(
    email: String,
    name: Option<String>,
    verified: bool,
) -> Result<RegisterVerifyClaims, Error> {
    let time_now = Utc::now();
    let exp = if verified {
        calculate_invite_expire_hours(&time_now)?
    } else {
        time_now + TimeDelta::try_minutes(30).unwrap()
    };
    Ok(RegisterVerifyClaims {
        nbf: time_now.timestamp(),
        exp: exp.timestamp(),
        iss: JWT_REGISTER_VERIFY_ISSUER.to_string(),
        sub: email,
        name,
        verified,
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TwoFactorRememberClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: DeviceId,
    // UserId
    pub user_uuid: UserId,
}

pub fn generate_2fa_remember_claims(device_uuid: DeviceId, user_uuid: UserId) -> TwoFactorRememberClaims {
    let time_now = Utc::now();
    TwoFactorRememberClaims {
        nbf: time_now.timestamp(),
        exp: two_factor_remember_expiration(time_now, CONFIG.two_factor_remember_days()),
        iss: JWT_2FA_REMEMBER_ISSUER.to_string(),
        sub: device_uuid,
        user_uuid,
    }
}

fn two_factor_remember_expiration(time_now: DateTime<Utc>, remember_days: i64) -> i64 {
    (time_now + TimeDelta::try_days(remember_days).expect("TWO_FACTOR_REMEMBER_DAYS is validated")).timestamp()
}

//
// Request guards, as axum extractors
//
// Extractors run on the single-threaded Workers event loop, so their futures are
// wrapped in `SendFuture` to satisfy axum's `Send` bound.

#[derive(Serialize, Deserialize)]
pub struct Host {
    pub host: String,
}

impl<S: Send + Sync> FromRequestParts<S> for Host {
    type Rejection = Error;

    async fn from_request_parts(_parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        // DOMAIN, or the URL of the Worker when it is not set
        Ok(Host {
            host: CONFIG.domain(),
        })
    }
}

pub struct ClientHeaders {
    pub device_type: i32,
    pub ip: ClientIp,
}

impl<S: Send + Sync> FromRequestParts<S> for ClientHeaders {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let ip = ClientIp::from_request_parts(parts, state).await?;
        // When unknown or unable to parse, return 'UnknownBrowser'
        let device_type: i32 = header_str(&parts.headers, "device-type")
            .and_then(|d| d.parse().ok())
            .unwrap_or(DeviceType::UnknownBrowser as i32);

        Ok(ClientHeaders {
            device_type,
            ip,
        })
    }
}

pub struct Headers {
    pub host: String,
    pub device: Device,
    pub user: User,
    pub ip: ClientIp,
}

impl<S: Send + Sync> FromRequestParts<S> for Headers {
    type Rejection = Error;

    fn from_request_parts(parts: &mut Parts, state: &S) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        SendFuture::new(async move {
            let host = Host::from_request_parts(parts, state).await?.host;
            let ip = ClientIp::from_request_parts(parts, state).await?;

            // Get access_token
            let access_token: &str = if let Some(a) = header_str(&parts.headers, "Authorization") {
                if let Some(split) = a.rsplit("Bearer ").next() {
                    split
                } else {
                    err_handler!("No access token provided")
                }
            } else {
                err_handler!("No access token provided")
            };

            // Check JWT token is valid and get device and user from it
            let Ok(claims) = decode_login(access_token) else {
                err_handler!("Invalid claim")
            };

            let device_id = claims.device;
            let user_id = claims.sub;

            let Ok(conn) = DbConn::get() else {
                err_handler!("Error getting DB")
            };

            let route_name = stamp_exception_route_name(&parts.method, parts.uri.path());

            let Ok(results) = conn
                .batch_results(vec![
                    Device::find_by_uuid_and_user_query(&device_id, &user_id, &conn),
                    User::find_by_uuid_query(&user_id, &conn),
                ])
                .await
            else {
                err_handler!("Error querying DB")
            };

            let Ok(Some(device)) = first_row::<Device>(&results[0]) else {
                err_handler!("Invalid device id")
            };

            let Ok(Some(user)) = first_row::<User>(&results[1]) else {
                err_handler!("Device has no user associated")
            };

            if !user.enabled {
                err_handler!("User is disabled")
            }

            if user.security_stamp != claims.sstamp {
                if let Some(raw_stamp_exception) = user.stamp_exception.as_deref()
                    && let Ok(stamp_exception) = serde_json::from_str::<UserStampException>(raw_stamp_exception)
                {
                    // Check if the stamp exception has expired first, regardless of the requested route,
                    // so expired exceptions are always cleaned up from the database.
                    if Utc::now().timestamp() > stamp_exception.expire {
                        if let Err(e) =
                            User::clear_expired_stamp_exception(&user.uuid, raw_stamp_exception, &conn).await
                        {
                            error!("Error updating user: {e:#?}");
                        }
                        err_handler!("Stamp exception is expired")
                    }

                    let Some(current_route) = route_name else {
                        err_handler!("Invalid security stamp: Current route and exception route do not match")
                    };

                    if !stamp_exception.routes.iter().any(|r| r == current_route) {
                        err_handler!("Invalid security stamp: Current route and exception route do not match")
                    } else if stamp_exception.security_stamp != claims.sstamp {
                        err_handler!("Invalid security stamp for matched stamp exception")
                    }
                } else {
                    err_handler!("Invalid security stamp")
                }
            }

            Ok(Headers {
                host,
                device,
                user,
                ip,
            })
        })
    }
}

/// Maps axum method + path to upstream Rocket route names used in `UserStampException::routes`.
fn stamp_exception_route_name(method: &Method, path: &str) -> Option<&'static str> {
    let path = path.strip_prefix("/api").unwrap_or(path);
    match (method, path) {
        (&Method::POST, "/accounts/key-management/rotate-user-account-keys") => Some("post_rotatekey"),
        (&Method::GET, "/webauthn") => Some("get_api_webauthn"),
        (&Method::GET, "/accounts/revision-date") => Some("revision_date"),
        (&Method::GET, p) if p.starts_with("/users/") && p.ends_with("/public-key") => Some("get_public_keys"),
        _ => None,
    }
}

//
// Client IP address detection
//
pub struct ClientIp {
    pub ip: IpAddr,
}

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        // Cloudflare sets this header to the address of the client, it can't be spoofed
        let ip = header_str(&parts.headers, "CF-Connecting-IP")
            .and_then(|ip| ip.parse().ok())
            .unwrap_or_else(|| "0.0.0.0".parse().unwrap());

        Ok(ClientIp {
            ip,
        })
    }
}

pub struct ClientVersion(pub semver::Version);

// Like a Rocket `Option<ClientVersion>` guard, a missing or invalid version is `None`
impl<S: Send + Sync> axum::extract::OptionalFromRequestParts<S> for ClientVersion {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Option<Self>, Self::Rejection> {
        let version = header_str(&parts.headers, "Bitwarden-Client-Version");
        Ok(version.and_then(|v| semver::Version::parse(v).ok()).map(ClientVersion))
    }
}

pub struct WsAccessTokenHeader {
    pub access_token: Option<String>,
}

impl<S: Send + Sync> FromRequestParts<S> for WsAccessTokenHeader {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let access_token = header_str(&parts.headers, "Authorization").and_then(|a| {
            let (scheme, token) = a.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then(|| token.trim().to_owned()).filter(|t| !t.is_empty())
        });

        Ok(Self {
            access_token,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum AuthMethod {
    OrgApiKey,
    Password,
    Sso,
    UserApiKey,
}

impl AuthMethod {
    pub fn scope(&self) -> String {
        match self {
            AuthMethod::OrgApiKey => "api.organization".to_owned(),
            AuthMethod::UserApiKey => "api".to_owned(),
            AuthMethod::Password | AuthMethod::Sso => "api offline_access".to_owned(),
        }
    }

    pub fn scope_vec(&self) -> Vec<String> {
        self.scope().split_whitespace().map(str::to_owned).collect()
    }

    pub fn check_scope(&self, scope: Option<&String>) -> ApiResult<String> {
        let method_scope = self.scope();
        match scope {
            None => err!("Missing scope"),
            Some(scope) if scope == &method_scope => Ok(method_scope),
            Some(scope) => err!(format!("Scope ({}) not supported", scope.escape_debug())),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum TokenWrapper {
    Access(String),
    Refresh(String),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RefreshJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: AuthMethod,

    pub device_token: String,

    pub token: Option<TokenWrapper>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthTokens {
    pub refresh_claims: RefreshJwtClaims,
    pub access_claims: LoginJwtClaims,
}

impl AuthTokens {
    pub async fn refresh_token(&self) -> String {
        encode_jwt(&self.refresh_claims).await
    }

    pub async fn access_token(&self) -> String {
        self.access_claims.token().await
    }

    pub fn expires_in(&self) -> i64 {
        self.access_claims.expires_in()
    }

    pub fn scope(&self) -> String {
        self.refresh_claims.sub.scope()
    }

    // Create refresh_token and access_token with default validity
    pub fn new(device: &Device, user: &User, sub: AuthMethod, client_id: Option<String>) -> Self {
        let time_now = Utc::now();

        let access_claims = LoginJwtClaims::default(device, user, &sub, client_id);

        let validity = if device.is_mobile() {
            *MOBILE_REFRESH_VALIDITY
        } else {
            *DEFAULT_REFRESH_VALIDITY
        };

        let refresh_claims = RefreshJwtClaims {
            nbf: time_now.timestamp(),
            exp: (time_now + validity).timestamp(),
            iss: JWT_LOGIN_ISSUER.to_string(),
            sub,
            device_token: device.refresh_token.clone(),
            token: None,
        };

        Self {
            refresh_claims,
            access_claims,
        }
    }
}

pub async fn refresh_tokens(
    ip: &ClientIp,
    refresh_token: &str,
    client_id: Option<String>,
    conn: &DbConn,
) -> ApiResult<(Device, AuthTokens)> {
    let refresh_claims = match decode_refresh(refresh_token) {
        Err(err) => {
            error!("Failed to decode refresh_token from {}: {err:?}", ip.ip);
            err_silent!("Invalid refresh token")
        }
        Ok(claims) => claims,
    };

    // Get device by refresh token
    let Some(mut device) = Device::find_by_refresh_token(&refresh_claims.device_token, conn).await else {
        err!("Invalid refresh token")
    };

    // Update only `updated_at` (guarded on the presented refresh token still matching and the
    // user remaining enabled) and load the user in one D1 round trip without clobbering
    // concurrent `push_token`/`push_uuid` updates or resurrecting a revoked device.
    let results = conn
        .batch_results(vec![
            device.touch_if_refresh_token_matches_query(&refresh_claims.device_token, conn),
            User::find_by_uuid_query(&device.user_uuid, conn),
        ])
        .await?;

    let Some(user) = first_row::<User>(&results[1])? else {
        err!("Impossible to find user")
    };
    if !user.enabled {
        err!("This user has been disabled")
    }
    if !Device::was_updated(&results[0])? {
        err!("Invalid refresh token")
    }

    let auth_tokens = match refresh_claims.sub {
        AuthMethod::Sso => err!("SSO is now disabled, Login again using email and master password"),
        AuthMethod::Password => AuthTokens::new(&device, &user, refresh_claims.sub, client_id),
        _ => err!("Invalid auth method, cannot refresh token"),
    };

    Ok((device, auth_tokens))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_header_matches_jsonwebtoken() {
        let header = serde_json::to_string(&jsonwebtoken::Header::new(JWT_ALGORITHM)).unwrap();
        assert_eq!(header, JWT_HEADER);
    }

    #[test]
    fn prelogin_kdf_key_and_index_are_deterministic() {
        let key_a = derive_prelogin_kdf_key(b"test-rsa-pem-a\n");
        let key_b = derive_prelogin_kdf_key(b"test-rsa-pem-b\n");
        assert_eq!(key_a.len(), 32);
        assert_ne!(key_a, key_b);

        let idx1 = prelogin_kdf_index_with_key(&key_a, "alice@example.com", 6);
        let idx2 = prelogin_kdf_index_with_key(&key_a, "alice@example.com", 6);
        assert_eq!(idx1, idx2);
        assert!(idx1 < 6);
    }

    #[test]
    fn stamp_exception_route_name_matches_expected_routes() {
        assert_eq!(
            stamp_exception_route_name(&Method::POST, "/accounts/key-management/rotate-user-account-keys"),
            Some("post_rotatekey")
        );
        assert_eq!(
            stamp_exception_route_name(&Method::POST, "/api/accounts/key-management/rotate-user-account-keys"),
            Some("post_rotatekey")
        );
        assert_eq!(stamp_exception_route_name(&Method::GET, "/webauthn"), Some("get_api_webauthn"));
        assert_eq!(stamp_exception_route_name(&Method::GET, "/api/accounts/revision-date"), Some("revision_date"));
        assert_eq!(
            stamp_exception_route_name(&Method::GET, "/users/00000000-0000-0000-0000-000000000000/public-key"),
            Some("get_public_keys")
        );
        assert_eq!(stamp_exception_route_name(&Method::GET, "/accounts/key-management/rotate-user-account-keys"), None);
        assert_eq!(stamp_exception_route_name(&Method::GET, "/sync"), None);
    }

    #[test]
    fn auth_method_check_scope() {
        assert!(AuthMethod::Password.check_scope(Some(&"api offline_access".to_owned())).is_ok());
        assert!(AuthMethod::Password.check_scope(Some(&"api".to_owned())).is_err());
        assert!(AuthMethod::Password.check_scope(None).is_err());
    }
}
