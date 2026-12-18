use std::{
    collections::{BTreeMap, HashSet},
    str::FromStr,
    sync::OnceLock,
    time::Duration,
};

use axum::{
    Router,
    routing::{delete, post},
};
use chrono::Utc;
use data_encoding::BASE64URL_NOPAD;
use serde::Deserialize;
use serde_json::Value;
use url::Url;
use uuid::Uuid;
use webauthn_rs::{
    Webauthn, WebauthnBuilder,
    prelude::{
        AttestationFormat, COSEAlgorithm, COSEKey, Credential, ParsedAttestation, Passkey, PasskeyAuthentication,
        PasskeyRegistration,
    },
};
use webauthn_rs_core::crypto::compute_sha256;
use webauthn_rs_proto::{
    AuthenticationExtensionsClientOutputs, AuthenticatorAssertionResponseRaw, AuthenticatorAttestationResponseRaw,
    PublicKeyCredential, RegisterPublicKeyCredential, RegisteredExtensions, RegistrationExtensionsClientOutputs,
    RequestAuthenticationExtensions, UserVerificationPolicy, origin::origins_match,
};

use crate::{
    CONFIG,
    api::{
        ApiResult, Json, JsonResult, PasswordOrOtpData,
        core::{
            log_user_event,
            two_factor::{VerificationTokenData, generate_recover_code_query},
        },
    },
    auth::{Headers, two_factor},
    crypto::ct_eq,
    db::{
        DbConn,
        models::{Device, EventType, TwoFactor, TwoFactorType, UserId},
    },
    error::{Error, MapResult},
};

/// Server-side validity window for pending WebAuthn registration and login challenges.
pub const WEBAUTHN_CHALLENGE_TTL_SECS: i64 = 300;
const MAX_WEBAUTHN_CAS_ATTEMPTS: usize = 3;
const MAX_WEBAUTHN_KEYS: usize = 5;
const MAX_WEBAUTHN_NAME_LEN: usize = 200;

/// Enforces W3C WebAuthn §7.2 step 21 sign-count monotonicity against the stored credential so a
/// non-zero counter that regresses or fails to advance (e.g. from a cloned authenticator or
/// concurrent replay race) is rejected.
fn check_sign_counter(cred: &Passkey, auth_counter: u32) -> Result<(), Error> {
    let stored_counter = Credential::from(cred.clone()).counter;
    if (auth_counter > 0 || stored_counter > 0) && auth_counter <= stored_counter {
        err!(
            "WebAuthn authenticator sign count did not advance",
            ErrorEvent {
                event: EventType::UserFailedLogIn2fa
            }
        );
    }
    Ok(())
}

struct WebauthnState {
    rp_id: String,
    allowed_origins: Vec<Url>,
    webauthn: Webauthn,
}

static WEBAUTHN: OnceLock<Result<WebauthnState, String>> = OnceLock::new();

fn build_webauthn(domain: &str, domain_origin: &str) -> Result<WebauthnState, String> {
    let rp_id = Url::parse(domain)
        .ok()
        .and_then(|u| u.domain().map(str::to_owned))
        .ok_or_else(|| "Configured `DOMAIN` is not compatible with Webauthn".to_owned())?;
    let rp_origin =
        Url::parse(domain_origin).map_err(|e| format!("Configured `DOMAIN` origin is invalid for Webauthn: {e}"))?;

    let webauthn = WebauthnBuilder::new(&rp_id, &rp_origin)
        .map_err(|e| format!("Creating WebauthnBuilder failed: {e}"))?
        .rp_name(domain)
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| format!("Building Webauthn failed: {e}"))?;

    Ok(WebauthnState {
        rp_id,
        allowed_origins: vec![rp_origin],
        webauthn,
    })
}

fn webauthn_state() -> ApiResult<&'static WebauthnState> {
    let state = WEBAUTHN.get_or_init(|| build_webauthn(&CONFIG.domain(), &CONFIG.domain_origin()));
    match state {
        Ok(state) => Ok(state),
        Err(msg) => err!(msg.clone()),
    }
}

pub fn routes() -> Router {
    Router::new()
        .route("/two-factor/get-webauthn", post(get_webauthn))
        .route("/two-factor/get-webauthn-challenge", post(generate_webauthn_challenge))
        .route("/two-factor/webauthn", post(activate_webauthn).put(activate_webauthn_put).delete(delete_webauthn))
        .route("/two-factor/webauthn/all", delete(delete_webauthns))
}

/// Decodes standard Base64 or Base64URL (padded or unpadded) into raw bytes.
/// Bitwarden clients vary between Base64URL and standard Base64 across web, desktop, and mobile.
fn decode_b64_bytes(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim().trim_end_matches('=');
    let mut normalized = String::with_capacity(trimmed.len());
    for b in trimmed.bytes() {
        match b {
            b'+' => normalized.push('-'),
            b'/' => normalized.push('_'),
            _ => normalized.push(char::from(b)),
        }
    }
    BASE64URL_NOPAD.decode(normalized.as_bytes()).map_err(|e| format!("Invalid base64 data: {e}"))
}

mod b64_bytes {
    use serde::{Deserializer, de};

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let s = <String as serde::Deserialize>::deserialize(deserializer)?;
        super::decode_b64_bytes(&s).map_err(de::Error::custom)
    }
}

mod opt_b64_bytes {
    use serde::{Deserializer, de};

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error> {
        let opt = <Option<String> as serde::Deserialize>::deserialize(deserializer)?;
        match opt {
            Some(s) if !s.trim().is_empty() => super::decode_b64_bytes(&s).map(Some).map_err(de::Error::custom),
            _ => Ok(None),
        }
    }
}

// Some old u2f structs kept for deleting legacy migrated entries when a Vaultwarden DB is imported.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Registration {
    pub key_handle: Vec<u8>,
    pub pub_key: Vec<u8>,
    pub attestation_cert: Option<Vec<u8>>,
    pub device_name: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct U2FRegistration {
    pub id: i32,
    pub name: String,
    pub reg: Registration,
    pub counter: u32,
    compromised: bool,
    pub migrated: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebauthnRegistration {
    pub id: i32,
    pub name: String,
    pub migrated: bool,

    pub credential: Passkey,
}

impl WebauthnRegistration {
    fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "migrated": self.migrated,
        })
    }

    fn set_backup_eligible(&mut self, backup_eligible: bool, backup_state: bool) -> bool {
        let mut changed = false;
        let mut cred: Credential = self.credential.clone().into();

        if cred.backup_state != backup_state {
            cred.backup_state = backup_state;
            changed = true;
        }

        if backup_eligible && !cred.backup_eligible {
            cred.backup_eligible = true;
            changed = true;
        }

        self.credential = cred.into();
        changed
    }
}

#[worker::send]
async fn get_webauthn(data: Json<PasswordOrOtpData>, headers: Headers, conn: DbConn) -> JsonResult {
    if !CONFIG.is_webauthn_2fa_supported() {
        err!("Configured `DOMAIN` is not compatible with Webauthn")
    }

    let data: PasswordOrOtpData = data.into_inner();
    let user = headers.user;

    data.validate(&user, false, &conn).await?;

    let (enabled, registrations) = get_webauthn_registrations(&user.uuid, &conn).await?;
    let keys: Vec<i32> = registrations.iter().map(|r| r.id).collect();
    let registrations_json: Vec<Value> = registrations.iter().map(WebauthnRegistration::to_json).collect();
    let verification_token = two_factor::webauthn_token(user.uuid, keys, enabled).await;

    Ok(Json(json!({
        "webAuthn": json!({
            "enabled": enabled,
            "keys": registrations_json,
        }),
        "userVerificationToken": verification_token,
    })))
}

#[worker::send]
async fn generate_webauthn_challenge(data: Json<VerificationTokenData>, headers: Headers, conn: DbConn) -> JsonResult {
    let wa = webauthn_state()?;
    let user = headers.user;

    let (enabled, registrations) = get_webauthn_registrations(&user.uuid, &conn).await?;
    let keys: Vec<i32> = registrations.iter().map(|r| r.id).collect();
    let creds = registrations
        .into_iter()
        .map(|r| r.credential.cred_id().to_owned()) // We return the credentialIds to the clients to avoid double registering
        .collect();

    two_factor::validate_webauthn(&data.user_verification_token, &user.uuid, &keys, enabled)?;

    let (mut challenge, state) = wa.webauthn.start_passkey_registration(
        Uuid::from_str(&user.uuid).expect("Failed to parse UUID"), // Should never fail
        &user.email,
        user.display_name(),
        Some(creds),
    )?;

    let mut state = serde_json::to_value(&state)?;
    state["rs"]["policy"] = Value::String("discouraged".to_owned());
    if let Some(ext) = state["rs"]["extensions"].as_object_mut() {
        ext.clear();
    }

    let mut tf =
        TwoFactor::new(user.uuid.clone(), TwoFactorType::WebauthnRegisterChallenge, serde_json::to_string(&state)?);
    tf.last_used = Utc::now().timestamp();
    tf.save(&conn).await?;

    // Because for this flow we abuse the passkeys as 2FA, and use it more like a security key,
    // we need to modify some of the default settings defined by `start_passkey_registration()`.
    challenge.public_key.extensions = None;
    if let Some(asc) = challenge.public_key.authenticator_selection.as_mut() {
        asc.user_verification = UserVerificationPolicy::Discouraged_DO_NOT_USE;
    }

    let mut challenge_value = serde_json::to_value(challenge.public_key)?;
    challenge_value["status"] = "ok".into();
    challenge_value["errorMessage"] = "".into();

    Ok(Json(json!({
        "options": challenge_value
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnableWebauthnData {
    id: i32,
    name: String,
    device_response: RegisterPublicKeyCredentialCopy,
    user_verification_token: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterPublicKeyCredentialCopy {
    pub id: String,
    #[serde(with = "b64_bytes")]
    pub raw_id: Vec<u8>,
    pub response: AuthenticatorAttestationResponseRawCopy,
    pub r#type: String,
}

// Copied from AuthenticatorAttestationResponseRaw to accept Bitwarden's `clientDataJson` / `AttestationObject` casing
// and both Base64URL and standard Base64 encoding.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorAttestationResponseRawCopy {
    #[serde(rename = "AttestationObject", alias = "attestationObject", with = "b64_bytes")]
    pub attestation_object: Vec<u8>,
    #[serde(rename = "clientDataJson", alias = "clientDataJSON", with = "b64_bytes")]
    pub client_data_json: Vec<u8>,
}

impl From<RegisterPublicKeyCredentialCopy> for RegisterPublicKeyCredential {
    fn from(r: RegisterPublicKeyCredentialCopy) -> Self {
        Self {
            id: r.id,
            raw_id: r.raw_id,
            response: AuthenticatorAttestationResponseRaw {
                attestation_object: r.response.attestation_object,
                client_data_json: r.response.client_data_json,
                transports: None,
            },
            type_: r.r#type,
            extensions: RegistrationExtensionsClientOutputs::default(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredentialCopy {
    pub id: String,
    #[serde(with = "b64_bytes")]
    pub raw_id: Vec<u8>,
    pub response: AuthenticatorAssertionResponseRawCopy,
    #[serde(default)]
    pub extensions: AuthenticationExtensionsClientOutputs,
    pub r#type: String,
}

// Copied from AuthenticatorAssertionResponseRaw to accept Bitwarden's `clientDataJson` casing
// and both Base64URL and standard Base64 encoding.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorAssertionResponseRawCopy {
    #[serde(with = "b64_bytes")]
    pub authenticator_data: Vec<u8>,
    #[serde(rename = "clientDataJson", alias = "clientDataJSON", with = "b64_bytes")]
    pub client_data_json: Vec<u8>,
    #[serde(with = "b64_bytes")]
    pub signature: Vec<u8>,
    #[serde(default, with = "opt_b64_bytes")]
    pub user_handle: Option<Vec<u8>>,
}

impl From<PublicKeyCredentialCopy> for PublicKeyCredential {
    fn from(r: PublicKeyCredentialCopy) -> Self {
        Self {
            id: r.id,
            raw_id: r.raw_id,
            response: AuthenticatorAssertionResponseRaw {
                authenticator_data: r.response.authenticator_data,
                client_data_json: r.response.client_data_json,
                signature: r.response.signature,
                user_handle: r.response.user_handle,
            },
            extensions: r.extensions,
            type_: r.r#type,
        }
    }
}

/// Verifies a WebAuthn registration response (W3C WebAuthn Level 2/3 §7.1 for `attestation: none`)
/// and produces a `webauthn_rs::prelude::Passkey`.
///
/// `webauthn-rs-core 0.6.3`'s `register_credential()` calls `std::time::SystemTime::now()`
/// unconditionally (which panics on `wasm32-unknown-unknown`), even though `current_time` is only
/// ever used when `attestation_cas` is `Some(...)`. Doing the §7.1 checks here with
/// `webauthn-rs-core`'s own `origins_match`, `compute_sha256`, and `COSEKey::try_from` keeps
/// registration wasm32-safe while storing the exact same `Passkey` format that
/// `Webauthn::finish_passkey_authentication` verifies.
fn verify_passkey_registration(
    rp_id: &str,
    allowed_origins: &[Url],
    reg: &RegisterPublicKeyCredential,
    state: &PasskeyRegistration,
) -> Result<Passkey, Error> {
    #[derive(Deserialize)]
    struct StoredPasskeyRegistration {
        rs: StoredRegistrationState,
    }

    #[derive(Deserialize)]
    struct StoredRegistrationState {
        policy: UserVerificationPolicy,
        #[serde(default)]
        exclude_credentials: Vec<String>,
        challenge: String,
        credential_algorithms: Vec<COSEAlgorithm>,
        allow_synchronised_authenticators: bool,
    }

    #[derive(Deserialize)]
    struct CollectedClientData {
        #[serde(rename = "type")]
        type_: String,
        challenge: String,
        origin: Url,
        #[serde(rename = "crossOrigin")]
        cross_origin: Option<bool>,
    }

    const FLAG_USER_PRESENT: u8 = 0x01;
    const FLAG_USER_VERIFIED: u8 = 0x04;
    const FLAG_BACKUP_ELIGIBLE: u8 = 0x08;
    const FLAG_BACKUP_STATE: u8 = 0x10;
    const FLAG_ATTESTED_CRED_DATA: u8 = 0x40;
    const FLAG_EXTENSION_DATA: u8 = 0x80;
    const MAX_CRED_ID_LEN: usize = 1023;

    let stored: StoredPasskeyRegistration = serde_json::from_value(serde_json::to_value(state)?)?;
    let rs = stored.rs;
    let expected_challenge = decode_b64_bytes(&rs.challenge).map_err(|e| Error::new("Invalid challenge state", e))?;
    let exclude_credentials: Vec<Vec<u8>> = rs
        .exclude_credentials
        .iter()
        .map(|id| decode_b64_bytes(id).map_err(|e| Error::new("Invalid exclude credential state", e)))
        .collect::<Result<_, _>>()?;

    let client_data: CollectedClientData = serde_json::from_slice(&reg.response.client_data_json)
        .map_err(|e| Error::new("Invalid WebAuthn clientDataJSON", e.to_string()))?;

    if client_data.type_ != "webauthn.create" {
        err!("Invalid WebAuthn clientData type");
    }

    let got_challenge =
        decode_b64_bytes(&client_data.challenge).map_err(|e| Error::new("Invalid WebAuthn challenge encoding", e))?;
    if !ct_eq(&got_challenge, &expected_challenge) {
        err!("WebAuthn challenge mismatch");
    }

    if !allowed_origins.iter().any(|allowed| origins_match(false, false, &client_data.origin, allowed)) {
        err!("WebAuthn origin mismatch");
    }

    if client_data.cross_origin.unwrap_or(false) {
        err!("WebAuthn cross-origin registration is not allowed");
    }

    let att_obj: serde_cbor_2::Value = serde_cbor_2::from_slice(&reg.response.attestation_object)
        .map_err(|e| Error::new("Invalid WebAuthn attestationObject CBOR", e.to_string()))?;
    let serde_cbor_2::Value::Map(att_map) = att_obj else {
        err!("Invalid WebAuthn attestationObject structure");
    };

    let Some(serde_cbor_2::Value::Text(fmt)) = att_map.get(&serde_cbor_2::Value::Text("fmt".to_owned())) else {
        err!("Missing WebAuthn attestation format");
    };
    let Some(serde_cbor_2::Value::Map(att_stmt)) = att_map.get(&serde_cbor_2::Value::Text("attStmt".to_owned())) else {
        err!("Missing WebAuthn attestation statement");
    };
    let Some(serde_cbor_2::Value::Bytes(auth_data)) = att_map.get(&serde_cbor_2::Value::Text("authData".to_owned()))
    else {
        err!("Missing WebAuthn authenticator data");
    };

    let Ok(attest_format) = AttestationFormat::try_from(fmt.as_str()) else {
        err!("Unsupported WebAuthn attestation format");
    };
    if matches!(attest_format, AttestationFormat::AndroidSafetyNet) {
        err!("Unsupported WebAuthn attestation format");
    }
    // We always request `attestation: "none"` with no attestation CA verification; enforce empty
    // `attStmt` for `none` and store `AttestationFormat::None` for any self/unverified statements.
    if matches!(attest_format, AttestationFormat::None) && !att_stmt.is_empty() {
        err!("Invalid WebAuthn none attestation statement");
    }

    // authData = rpIdHash (32) || flags (1) || signCount (4) || attestedCredentialData || [extensions]
    if auth_data.len() < 37 {
        err!("WebAuthn authenticator data is too short");
    }

    let expected_rp_id_hash = compute_sha256(rp_id.as_bytes());
    if !ct_eq(&auth_data[..32], expected_rp_id_hash) {
        err!("WebAuthn RP ID hash mismatch");
    }

    let flags = auth_data[32];
    let user_present = (flags & FLAG_USER_PRESENT) != 0;
    let user_verified = (flags & FLAG_USER_VERIFIED) != 0;
    let backup_eligible = (flags & FLAG_BACKUP_ELIGIBLE) != 0;
    let backup_state = (flags & FLAG_BACKUP_STATE) != 0;
    let has_attested_cred_data = (flags & FLAG_ATTESTED_CRED_DATA) != 0;
    let has_extensions = (flags & FLAG_EXTENSION_DATA) != 0;

    if !user_present {
        err!("WebAuthn user presence flag not set");
    }
    if matches!(rs.policy, UserVerificationPolicy::Required) && !user_verified {
        err!("WebAuthn user verification required");
    }
    if !has_attested_cred_data {
        err!("WebAuthn attested credential data missing");
    }
    if backup_state && !backup_eligible {
        err!("WebAuthn credential indicates backed up without backup eligibility");
    }
    if !rs.allow_synchronised_authenticators && backup_eligible {
        err!("WebAuthn synchronised credentials are not allowed");
    }

    let counter = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);

    // attestedCredentialData = aaguid (16) || credentialIdLength (2) || credentialId || credentialPublicKey
    if auth_data.len() < 55 {
        err!("WebAuthn attested credential data is truncated");
    }
    let cred_id_len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
    if cred_id_len == 0 || cred_id_len > MAX_CRED_ID_LEN || auth_data.len() <= 55 + cred_id_len {
        err!("Invalid WebAuthn credential ID length");
    }

    let cred_id = auth_data[55..55 + cred_id_len].to_vec();
    if exclude_credentials.iter().any(|existing| ct_eq(existing, &cred_id)) {
        err!("WebAuthn credential is already registered");
    }

    let mut de = serde_cbor_2::Deserializer::from_slice(&auth_data[55 + cred_id_len..]);
    let pk_cbor = serde_cbor_2::Value::deserialize(&mut de)
        .map_err(|e| Error::new("Invalid WebAuthn credential public key CBOR", e.to_string()))?;
    if has_extensions {
        let _exts: BTreeMap<serde_cbor_2::Value, serde_cbor_2::Value> = Deserialize::deserialize(&mut de)
            .map_err(|e| Error::new("Invalid WebAuthn authenticator extensions CBOR", e.to_string()))?;
    }
    if de.end().is_err() {
        err!("Unexpected trailing bytes in WebAuthn authenticator data");
    }

    let cose_key = COSEKey::try_from(&pk_cbor)?;
    if !rs.credential_algorithms.contains(&cose_key.type_) {
        err!("WebAuthn credential algorithm is not allowed");
    }

    let cred = Credential {
        cred_id,
        cred: cose_key,
        counter,
        transports: reg.response.transports.clone(),
        user_verified,
        backup_eligible,
        backup_state,
        registration_policy: rs.policy,
        extensions: RegisteredExtensions::none(),
        attestation: ParsedAttestation::default(),
        attestation_format: AttestationFormat::None,
    };

    Ok(Passkey::from(cred))
}

#[worker::send]
async fn activate_webauthn(data: Json<EnableWebauthnData>, headers: Headers, conn: DbConn) -> JsonResult {
    let wa = webauthn_state()?;
    let data: EnableWebauthnData = data.into_inner();
    let user = headers.user;

    let mut existing = TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::Webauthn, &conn).await?;
    let initial_registrations: Vec<WebauthnRegistration> = match &existing {
        Some(tf) => serde_json::from_str(&tf.data)?,
        None => Vec::new(),
    };
    let initial_keys: Vec<i32> = initial_registrations.iter().map(|r| r.id).collect();
    two_factor::validate_webauthn(&data.user_verification_token, &user.uuid, &initial_keys, !initial_keys.is_empty())?;

    let name = data.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > MAX_WEBAUTHN_NAME_LEN {
        err!("Invalid WebAuthn key name");
    }

    if initial_registrations.len() >= MAX_WEBAUTHN_KEYS {
        err!("Maximum number of WebAuthn keys reached");
    }
    if initial_registrations.iter().any(|r| r.id == data.id) {
        err!("WebAuthn key ID is already in use");
    }

    // Atomically retrieve and delete the saved challenge state (single-use).
    let state = if let Some(tf) =
        TwoFactor::take_by_user_and_type(&user.uuid, TwoFactorType::WebauthnRegisterChallenge, &conn).await?
    {
        if tf.last_used <= 0 || Utc::now().timestamp() - tf.last_used > WEBAUTHN_CHALLENGE_TTL_SECS {
            err!("WebAuthn registration challenge has expired");
        }
        serde_json::from_str::<PasskeyRegistration>(&tf.data)?
    } else {
        err!("Can't recover challenge")
    };

    let reg: RegisterPublicKeyCredential = data.device_response.into();
    let credential = verify_passkey_registration(&wa.rp_id, &wa.allowed_origins, &reg, &state)?;
    let new_reg = WebauthnRegistration {
        id: data.id,
        name,
        migrated: false,
        credential,
    };

    // Persist with optimistic CAS (retrying only if key IDs stayed identical, e.g. a concurrent
    // login bumped a sign counter) and atomically ensure a recovery code exists.
    let mut final_registrations = None;
    for attempt in 0..MAX_WEBAUTHN_CAS_ATTEMPTS {
        if attempt > 0 {
            existing = TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::Webauthn, &conn).await?;
        }
        let mut registrations: Vec<WebauthnRegistration> = match &existing {
            Some(tf) => serde_json::from_str(&tf.data)?,
            None => Vec::new(),
        };
        let current_keys: Vec<i32> = registrations.iter().map(|r| r.id).collect();
        if current_keys != initial_keys {
            err!("WebAuthn keys changed concurrently, please try again");
        }
        if registrations.len() >= MAX_WEBAUTHN_KEYS {
            err!("Maximum number of WebAuthn keys reached");
        }
        if registrations.iter().any(|r| r.id == new_reg.id) {
            err!("WebAuthn key ID is already in use");
        }
        if registrations.iter().any(|r| ct_eq(r.credential.cred_id(), new_reg.credential.cred_id())) {
            err!("WebAuthn credential is already registered");
        }

        registrations.push(new_reg.clone());
        let new_data = serde_json::to_string(&registrations)?;

        let results = if let Some(ref tf) = existing {
            conn.batch_results(vec![
                tf.compare_and_swap_data_query(&tf.data, &new_data, &conn),
                generate_recover_code_query(&user, &conn),
            ])
            .await
            .map_res("Error saving WebAuthn twofactor")?
        } else {
            let new_tf = TwoFactor::new(user.uuid.clone(), TwoFactorType::Webauthn, new_data);
            conn.batch_results(vec![new_tf.insert_new_query(&conn), generate_recover_code_query(&user, &conn)])
                .await
                .map_res("Error saving WebAuthn twofactor")?
        };

        if TwoFactor::row_affected(&results[0])? {
            final_registrations = Some(registrations);
            break;
        }
    }

    let Some(registrations) = final_registrations else {
        err!("WebAuthn keys changed concurrently, please try again");
    };

    log_user_event(EventType::UserUpdated2fa, &user.uuid, headers.device.atype, &headers.ip.ip, &conn).await;

    Ok(Json(json!({
        "webAuthn": json!({
            "enabled": true,
            "keys": registrations.iter().map(WebauthnRegistration::to_json).collect::<Vec<Value>>(),
        }),
    })))
}

#[worker::send]
async fn activate_webauthn_put(data: Json<EnableWebauthnData>, headers: Headers, conn: DbConn) -> JsonResult {
    activate_webauthn(data, headers, conn).await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteWebauthnData {
    id: i32,
    user_verification_token: String,
}

#[worker::send]
async fn delete_webauthn(data: Json<DeleteWebauthnData>, headers: Headers, conn: DbConn) -> JsonResult {
    inner_delete_webauthns(&data.user_verification_token, |key| key.id != data.id, headers, &conn).await
}

#[worker::send]
async fn delete_webauthns(data: Json<VerificationTokenData>, headers: Headers, conn: DbConn) -> JsonResult {
    inner_delete_webauthns(&data.user_verification_token, |_| false, headers, &conn).await
}

async fn inner_delete_webauthns(
    token: &str,
    retain: impl Fn(&WebauthnRegistration) -> bool,
    headers: Headers,
    conn: &DbConn,
) -> JsonResult {
    let user = headers.user;

    let Some(mut tf) = TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::Webauthn, conn).await? else {
        err!("Webauthn data not found!")
    };

    let initial_keys: Vec<WebauthnRegistration> = serde_json::from_str(&tf.data)?;
    let initial_keys_id: Vec<i32> = initial_keys.iter().map(|r| r.id).collect();
    two_factor::validate_webauthn(token, &user.uuid, &initial_keys_id, true)?;

    for attempt in 0..MAX_WEBAUTHN_CAS_ATTEMPTS {
        if attempt > 0 {
            let Some(reloaded) = TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::Webauthn, conn).await?
            else {
                err!("WebAuthn keys changed concurrently, please try again");
            };
            tf = reloaded;
        }

        let mut keys: Vec<WebauthnRegistration> = serde_json::from_str(&tf.data)?;
        let current_keys_id: Vec<i32> = keys.iter().map(|r| r.id).collect();
        if current_keys_id != initial_keys_id {
            err!("WebAuthn keys changed concurrently, please try again");
        }

        let mut removed: HashSet<Vec<u8>> = HashSet::new();
        let mut migrated = false;

        keys.retain(|key| {
            let retained = retain(key);
            if !retained {
                removed.insert(key.credential.cred_id().clone());
                migrated = migrated || key.migrated;
            }
            retained
        });

        if removed.is_empty() {
            err!("Webauthn entry not found")
        }

        // Atomically clear remembered devices, clean up any migrated legacy U2F entries, and
        // update/delete the WebAuthn row guarded on `tf.data` in one D1 transaction.
        let mut queries =
            vec![Device::clear_twofactor_remember_if_factor_matches_query(&user.uuid, &tf, &tf.data, conn)];

        if migrated && let Some(u2f) = TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::U2f, conn).await? {
            let Ok(mut data) = serde_json::from_str::<Vec<U2FRegistration>>(&u2f.data) else {
                err!("Error parsing U2F data")
            };
            data.retain(|old| !removed.contains(&old.reg.key_handle));
            let u2f_query = if data.is_empty() {
                conn.query(
                    "DELETE FROM twofactor \
                     WHERE uuid = ?1 AND user_uuid = ?2 AND atype = ?3 AND data = ?4 \
                       AND EXISTS (SELECT 1 FROM twofactor WHERE uuid = ?5 AND user_uuid = ?2 AND atype = ?6 AND data = ?7)",
                )
                .bind(&u2f.uuid)
                .bind(&user.uuid)
                .bind(u2f.atype)
                .bind(&u2f.data)
                .bind(&tf.uuid)
                .bind(tf.atype)
                .bind(&tf.data)
            } else {
                let new_u2f_data = serde_json::to_string(&data)?;
                conn.query(
                    "UPDATE twofactor SET data = ?1 \
                     WHERE uuid = ?2 AND user_uuid = ?3 AND atype = ?4 AND data = ?5 \
                       AND EXISTS (SELECT 1 FROM twofactor WHERE uuid = ?6 AND user_uuid = ?3 AND atype = ?7 AND data = ?8)",
                )
                .bind(&new_u2f_data)
                .bind(&u2f.uuid)
                .bind(&user.uuid)
                .bind(u2f.atype)
                .bind(&u2f.data)
                .bind(&tf.uuid)
                .bind(tf.atype)
                .bind(&tf.data)
            };
            queries.push(u2f_query);
        }

        let webauthn_idx = queries.len();
        if keys.is_empty() {
            queries.push(tf.delete_if_data_matches_query(&tf.data, conn));
        } else {
            let new_data = serde_json::to_string(&keys)?;
            queries.push(tf.compare_and_swap_data_query(&tf.data, &new_data, conn));
        }

        let results = conn.batch_results(queries).await.map_res("Error deleting WebAuthn twofactor")?;
        if TwoFactor::row_affected(&results[webauthn_idx])? {
            if keys.is_empty() {
                log_user_event(EventType::UserDisabled2fa, &user.uuid, headers.device.atype, &headers.ip.ip, conn)
                    .await;
            }
            return Ok(Json(json!({
                "webAuthn": json!({
                    "enabled": !keys.is_empty(),
                    "keys": keys.iter().map(WebauthnRegistration::to_json).collect::<Vec<Value>>(),
                }),
            })));
        }
    }

    err!("WebAuthn keys changed concurrently, please try again")
}

pub async fn get_webauthn_registrations(
    user_id: &UserId,
    conn: &DbConn,
) -> Result<(bool, Vec<WebauthnRegistration>), Error> {
    match TwoFactor::find_by_user_and_type(user_id, TwoFactorType::Webauthn, conn).await? {
        Some(tf) => Ok((tf.enabled, serde_json::from_str(&tf.data)?)),
        None => Ok((false, Vec::new())), // If no data, return empty list
    }
}

pub async fn generate_webauthn_login(user_id: &UserId, conn: &DbConn) -> JsonResult {
    let wa = webauthn_state()?;
    // Load saved credentials
    let creds: Vec<Passkey> =
        get_webauthn_registrations(user_id, conn).await?.1.into_iter().map(|r| r.credential).collect();

    if creds.is_empty() {
        err!("No Webauthn devices registered")
    }

    // Generate a challenge based on the credentials
    let (mut response, state) = wa.webauthn.start_passkey_authentication(&creds)?;

    // Modify to discourage user verification
    let mut state = serde_json::to_value(&state)?;
    state["ast"]["policy"] = Value::String("discouraged".to_owned());

    // Add appid for backwards compatibility with U2F credentials migrated from Vaultwarden
    let app_id = format!("{}/app-id.json", CONFIG.domain());
    state["ast"]["appid"] = Value::String(app_id.clone());

    response.public_key.user_verification = UserVerificationPolicy::Discouraged_DO_NOT_USE;
    response
        .public_key
        .extensions
        .get_or_insert(RequestAuthenticationExtensions {
            appid: None,
            uvm: None,
            hmac_get_secret: None,
        })
        .appid = Some(app_id);

    // Save the challenge state for later validation
    let mut tf = TwoFactor::new(user_id.clone(), TwoFactorType::WebauthnLoginChallenge, serde_json::to_string(&state)?);
    tf.last_used = Utc::now().timestamp();
    tf.save(conn).await?;

    // Return challenge to the clients
    Ok(Json(serde_json::to_value(response.public_key)?))
}

/// Returns `true` when two serialized WebAuthn registration lists contain the exact same key IDs
/// and credential IDs (so only counters or backup flags changed, not the set of registered keys).
pub fn same_registration_keys(before_json: &str, after_json: &str) -> bool {
    let (Ok(before), Ok(after)) = (
        serde_json::from_str::<Vec<WebauthnRegistration>>(before_json),
        serde_json::from_str::<Vec<WebauthnRegistration>>(after_json),
    ) else {
        return false;
    };
    before.len() == after.len()
        && before
            .iter()
            .zip(after.iter())
            .all(|(a, b)| a.id == b.id && ct_eq(a.credential.cred_id(), b.credential.cred_id()))
}

/// Validates a WebAuthn login assertion and persists any sign-counter or backup-flag update via
/// optimistic CAS so concurrent key additions/deletions cannot be overwritten or resurrected.
/// Returns `Ok(Some(updated_data))` when the stored `twofactor.data` JSON was updated.
pub async fn validate_webauthn_login(user_id: &UserId, response: &str, conn: &DbConn) -> ApiResult<Option<String>> {
    const FLAG_BACKUP_ELIGIBLE: u8 = 0b0000_1000;
    const FLAG_BACKUP_STATE: u8 = 0b0001_0000;

    let wa = webauthn_state()?;
    let mut state = if let Some(tf) =
        TwoFactor::take_by_user_and_type(user_id, TwoFactorType::WebauthnLoginChallenge, conn).await?
    {
        if tf.last_used <= 0 || Utc::now().timestamp() - tf.last_used > WEBAUTHN_CHALLENGE_TTL_SECS {
            err!(
                "WebAuthn login challenge has expired",
                ErrorEvent {
                    event: EventType::UserFailedLogIn2fa
                }
            )
        }
        serde_json::from_str::<PasskeyAuthentication>(&tf.data)?
    } else {
        err!(
            "Can't recover login challenge",
            ErrorEvent {
                event: EventType::UserFailedLogIn2fa
            }
        )
    };

    let rsp: PublicKeyCredentialCopy = serde_json::from_str(response).map_err(|e| {
        Error::from(e).with_event(crate::error::ErrorEvent {
            event: EventType::UserFailedLogIn2fa,
        })
    })?;
    let rsp: PublicKeyCredential = rsp.into();
    let backup_flags = rsp
        .response
        .authenticator_data
        .get(32)
        .map(|&bits| (0 != (bits & FLAG_BACKUP_ELIGIBLE), 0 != (bits & FLAG_BACKUP_STATE)));

    let Some(mut tf) = TwoFactor::find_by_user_and_type(user_id, TwoFactorType::Webauthn, conn).await? else {
        err!(
            "Credential not present",
            ErrorEvent {
                event: EventType::UserFailedLogIn2fa
            }
        )
    };
    let mut registrations: Vec<WebauthnRegistration> = serde_json::from_str(&tf.data)?;

    // We need to check for and update the backup_eligible flag when needed.
    // Vaultwarden did not have knowledge of this flag prior to migrating to webauthn-rs v0.5.x
    // Because of this we check the flag at runtime and update the registrations and state when needed.
    let backup_flags_updated = check_and_update_backup_eligible(&rsp, &mut registrations, &mut state)?;

    let authentication_result = wa.webauthn.finish_passkey_authentication(&rsp, &state).map_err(|e| {
        Error::from(e).with_event(crate::error::ErrorEvent {
            event: EventType::UserFailedLogIn2fa,
        })
    })?;

    let mut matched = false;
    let mut needs_save = false;
    for reg in &mut registrations {
        if ct_eq(reg.credential.cred_id(), authentication_result.cred_id()) {
            matched = true;
            check_sign_counter(&reg.credential, authentication_result.counter())?;
            // If the cred id matches and the credential is updated, Some(true) is returned
            // In those cases, update the record, else leave it alone
            let credential_updated = reg.credential.update_credential(&authentication_result) == Some(true);
            needs_save = credential_updated || backup_flags_updated;
            break;
        }
    }

    if !matched {
        err!(
            "Credential not present",
            ErrorEvent {
                event: EventType::UserFailedLogIn2fa
            }
        )
    }

    if !needs_save {
        return Ok(None);
    }

    for attempt in 0..MAX_WEBAUTHN_CAS_ATTEMPTS {
        if attempt > 0 {
            let Some(reloaded) = TwoFactor::find_by_user_and_type(user_id, TwoFactorType::Webauthn, conn).await? else {
                err!(
                    "Credential not present",
                    ErrorEvent {
                        event: EventType::UserFailedLogIn2fa
                    }
                )
            };
            tf = reloaded;
            registrations = serde_json::from_str(&tf.data)?;
            let mut found = false;
            let mut changed = false;
            for reg in &mut registrations {
                if ct_eq(reg.credential.cred_id(), authentication_result.cred_id()) {
                    found = true;
                    check_sign_counter(&reg.credential, authentication_result.counter())?;
                    if let Some((true, backup_state)) = backup_flags {
                        changed |= reg.set_backup_eligible(true, backup_state);
                    }
                    changed |= reg.credential.update_credential(&authentication_result) == Some(true);
                    break;
                }
            }
            if !found {
                err!(
                    "Credential not present",
                    ErrorEvent {
                        event: EventType::UserFailedLogIn2fa
                    }
                )
            }
            if !changed {
                return Ok(Some(tf.data));
            }
        }

        let new_data = serde_json::to_string(&registrations)?;
        if tf.compare_and_swap_data(&tf.data, &new_data, conn).await? {
            return Ok(Some(new_data));
        }
    }

    err!(
        "WebAuthn credentials changed concurrently, please try again",
        ErrorEvent {
            event: EventType::UserFailedLogIn2fa
        }
    )
}

fn check_and_update_backup_eligible(
    rsp: &PublicKeyCredential,
    registrations: &mut Vec<WebauthnRegistration>,
    state: &mut PasskeyAuthentication,
) -> Result<bool, Error> {
    // The feature flags from the response
    // For details see: https://www.w3.org/TR/webauthn-3/#sctn-authenticator-data
    const FLAG_BACKUP_ELIGIBLE: u8 = 0b0000_1000;
    const FLAG_BACKUP_STATE: u8 = 0b0001_0000;

    if let Some(bits) = rsp.response.authenticator_data.get(32) {
        let backup_eligible = 0 != (bits & FLAG_BACKUP_ELIGIBLE);
        let backup_state = 0 != (bits & FLAG_BACKUP_STATE);

        if backup_eligible {
            let rsp_id = rsp.raw_id.as_slice();
            for reg in &mut *registrations {
                if ct_eq(reg.credential.cred_id().as_slice(), rsp_id) {
                    if reg.set_backup_eligible(backup_eligible, backup_state) {
                        let mut raw_state = serde_json::to_value(&state)?;
                        if let Some(credentials) = raw_state
                            .get_mut("ast")
                            .and_then(|v| v.get_mut("credentials"))
                            .and_then(|v| v.as_array_mut())
                        {
                            for cred in credentials.iter_mut() {
                                if cred
                                    .get("cred_id")
                                    .and_then(Value::as_str)
                                    .and_then(|s| decode_b64_bytes(s).ok())
                                    .is_some_and(|cred_id| ct_eq(cred_id, rsp_id))
                                {
                                    cred["backup_eligible"] = Value::Bool(backup_eligible);
                                    cred["backup_state"] = Value::Bool(backup_state);
                                }
                            }
                        }

                        *state = serde_json::from_value(raw_state)?;
                        return Ok(true);
                    }
                    break;
                }
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{DerSignature, SigningKey, signature::Signer};

    fn make_synthetic_registration(
        rp_id: &str,
        origin: &str,
        challenge_b64: &str,
        cred_id: &[u8],
        flags: u8,
        counter: u32,
    ) -> (RegisterPublicKeyCredential, SigningKey) {
        let signing_key = SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
        let verifying_key = signing_key.verifying_key();
        let sec1 = verifying_key.to_sec1_point(false);
        let x = sec1.x().unwrap().to_vec();
        let y = sec1.y().unwrap().to_vec();

        // COSE EC2 P-256 ES256 key map: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
        let mut pk_map = BTreeMap::new();
        pk_map.insert(serde_cbor_2::Value::Integer(1), serde_cbor_2::Value::Integer(2));
        pk_map.insert(serde_cbor_2::Value::Integer(3), serde_cbor_2::Value::Integer(-7));
        pk_map.insert(serde_cbor_2::Value::Integer(-1), serde_cbor_2::Value::Integer(1));
        pk_map.insert(serde_cbor_2::Value::Integer(-2), serde_cbor_2::Value::Bytes(x));
        pk_map.insert(serde_cbor_2::Value::Integer(-3), serde_cbor_2::Value::Bytes(y));
        let pk_cbor = serde_cbor_2::to_vec(&serde_cbor_2::Value::Map(pk_map)).unwrap();

        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&compute_sha256(rp_id.as_bytes()));
        auth_data.push(flags);
        auth_data.extend_from_slice(&counter.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
        auth_data.extend_from_slice(&u16::try_from(cred_id.len()).unwrap().to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(&pk_cbor);

        let mut att_map = BTreeMap::new();
        att_map.insert(serde_cbor_2::Value::Text("fmt".to_owned()), serde_cbor_2::Value::Text("none".to_owned()));
        att_map.insert(serde_cbor_2::Value::Text("attStmt".to_owned()), serde_cbor_2::Value::Map(BTreeMap::new()));
        att_map.insert(serde_cbor_2::Value::Text("authData".to_owned()), serde_cbor_2::Value::Bytes(auth_data));
        let attestation_object = serde_cbor_2::to_vec(&serde_cbor_2::Value::Map(att_map)).unwrap();

        let client_data_json = serde_json::to_vec(&json!({
            "type": "webauthn.create",
            "challenge": challenge_b64,
            "origin": origin,
            "crossOrigin": false,
        }))
        .unwrap();

        let reg = RegisterPublicKeyCredential {
            id: BASE64URL_NOPAD.encode(cred_id),
            raw_id: cred_id.to_vec(),
            response: AuthenticatorAttestationResponseRaw {
                attestation_object,
                client_data_json,
                transports: None,
            },
            type_: "public-key".to_owned(),
            extensions: RegistrationExtensionsClientOutputs::default(),
        };
        (reg, signing_key)
    }

    fn make_synthetic_assertion(
        rp_id: &str,
        origin: &str,
        challenge_b64: &str,
        cred_id: &[u8],
        signing_key: &SigningKey,
        flags: u8,
        counter: u32,
    ) -> PublicKeyCredential {
        let client_data_json = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": challenge_b64,
            "origin": origin,
            "crossOrigin": false,
        }))
        .unwrap();

        let mut authenticator_data = Vec::new();
        authenticator_data.extend_from_slice(&compute_sha256(rp_id.as_bytes()));
        authenticator_data.push(flags);
        authenticator_data.extend_from_slice(&counter.to_be_bytes());

        let mut signed = authenticator_data.clone();
        signed.extend_from_slice(&compute_sha256(&client_data_json));
        let sig: DerSignature = signing_key.sign(&signed);
        let signature = sig.as_bytes().to_vec();

        PublicKeyCredential {
            id: BASE64URL_NOPAD.encode(cred_id),
            raw_id: cred_id.to_vec(),
            response: AuthenticatorAssertionResponseRaw {
                authenticator_data,
                client_data_json,
                signature,
                user_handle: None,
            },
            extensions: AuthenticationExtensionsClientOutputs::default(),
            type_: "public-key".to_owned(),
        }
    }

    #[test]
    fn webauthn_registration_and_authentication_round_trip_matches_webauthn_rs() {
        for (domain, origin) in [
            ("https://vault.example.com", "https://vault.example.com"),
            ("https://localhost:8788", "https://localhost:8788"),
        ] {
            let wa = build_webauthn(domain, origin).unwrap();
            let user_id = Uuid::from_str("4ff0f0a4-0aa4-4c1d-9d43-1f2bd4d5e8b1").unwrap();
            let (ccr, reg_state) =
                wa.webauthn.start_passkey_registration(user_id, "alice@example.com", "Alice", None).unwrap();

            // Mirror production's discouraged UV state mutation
            let mut state_val = serde_json::to_value(&reg_state).unwrap();
            state_val["rs"]["policy"] = Value::String("discouraged".to_owned());
            state_val["rs"]["extensions"].as_object_mut().unwrap().clear();
            let reg_state: PasskeyRegistration = serde_json::from_value(state_val).unwrap();

            let challenge_b64 =
                serde_json::to_value(&ccr.public_key).unwrap()["challenge"].as_str().unwrap().to_owned();
            let cred_id = b"test-credential-id-0123456789";
            // UP (0x01) | AT (0x40) = 0x41 (discouraged UV -> UV=0)
            let (reg, signing_key) = make_synthetic_registration(&wa.rp_id, origin, &challenge_b64, cred_id, 0x41, 1);

            // Verify our wasm-safe verifier produces a Passkey matching webauthn-rs's own host verifier
            let passkey = verify_passkey_registration(&wa.rp_id, &wa.allowed_origins, &reg, &reg_state).unwrap();
            let upstream_passkey = wa.webauthn.finish_passkey_registration(&reg, &reg_state).unwrap();
            assert_eq!(passkey.cred_id(), upstream_passkey.cred_id());
            assert_eq!(passkey.get_public_key(), upstream_passkey.get_public_key());

            // Now run full Passkey authentication through webauthn-rs itself
            let (rcr, auth_state) = wa.webauthn.start_passkey_authentication(&[passkey.clone()]).unwrap();
            let mut auth_state_val = serde_json::to_value(&auth_state).unwrap();
            auth_state_val["ast"]["policy"] = Value::String("discouraged".to_owned());
            auth_state_val["ast"]["appid"] = Value::String(format!("{domain}/app-id.json"));
            let auth_state: PasskeyAuthentication = serde_json::from_value(auth_state_val).unwrap();

            let login_chal = serde_json::to_value(&rcr.public_key).unwrap()["challenge"].as_str().unwrap().to_owned();
            let assertion = make_synthetic_assertion(&wa.rp_id, origin, &login_chal, cred_id, &signing_key, 0x01, 2);
            let auth_res = wa.webauthn.finish_passkey_authentication(&assertion, &auth_state).unwrap();
            assert_eq!(auth_res.cred_id().as_slice(), cred_id);
            assert_eq!(auth_res.counter(), 2);

            // Reject mismatched origin / challenge / RP ID
            let (bad_origin, _) =
                make_synthetic_registration(&wa.rp_id, "https://evil.example.com", &challenge_b64, cred_id, 0x41, 1);
            assert!(verify_passkey_registration(&wa.rp_id, &wa.allowed_origins, &bad_origin, &reg_state).is_err());

            let (bad_rp, _) = make_synthetic_registration("evil.example.com", origin, &challenge_b64, cred_id, 0x41, 1);
            assert!(verify_passkey_registration(&wa.rp_id, &wa.allowed_origins, &bad_rp, &reg_state).is_err());

            let (bad_chal, _) = make_synthetic_registration(&wa.rp_id, origin, "AAAA", cred_id, 0x41, 1);
            assert!(verify_passkey_registration(&wa.rp_id, &wa.allowed_origins, &bad_chal, &reg_state).is_err());
        }
    }

    #[test]
    fn decode_b64_accepts_standard_and_urlsafe_padded_and_unpadded() {
        let raw = vec![0xfb, 0xff, 0xfe, 0x01, 0x02];
        // Standard base64 with + / =
        assert_eq!(decode_b64_bytes("+//+AQI=").unwrap(), raw);
        // URL-safe unpadded
        assert_eq!(decode_b64_bytes("-__-AQI").unwrap(), raw);
        // URL-safe padded
        assert_eq!(decode_b64_bytes("-__-AQI=").unwrap(), raw);
    }

    #[test]
    fn ip_domain_is_rejected_without_panicking() {
        assert!(build_webauthn("https://127.0.0.1:8788", "https://127.0.0.1:8788").is_err());
    }

    #[test]
    fn webauthn_backup_eligible_upgrade_and_invalid_flags() {
        let wa = build_webauthn("https://vault.example.com", "https://vault.example.com").unwrap();
        let user_id = Uuid::from_str("4ff0f0a4-0aa4-4c1d-9d43-1f2bd4d5e8b1").unwrap();
        let (ccr, reg_state) =
            wa.webauthn.start_passkey_registration(user_id, "alice@example.com", "Alice", None).unwrap();
        let mut state_val = serde_json::to_value(&reg_state).unwrap();
        state_val["rs"]["policy"] = Value::String("discouraged".to_owned());
        state_val["rs"]["extensions"].as_object_mut().unwrap().clear();
        let reg_state: PasskeyRegistration = serde_json::from_value(state_val).unwrap();
        let challenge_b64 = serde_json::to_value(&ccr.public_key).unwrap()["challenge"].as_str().unwrap().to_owned();

        // BS=1 without BE=1 must be rejected (0x01 UP | 0x10 BS | 0x40 AT = 0x51)
        let (bad_bs, _) =
            make_synthetic_registration(&wa.rp_id, "https://vault.example.com", &challenge_b64, b"cred-bs", 0x51, 0);
        assert!(verify_passkey_registration(&wa.rp_id, &wa.allowed_origins, &bad_bs, &reg_state).is_err());

        // UP=0 must be rejected (0x40 AT only)
        let (no_up, _) =
            make_synthetic_registration(&wa.rp_id, "https://vault.example.com", &challenge_b64, b"cred-noup", 0x40, 0);
        assert!(verify_passkey_registration(&wa.rp_id, &wa.allowed_origins, &no_up, &reg_state).is_err());

        // Register with BE=0, BS=0 (0x41), then authenticate with BE=1, BS=1 (0x01 | 0x08 | 0x10 = 0x19)
        let cred_id = b"cred-backup-upgrade";
        let (reg, signing_key) =
            make_synthetic_registration(&wa.rp_id, "https://vault.example.com", &challenge_b64, cred_id, 0x41, 0);
        let passkey = verify_passkey_registration(&wa.rp_id, &wa.allowed_origins, &reg, &reg_state).unwrap();

        let (rcr, mut auth_state) = wa.webauthn.start_passkey_authentication(&[passkey.clone()]).unwrap();
        let mut auth_val = serde_json::to_value(&auth_state).unwrap();
        auth_val["ast"]["policy"] = Value::String("discouraged".to_owned());
        auth_state = serde_json::from_value(auth_val).unwrap();

        let login_chal = serde_json::to_value(&rcr.public_key).unwrap()["challenge"].as_str().unwrap().to_owned();
        let assertion = make_synthetic_assertion(
            &wa.rp_id,
            "https://vault.example.com",
            &login_chal,
            cred_id,
            &signing_key,
            0x19,
            1,
        );

        let mut regs = vec![WebauthnRegistration {
            id: 0,
            name: "Key".to_owned(),
            migrated: false,
            credential: passkey.clone(),
        }];
        let before_json = serde_json::to_string(&regs).unwrap();
        assert!(check_and_update_backup_eligible(&assertion, &mut regs, &mut auth_state).unwrap());
        let auth_res = wa.webauthn.finish_passkey_authentication(&assertion, &auth_state).unwrap();
        assert_eq!(auth_res.cred_id().as_slice(), cred_id);
        assert!(auth_res.backup_eligible());
        assert!(auth_res.backup_state());

        // Counter/backup-flag update keeps same_registration_keys true; key removal makes it false.
        regs[0].credential.update_credential(&auth_res);
        let after_update_json = serde_json::to_string(&regs).unwrap();
        assert!(same_registration_keys(&before_json, &after_update_json));

        // Sign-counter regression / equality is rejected for non-zero counters, while 0 -> 0 is allowed.
        assert!(check_sign_counter(&regs[0].credential, 2).is_ok());
        assert!(check_sign_counter(&regs[0].credential, 1).is_err());
        assert!(check_sign_counter(&regs[0].credential, 0).is_err());

        let mut two_keys = regs.clone();
        two_keys.push(WebauthnRegistration {
            id: 1,
            name: "Key 2".to_owned(),
            migrated: false,
            credential: passkey,
        });
        let two_keys_json = serde_json::to_string(&two_keys).unwrap();
        assert!(!same_registration_keys(&two_keys_json, &after_update_json));
    }
}
