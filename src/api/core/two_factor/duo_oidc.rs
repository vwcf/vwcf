use chrono::Utc;
use data_encoding::HEXLOWER;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::Serialize;
use sha2::{Digest as _, Sha512_256};
use url::Url;
use wasm_bindgen::JsValue;
use worker::{AbortSignal, Fetch, Headers as WorkerHeaders, Method, RequestInit, RequestRedirect, send::SendFuture};

use crate::{
    CONFIG,
    api::{EmptyResult, core::two_factor::duo::get_duo_keys_email},
    config::is_valid_duo_host,
    crypto,
    db::{
        DbConn,
        models::{DeviceId, EventType, TwoFactorDuoContext},
    },
    error::Error,
};

// The location on this service that Duo should redirect users to. For us, this is a bridge
// built in to the Bitwarden clients.
const DUO_REDIRECT_LOCATION: &str = "duo-redirect-connector.html";

// Number of seconds that a JWT we generate for Duo should be valid for.
const JWT_VALIDITY_SECS: i64 = 300;

// Number of seconds that a Duo context stored in the database should be valid for.
const CTX_VALIDITY_SECS: i64 = 300;

// Expected algorithm used by Duo to sign JWTs.
const DUO_RESP_SIGNATURE_ALG: Algorithm = Algorithm::HS512;

// Signature algorithm we're using to sign JWTs for Duo. Must be either HS512 or HS256.
const JWT_SIGNATURE_ALG: Algorithm = Algorithm::HS512;

// Size of random strings for state and nonce. Must be at least 16 characters and at most 1024 characters.
const STATE_LENGTH: usize = 64;

const DUO_REQUEST_TIMEOUT_MS: u32 = 10_000;
const MAX_DUO_RESPONSE_BYTES: usize = 256 * 1024;

// client_assertion payload for health checks and obtaining MFA results.
#[derive(Debug, Serialize, Deserialize)]
struct ClientAssertion {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub jti: String,
    pub iat: i64,
}

// authorization request payload sent with clients to Duo for MFA
#[derive(Debug, Serialize, Deserialize)]
struct AuthorizationRequest {
    pub response_type: String,
    pub scope: String,
    pub exp: i64,
    pub client_id: String,
    pub redirect_uri: String,
    pub state: String,
    pub duo_uname: String,
    pub iss: String,
    pub aud: String,
    pub nonce: String,
}

// Duo service health check responses
#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
enum HealthCheckResponse {
    HealthOK {
        stat: String,
    },
    HealthFail {
        message: String,
        message_detail: String,
    },
}

// Outer structure of response when exchanging authz code for MFA results
#[derive(Debug, Serialize, Deserialize)]
struct IdTokenResponse {
    id_token: String, // IdTokenClaims
}

#[derive(Debug, Serialize, Deserialize)]
struct DuoAuthResult {
    status: String,
    result: String,
}

// Inner structure of IdTokenResponse.id_token
#[derive(Debug, Serialize, Deserialize)]
struct IdTokenClaims {
    preferred_username: String,
    nonce: String,
    auth_result: DuoAuthResult,
}

fn sha512_256_hex(input: &str) -> String {
    let digest = Sha512_256::digest(input.as_bytes());
    HEXLOWER.encode(&digest)
}

async fn duo_post_form(url: &str, params: &[(&str, &str)]) -> Result<(u16, Vec<u8>), Error> {
    let body =
        serde_urlencoded::to_string(params).map_err(|e| Error::new("Error encoding Duo form body", e.to_string()))?;
    let url = url.to_owned();

    SendFuture::new(async move {
        let headers = WorkerHeaders::new();
        headers.set("Content-Type", "application/x-www-form-urlencoded")?;
        headers.set("Accept", "application/json")?;
        headers.set("User-Agent", "vwcf:Duo/2.0 (Rust)")?;

        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(JsValue::from_str(&body)))
            .with_redirect(RequestRedirect::Manual);

        let req = worker::Request::new_with_init(&url, &init)?;
        let signal = AbortSignal::from(web_sys::AbortSignal::timeout_with_u32(DUO_REQUEST_TIMEOUT_MS));
        let mut resp = Fetch::Request(req).send_with_signal(&signal).await?;
        let status = resp.status_code();
        let bytes = crate::util::read_worker_response_bounded(&mut resp, MAX_DUO_RESPONSE_BYTES).await?;
        Ok::<_, worker::Error>((status, bytes))
    })
    .await
    .map_err(|e| Error::new("Error communicating with Duo", e.to_string()))
}

// Duo OIDC Authorization Client
// See https://duo.com/docs/oauthapi
struct DuoClient {
    client_id: String,     // Duo Client ID (DuoData.ik)
    client_secret: String, // Duo Client Secret (DuoData.sk)
    api_host: String,      // Duo API hostname (DuoData.host)
    redirect_uri: String,  // URL in this application clients should call for MFA verification
}

impl DuoClient {
    fn new(client_id: String, client_secret: String, api_host: String, redirect_uri: String) -> Self {
        Self {
            client_id,
            client_secret,
            api_host,
            redirect_uri,
        }
    }

    fn new_client_assertion(&self, url: &str) -> ClientAssertion {
        let now = Utc::now().timestamp();
        let jwt_id = crypto::get_random_string_alphanum(STATE_LENGTH);

        ClientAssertion {
            iss: self.client_id.clone(),
            sub: self.client_id.clone(),
            aud: url.to_owned(),
            exp: now + JWT_VALIDITY_SECS,
            jti: jwt_id,
            iat: now,
        }
    }

    fn encode_duo_jwt<T: Serialize>(&self, jwt_payload: &T) -> Result<String, Error> {
        let key = EncodingKey::from_secret(self.client_secret.as_bytes())
            .map_err(|e| Error::new("Error encoding Duo JWT", format!("{e:?}")))?;
        match jsonwebtoken::encode(&Header::new(JWT_SIGNATURE_ALG), jwt_payload, &key) {
            Ok(token) => Ok(token),
            Err(e) => err!(format!("Error encoding Duo JWT: {e:?}")),
        }
    }

    // https://duo.com/docs/oauthapi#health-check
    async fn health_check(&self) -> Result<(), Error> {
        let health_check_url = format!("https://{}/oauth/v1/health_check", self.api_host);
        let jwt_payload = self.new_client_assertion(&health_check_url);
        let token = self.encode_duo_jwt(&jwt_payload)?;

        let (_, resp_bytes) = duo_post_form(
            &health_check_url,
            &[("client_assertion", token.as_str()), ("client_id", self.client_id.as_str())],
        )
        .await
        .map_err(|e| Error::new("Error requesting Duo health check", format!("{e:?}")))?;

        let response: HealthCheckResponse = match serde_json::from_slice(&resp_bytes) {
            Ok(r) => r,
            Err(e) => err!(format!("Duo health check response decode error: {e:?}")),
        };

        let health_stat = match response {
            HealthCheckResponse::HealthOK {
                stat,
            } => stat,
            HealthCheckResponse::HealthFail {
                message,
                message_detail,
            } => err!(format!("Duo health check FAIL response, msg: {message}, detail: {message_detail}")),
        };

        if health_stat != "OK" {
            err!(format!("Duo health check failed, got OK-like body with stat {health_stat}"));
        }

        Ok(())
    }

    // https://duo.com/docs/oauthapi#authorization-request
    fn make_authz_req_url(&self, duo_username: &str, state: String, nonce: String) -> Result<String, Error> {
        let now = Utc::now().timestamp();

        let jwt_payload = AuthorizationRequest {
            response_type: String::from("code"),
            scope: String::from("openid"),
            exp: now + JWT_VALIDITY_SECS,
            client_id: self.client_id.clone(),
            redirect_uri: self.redirect_uri.clone(),
            state,
            duo_uname: String::from(duo_username),
            iss: self.client_id.clone(),
            aud: format!("https://{}", self.api_host),
            nonce,
        };

        let token = self.encode_duo_jwt(&jwt_payload)?;

        let authz_endpoint = format!("https://{}/oauth/v1/authorize", self.api_host);
        let mut auth_url = match Url::parse(authz_endpoint.as_str()) {
            Ok(url) => url,
            Err(e) => err!(format!("Error parsing Duo authorization URL: {e:?}")),
        };

        {
            let mut query_params = auth_url.query_pairs_mut();
            query_params.append_pair("response_type", "code");
            query_params.append_pair("client_id", self.client_id.as_str());
            query_params.append_pair("request", token.as_str());
        }

        Ok(auth_url.to_string())
    }

    // https://duo.com/docs/oauthapi#access-token
    async fn exchange_authz_code_for_result(
        &self,
        duo_code: &str,
        duo_username: &str,
        nonce: &str,
    ) -> Result<(), Error> {
        if duo_code.is_empty() {
            err!("Empty Duo authorization code")
        }

        let token_url = format!("https://{}/oauth/v1/token", self.api_host);
        let jwt_payload = self.new_client_assertion(&token_url);
        let token = self.encode_duo_jwt(&jwt_payload)?;

        let (status_code, resp_bytes) = duo_post_form(
            &token_url,
            &[
                ("grant_type", "authorization_code"),
                ("code", duo_code),
                ("redirect_uri", self.redirect_uri.as_str()),
                ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
                ("client_assertion", token.as_str()),
            ],
        )
        .await
        .map_err(|e| Error::new("Error exchanging Duo code", format!("{e:?}")))?;

        if status_code != 200 {
            err!(format!("Failure response from Duo: {status_code}"))
        }

        let response: IdTokenResponse = match serde_json::from_slice(&resp_bytes) {
            Ok(r) => r,
            Err(e) => err!(format!("Error decoding ID token response: {e:?}")),
        };

        self.validate_id_token(&response.id_token, &token_url, duo_username, nonce)
    }

    fn validate_id_token(&self, id_token: &str, token_url: &str, duo_username: &str, nonce: &str) -> Result<(), Error> {
        let mut validation = Validation::new(DUO_RESP_SIGNATURE_ALG);
        validation.set_required_spec_claims(&["exp", "aud", "iss"]);
        validation.validate_nbf = true;
        validation.set_audience(&[&self.client_id]);
        validation.set_issuer(&[token_url]);

        let key = DecodingKey::from_secret(self.client_secret.as_bytes())
            .map_err(|e| Error::new("Failed to decode Duo token", format!("{e:?}")))?;
        let token_data = match jsonwebtoken::decode::<IdTokenClaims>(id_token, &key, &validation) {
            Ok(c) => c,
            Err(e) => err!(format!("Failed to decode Duo token {e:?}")),
        };

        let matching_nonces = crypto::ct_eq(nonce, &token_data.claims.nonce);
        let matching_usernames = crypto::ct_eq(duo_username, &token_data.claims.preferred_username);
        let auth_allowed = token_data.claims.auth_result.result.eq_ignore_ascii_case("ALLOW")
            && token_data.claims.auth_result.status.eq_ignore_ascii_case("allow");

        if !(matching_nonces && matching_usernames && auth_allowed) {
            err!("Error validating Duo authorization, nonce, username, or auth_result mismatch.")
        }

        Ok(())
    }
}

// Verify the Duo auth context without consuming it so a failed health check or cross-user probe
// cannot destroy a valid pending context; consumption happens atomically right before token exchange.
async fn peek_context(state: &str, conn: &DbConn) -> Result<Option<TwoFactorDuoContext>, Error> {
    let Some(ctx) = TwoFactorDuoContext::find_by_state(state, conn).await? else {
        return Ok(None);
    };
    if ctx.exp <= Utc::now().timestamp() {
        return Ok(None);
    }
    Ok(Some(ctx))
}

fn make_callback_url(client_name: &str) -> Result<String, Error> {
    let base = match Url::parse(&format!("{}/", CONFIG.domain())) {
        Ok(url) => url,
        Err(e) => err!(format!("Error parsing configured domain URL (check your domain configuration): {e:?}")),
    };

    let mut callback = match base.join(DUO_REDIRECT_LOCATION) {
        Ok(url) => url,
        Err(e) => err!(format!("Error constructing Duo redirect URL (check your domain configuration): {e:?}")),
    };

    {
        let mut query_params = callback.query_pairs_mut();
        query_params.append_pair("client", client_name);
    }
    Ok(callback.to_string())
}

// Pre-redirect first stage of the Duo OIDC authentication flow.
pub async fn get_duo_auth_url(
    email: &str,
    client_id: &str,
    device_identifier: &DeviceId,
    conn: &DbConn,
) -> Result<String, Error> {
    let (ik, sk, host) = get_duo_keys_email(email, conn).await?;
    if !is_valid_duo_host(&host) {
        err!("Invalid Duo API hostname");
    }

    let callback_url = make_callback_url(client_id)?;
    let client = DuoClient::new(ik, sk, host, callback_url);
    client.health_check().await?;

    let state = crypto::get_random_string_alphanum(STATE_LENGTH);
    let nonce = crypto::get_random_string_alphanum(STATE_LENGTH);

    // Bind the nonce to the device that's currently authenticating by hashing the nonce and device id.
    let hash = sha512_256_hex(&format!("{nonce}{device_identifier}"));

    match TwoFactorDuoContext::save(state.as_str(), email, nonce.as_str(), CTX_VALIDITY_SECS, conn).await {
        Ok(()) => client.make_authz_req_url(email, state, hash),
        Err(e) => err!(format!("Error saving Duo authentication context: {e:?}")),
    }
}

// Post-redirect second stage of the Duo OIDC authentication flow.
pub async fn validate_duo_login(
    email: &str,
    two_factor_token: &str,
    client_id: &str,
    device_identifier: &DeviceId,
    conn: &DbConn,
) -> EmptyResult {
    // Result supplied to us by clients in the form "<authz code>|<state>"
    let split: Vec<&str> = two_factor_token.split('|').collect();
    if split.len() != 2 {
        err!(
            "Invalid response length",
            ErrorEvent {
                event: EventType::UserFailedLogIn2fa
            }
        );
    }

    let code = split[0];
    let state = split[1];

    let (ik, sk, host) = get_duo_keys_email(email, conn).await?;
    if !is_valid_duo_host(&host) {
        err!(
            "Invalid Duo API hostname",
            ErrorEvent {
                event: EventType::UserFailedLogIn2fa
            }
        );
    }

    // Load and verify the context before calling Duo's health check so transient health-check
    // failures preserve the context for retry and cross-user probes cannot delete it.
    let Some(ctx) = peek_context(state, conn).await? else {
        err!(
            "Error validating duo authentication",
            ErrorEvent {
                event: EventType::UserFailedLogIn2fa
            }
        )
    };

    let matching_usernames = crypto::ct_eq(email, &ctx.user_email);
    let matching_states = crypto::ct_eq(state, &ctx.state);
    let unexpired_context = ctx.exp > Utc::now().timestamp();

    if !(matching_usernames && matching_states && unexpired_context) {
        err!(
            "Error validating duo authentication",
            ErrorEvent {
                event: EventType::UserFailedLogIn2fa
            }
        )
    }

    let callback_url = make_callback_url(client_id)?;
    let client = DuoClient::new(ik, sk, host, callback_url);
    client.health_check().await?;

    // Atomically consume the context bound to `(state, email)` right before exchanging Duo's
    // single-use OIDC authorization code so concurrent callbacks cannot replay it.
    let Some(ctx) = TwoFactorDuoContext::take_by_state_for_user(state, email, Utc::now().timestamp(), conn).await?
    else {
        err!(
            "Error validating duo authentication",
            ErrorEvent {
                event: EventType::UserFailedLogIn2fa
            }
        )
    };

    let hash = sha512_256_hex(&format!("{}{device_identifier}", ctx.nonce));

    match client.exchange_authz_code_for_result(code, email, hash.as_str()).await {
        Ok(()) => Ok(()),
        Err(_) => {
            err!(
                "Error validating duo authentication",
                ErrorEvent {
                    event: EventType::UserFailedLogIn2fa
                }
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha512_256_matches_nist_vector() {
        // FIPS 180-4 SHA-512/256("abc")
        assert_eq!(sha512_256_hex("abc"), "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23");
    }

    #[test]
    fn duo_client_authz_url_and_id_token_validation() {
        let client = DuoClient::new(
            "DI1234567890".to_owned(),
            "super-secret-duo-key-value".to_owned(),
            "api-1234.duosecurity.com".to_owned(),
            "https://vault.example.com/duo-redirect-connector.html?client=web".to_owned(),
        );

        let test_nonce = crypto::encode_random_bytes::<16>(&HEXLOWER);
        let mut wrong_nonce = crypto::encode_random_bytes::<16>(&HEXLOWER);
        while wrong_nonce == test_nonce {
            wrong_nonce = crypto::encode_random_bytes::<16>(&HEXLOWER);
        }

        let url = client.make_authz_req_url("alice@example.com", "state-123".to_owned(), test_nonce.clone()).unwrap();
        assert!(url.starts_with("https://api-1234.duosecurity.com/oauth/v1/authorize?"));
        assert!(url.contains("client_id=DI1234567890"));
        assert!(url.contains("request="));

        let token_url = "https://api-1234.duosecurity.com/oauth/v1/token";
        #[derive(Serialize)]
        struct TestIdToken<'a> {
            iss: &'a str,
            aud: &'a str,
            exp: i64,
            #[serde(skip_serializing_if = "Option::is_none")]
            nbf: Option<i64>,
            preferred_username: &'a str,
            nonce: &'a str,
            auth_result: DuoAuthResult,
        }
        let now = Utc::now().timestamp();
        let jwt = client
            .encode_duo_jwt(&TestIdToken {
                iss: token_url,
                aud: "DI1234567890",
                exp: now + 300,
                nbf: Some(now - 5),
                preferred_username: "alice@example.com",
                nonce: &test_nonce,
                auth_result: DuoAuthResult {
                    status: "allow".to_owned(),
                    result: "ALLOW".to_owned(),
                },
            })
            .unwrap();
        assert!(client.validate_id_token(&jwt, token_url, "alice@example.com", &test_nonce).is_ok());
        assert!(client.validate_id_token(&jwt, token_url, "alice@example.com", &wrong_nonce).is_err());
        assert!(client.validate_id_token(&jwt, token_url, "bob@example.com", &test_nonce).is_err());

        let denied_jwt = client
            .encode_duo_jwt(&TestIdToken {
                iss: token_url,
                aud: "DI1234567890",
                exp: now + 300,
                nbf: None,
                preferred_username: "alice@example.com",
                nonce: &test_nonce,
                auth_result: DuoAuthResult {
                    status: "deny".to_owned(),
                    result: "DENY".to_owned(),
                },
            })
            .unwrap();
        assert!(client.validate_id_token(&denied_jwt, token_url, "alice@example.com", &test_nonce).is_err());

        let future_nbf_jwt = client
            .encode_duo_jwt(&TestIdToken {
                iss: token_url,
                aud: "DI1234567890",
                exp: now + 600,
                nbf: Some(now + 300),
                preferred_username: "alice@example.com",
                nonce: &test_nonce,
                auth_result: DuoAuthResult {
                    status: "allow".to_owned(),
                    result: "ALLOW".to_owned(),
                },
            })
            .unwrap();
        assert!(client.validate_id_token(&future_nbf_jwt, token_url, "alice@example.com", &test_nonce).is_err());
    }
}
