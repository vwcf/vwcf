//
// PBKDF2 derivation
//
// Upstream uses ring. Here PBKDF2 runs natively through WebCrypto, which the Workers
// runtime limits to 100,000 iterations. Higher counts use a pure Rust implementation,
// which needs far more CPU time than the Workers Free plan allows.
//
use data_encoding::{Encoding, HEXLOWER};

use crate::error::Error;

const OUTPUT_LEN: usize = 32; // SHA-256 output length

#[cfg(target_arch = "wasm32")]
const WEBCRYPTO_MAX_ITERATIONS: u32 = 100_000;

pub async fn hash_password(secret: &[u8], salt: &[u8], iterations: u32) -> Result<Vec<u8>, Error> {
    assert!(iterations > 0, "Iterations can't be zero");

    #[cfg(target_arch = "wasm32")]
    if iterations <= WEBCRYPTO_MAX_ITERATIONS {
        return webcrypto::pbkdf2_sha256(secret, salt, iterations, OUTPUT_LEN).await;
    }

    let mut out = vec![0u8; OUTPUT_LEN]; // Initialize array with zeros
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(secret, salt, iterations, &mut out);
    Ok(out)
}

pub async fn verify_password_hash(secret: &[u8], salt: &[u8], previous: &[u8], iterations: u32) -> bool {
    match hash_password(secret, salt, iterations).await {
        Ok(hash) => ct_eq(hash, previous),
        Err(e) => {
            error!("Error hashing password: {e:#?}");
            false
        }
    }
}

//
// HMAC
//
pub fn hmac_sign(key: &str, data: &str) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    use sha1::Sha1;

    let mut mac = Hmac::<Sha1>::new_from_slice(key.as_bytes()).expect("HMAC accepts any key size");
    mac.update(data.as_bytes());
    HEXLOWER.encode(&mac.finalize().into_bytes())
}

//
// Random values
//

/// Return an array holding `N` random bytes.
pub fn get_random_bytes<const N: usize>() -> [u8; N] {
    let mut array = [0; N];
    getrandom::fill(&mut array).expect("Error generating random values");

    array
}

/// Encode random bytes using the provided function.
pub fn encode_random_bytes<const N: usize>(e: &Encoding) -> String {
    e.encode(&get_random_bytes::<N>())
}

/// Generate a random ASCII alphanumeric string of the requested length without modulo bias.
pub fn get_random_string_alphanum(length: usize) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    // Largest multiple of 62 that fits in u8 (62 * 4 = 248)
    const LIMIT: u8 = 248;

    let mut out = String::with_capacity(length);
    let mut buf = [0u8; 64];
    while out.len() < length {
        getrandom::fill(&mut buf).expect("Error generating random values");
        for &byte in &buf {
            if byte < LIMIT {
                out.push(CHARSET[usize::from(byte) % CHARSET.len()] as char);
                if out.len() == length {
                    break;
                }
            }
        }
    }
    out
}

pub fn generate_id<const N: usize>() -> String {
    encode_random_bytes::<N>(&HEXLOWER)
}

pub fn generate_send_file_id() -> String {
    // Send File IDs are globally scoped, so make them longer to avoid collisions.
    generate_id::<32>() // 256 bits
}

pub fn generate_attachment_id() -> crate::db::models::AttachmentId {
    // Attachment IDs are scoped to a cipher, so they can be smaller.
    crate::db::models::AttachmentId::from(generate_id::<10>()) // 80 bits
}

/// Generate a random ASCII numeric string of the requested length without modulo bias.
fn get_random_string_numeric(length: usize) -> String {
    const CHARSET: &[u8] = b"0123456789";
    // Largest multiple of 10 that fits in u8 (10 * 25 = 250)
    const LIMIT: u8 = 250;

    let mut out = String::with_capacity(length);
    let mut buf = [0u8; 64];
    while out.len() < length {
        getrandom::fill(&mut buf).expect("Error generating random values");
        for &byte in &buf {
            if byte < LIMIT {
                out.push(CHARSET[usize::from(byte) % CHARSET.len()] as char);
                if out.len() == length {
                    break;
                }
            }
        }
    }
    out
}

/// Generates a numeric token for email-based verifications.
pub fn generate_email_token(token_size: u8) -> String {
    get_random_string_numeric(usize::from(token_size))
}

pub fn generate_api_key() -> String {
    get_random_string_alphanum(30)
}

//
// Constant time compare
//
pub fn ct_eq<T: AsRef<[u8]>, U: AsRef<[u8]>>(a: T, b: U) -> bool {
    use subtle::ConstantTimeEq;
    a.as_ref().ct_eq(b.as_ref()).into()
}

/// WebCrypto (`crypto.subtle`) of the Workers runtime, which runs natively.
#[cfg(target_arch = "wasm32")]
pub mod webcrypto {
    use js_sys::{Array, ArrayBuffer, Object, Reflect, Uint8Array};
    use wasm_bindgen::{JsCast, JsValue};
    use wasm_bindgen_futures::JsFuture;
    use web_sys::{CryptoKey, SubtleCrypto, WorkerGlobalScope};

    use crate::error::Error;

    fn subtle() -> Result<SubtleCrypto, Error> {
        Ok(js_sys::global().unchecked_into::<WorkerGlobalScope>().crypto()?.subtle())
    }

    fn object(entries: &[(&str, &JsValue)]) -> Result<Object, Error> {
        let object = Object::new();
        for (key, value) in entries {
            Reflect::set(&object, &JsValue::from_str(key), value)?;
        }
        Ok(object)
    }

    fn usages(usage: &str) -> Array {
        Array::of1(&JsValue::from_str(usage))
    }

    pub async fn pbkdf2_sha256(secret: &[u8], salt: &[u8], iterations: u32, len: usize) -> Result<Vec<u8>, Error> {
        let subtle = subtle()?;
        let key =
            subtle.import_key_with_str("raw", &Uint8Array::from(secret), "PBKDF2", false, &usages("deriveBits"))?;
        let key: CryptoKey = JsFuture::from(key).await?.unchecked_into();

        let params = object(&[
            ("name", &"PBKDF2".into()),
            ("hash", &"SHA-256".into()),
            ("salt", &Uint8Array::from(salt).into()),
            ("iterations", &iterations.into()),
        ])?;
        let bits = subtle.derive_bits_with_object(&params, &key, u32::try_from(len * 8).expect("Small length"))?;
        let bits: ArrayBuffer = JsFuture::from(bits).await?.unchecked_into();
        Ok(Uint8Array::new(&bits).to_vec())
    }

    /// Imports a PKCS#8 encoded RSA private key for RS256 signatures.
    pub async fn import_rs256_key(pkcs8_der: &[u8]) -> Result<CryptoKey, Error> {
        let algorithm = object(&[("name", &"RSASSA-PKCS1-v1_5".into()), ("hash", &"SHA-256".into())])?;
        let key = subtle()?.import_key_with_object(
            "pkcs8",
            &Uint8Array::from(pkcs8_der),
            &algorithm,
            false,
            &usages("sign"),
        )?;
        Ok(JsFuture::from(key).await?.unchecked_into())
    }

    pub async fn sign_rs256(key: &CryptoKey, data: &[u8]) -> Result<Vec<u8>, Error> {
        let signature = subtle()?.sign_with_str_and_u8_array("RSASSA-PKCS1-v1_5", key, data)?;
        let signature: ArrayBuffer = JsFuture::from(signature).await?.unchecked_into();
        Ok(Uint8Array::new(&signature).to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_email_token_is_numeric_and_requested_length() {
        let token = generate_email_token(6);
        assert_eq!(token.len(), 6);
        assert!(token.bytes().all(|b| b.is_ascii_digit()));

        let longer = generate_email_token(12);
        assert_eq!(longer.len(), 12);
        assert!(longer.bytes().all(|b| b.is_ascii_digit()));
    }

    #[test]
    fn generate_api_key_is_alphanumeric_and_30_chars() {
        let key = generate_api_key();
        assert_eq!(key.len(), 30);
        assert!(key.bytes().all(|b| b.is_ascii_alphanumeric()));
    }

    #[test]
    fn generate_attachment_and_send_file_ids_are_lowercase_hex() {
        let att_id = generate_attachment_id();
        assert_eq!(att_id.len(), 20);
        assert!(att_id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

        let send_file_id = generate_send_file_id();
        assert_eq!(send_file_id.len(), 64);
        assert!(send_file_id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    }

    // RFC 7914, section 11
    #[test]
    fn pbkdf2_matches_known_vector() {
        let hash = pollster::block_on(hash_password(b"passwd", b"salt", 1)).unwrap();
        assert_eq!(HEXLOWER.encode(&hash), "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc");
        assert!(pollster::block_on(verify_password_hash(b"passwd", b"salt", &hash, 1)));
        assert!(!pollster::block_on(verify_password_hash(b"wrong", b"salt", &hash, 1)));
    }

    // RFC 2202, test case 2
    #[test]
    fn hmac_sign_matches_rfc2202_vector() {
        assert_eq!(hmac_sign("Jefe", "what do ya want for nothing?"), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    }
}
