use std::{
    collections::HashMap,
    str::FromStr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use email_address::EmailAddress;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::{AppError, AppResult};

pub const MCP_SCOPE: &str = "mcp:bear";

pub fn unix_now() -> i64 {
    chrono::Utc::now().timestamp()
}

pub fn random_token(byte_length: usize) -> String {
    let mut bytes = vec![0_u8; byte_length];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn valid_launch_id(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

pub fn constant_time_eq(left: &str, right: &str) -> bool {
    left.as_bytes().ct_eq(right.as_bytes()).into()
}

pub fn hash_password(password: &str) -> AppResult<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(AppError::internal)
}

pub fn verify_password(password: &str, encoded_hash: &str) -> AppResult<bool> {
    let hash = PasswordHash::new(encoded_hash).map_err(AppError::internal)?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &hash)
        .is_ok())
}

pub fn normalize_email(email: &str) -> AppResult<String> {
    let normalized = email.trim().to_lowercase();
    if normalized.len() > 254 || EmailAddress::from_str(&normalized).is_err() {
        return Err(AppError::bad_request(
            "Enter a valid email address no longer than 254 characters.",
        ));
    }
    Ok(normalized)
}

pub fn validate_password(password: &str) -> AppResult<()> {
    if password.chars().count() < 12 {
        return Err(AppError::bad_request(
            "Password must contain at least 12 characters.",
        ));
    }
    if password.len() > 128 {
        return Err(AppError::bad_request(
            "Password must be no longer than 128 bytes.",
        ));
    }
    Ok(())
}

pub fn validate_bear_token(token: &str) -> AppResult<&str> {
    let token = token.trim();
    if token.is_empty() {
        return Err(AppError::bad_request("Bear API token is required."));
    }
    if token.len() > 4096 || token.chars().any(char::is_control) {
        return Err(AppError::bad_request(
            "Bear API token must be at most 4096 characters and contain no control characters.",
        ));
    }
    Ok(token)
}

pub fn pkce_s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

pub fn valid_pkce_value(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

#[derive(Clone)]
pub struct Crypto {
    cipher: Arc<Aes256Gcm>,
}

impl Crypto {
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            cipher: Arc::new(
                Aes256Gcm::new_from_slice(&key).expect("a 32-byte key is valid for AES-256-GCM"),
            ),
        }
    }

    pub fn encrypt(&self, plaintext: &str) -> AppResult<String> {
        let mut nonce = [0_u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = self
            .cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext.as_bytes())
            .map_err(|_| AppError::internal("Bear credential encryption failed"))?;
        Ok(format!(
            "v1:{}:{}",
            URL_SAFE_NO_PAD.encode(nonce),
            URL_SAFE_NO_PAD.encode(ciphertext)
        ))
    }

    pub fn decrypt(&self, encoded: &str) -> AppResult<String> {
        let mut parts = encoded.split(':');
        if parts.next() != Some("v1") {
            return Err(AppError::internal("Unsupported Bear credential format"));
        }
        let nonce = parts
            .next()
            .ok_or_else(|| AppError::internal("Missing Bear credential nonce"))
            .and_then(|value| {
                URL_SAFE_NO_PAD
                    .decode(value)
                    .map_err(|_| AppError::internal("Invalid Bear credential nonce"))
            })?;
        let ciphertext = parts
            .next()
            .ok_or_else(|| AppError::internal("Missing Bear credential ciphertext"))
            .and_then(|value| {
                URL_SAFE_NO_PAD
                    .decode(value)
                    .map_err(|_| AppError::internal("Invalid Bear credential ciphertext"))
            })?;
        if parts.next().is_some() || nonce.len() != 12 {
            return Err(AppError::internal("Invalid Bear credential format"));
        }
        let plaintext = self
            .cipher
            .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
            .map_err(|_| AppError::internal("Bear credential decryption failed"))?;
        String::from_utf8(plaintext)
            .map_err(|_| AppError::internal("Decrypted Bear credential was not UTF-8"))
    }
}

pub struct RateLimiter {
    limit: usize,
    window: Duration,
    hits: Mutex<HashMap<String, Vec<Instant>>>,
}

impl RateLimiter {
    pub fn new(limit: usize, window: Duration) -> Self {
        Self {
            limit,
            window,
            hits: Mutex::new(HashMap::new()),
        }
    }

    pub fn check(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut hits = self.hits.lock().unwrap_or_else(|error| error.into_inner());
        if hits.len() > 10_000 {
            hits.retain(|_, values| {
                values.retain(|value| now.duration_since(*value) < self.window);
                !values.is_empty()
            });
        }
        let values = hits.entry(key.to_owned()).or_default();
        values.retain(|value| now.duration_since(*value) < self.window);
        if values.len() >= self.limit {
            return false;
        }
        values.push(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_round_trip() {
        let hash = hash_password("a secure password").unwrap();
        assert!(verify_password("a secure password", &hash).unwrap());
        assert!(!verify_password("a different password", &hash).unwrap());
    }

    #[test]
    fn encryption_round_trip_and_tamper_detection() {
        let crypto = Crypto::new([7_u8; 32]);
        let encrypted = crypto.encrypt("test-token").unwrap();
        assert_ne!(encrypted, "test-token");
        assert_eq!(crypto.decrypt(&encrypted).unwrap(), "test-token");

        let mut tampered = encrypted.into_bytes();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        let tampered = String::from_utf8(tampered).unwrap();
        assert!(crypto.decrypt(&tampered).is_err());
    }

    #[test]
    fn pkce_matches_rfc_example() {
        assert_eq!(
            pkce_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
}
