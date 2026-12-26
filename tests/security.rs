use std::time::Duration;

use bearnotesmcp::security::{
    constant_time_eq, hash_password, hash_token, normalize_email, pkce_s256, random_token,
    valid_launch_id, valid_pkce_value, validate_bear_token, validate_password, verify_password,
    Crypto, RateLimiter,
};

#[test]
fn email_normalization_and_validation() {
    assert_eq!(
        normalize_email("  Alice@Example.COM ").unwrap(),
        "alice@example.com"
    );
    for email in [
        "",
        "not-an-email",
        "@example.com",
        "alice@",
        "a b@example.com",
    ] {
        assert!(normalize_email(email).is_err(), "email {email}");
    }
    assert!(normalize_email(&format!("{}@example.com", "a".repeat(250))).is_err());
}

#[test]
fn password_policy_and_salted_hashes() {
    assert!(validate_password("short").is_err());
    assert!(validate_password("twelve chars").is_ok());
    assert!(validate_password(&"a".repeat(129)).is_err());

    let first = hash_password("a secure password").unwrap();
    let second = hash_password("a secure password").unwrap();
    assert_ne!(first, second);
    assert!(verify_password("a secure password", &first).unwrap());
    assert!(verify_password("a secure password", &second).unwrap());
    assert!(!verify_password("wrong password", &first).unwrap());
}

#[test]
fn bear_token_validation() {
    assert_eq!(
        validate_bear_token("  token-value  ").unwrap(),
        "token-value"
    );
    assert!(validate_bear_token(" ").is_err());
    assert!(validate_bear_token("bad\ntoken").is_err());
    assert!(validate_bear_token(&"a".repeat(4097)).is_err());
    assert!(validate_bear_token(&"a".repeat(4096)).is_ok());
}

#[test]
fn pkce_boundaries_and_challenge() {
    assert!(valid_pkce_value(&"a".repeat(43)));
    assert!(valid_pkce_value(&"a".repeat(128)));
    assert!(!valid_pkce_value(&"a".repeat(42)));
    assert!(!valid_pkce_value(&"a".repeat(129)));
    assert!(!valid_pkce_value(&format!("{}+", "a".repeat(42))));
    assert_eq!(
        pkce_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
}

#[test]
fn random_tokens_and_launch_ids_are_securely_encoded() {
    let first = random_token(32);
    let second = random_token(32);
    assert_eq!(first.len(), 43);
    assert_ne!(first, second);
    assert!(valid_launch_id(&first));
    assert!(!valid_launch_id("short"));
    assert!(!valid_launch_id(&"a".repeat(44)));
    assert!(!valid_launch_id(&format!("{}+", "a".repeat(42))));
}

#[test]
fn token_hashing_and_comparison() {
    assert_eq!(
        hash_token("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert!(constant_time_eq("same", "same"));
    assert!(!constant_time_eq("same", "different"));
}

#[test]
fn rate_limiter_enforces_limit_and_window() {
    let limiter = RateLimiter::new(2, Duration::from_millis(30));
    assert!(limiter.check("user"));
    assert!(limiter.check("user"));
    assert!(!limiter.check("user"));
    assert!(limiter.check("other-user"));
    std::thread::sleep(Duration::from_millis(50));
    assert!(limiter.check("user"));
}

#[test]
fn encryption_rejects_wrong_keys_and_malformed_ciphertexts() {
    let crypto = Crypto::new([7_u8; 32]);
    let encrypted = crypto.encrypt("secret-token").unwrap();
    assert!(Crypto::new([8_u8; 32]).decrypt(&encrypted).is_err());
    assert!(crypto.decrypt("not-encrypted").is_err());
    assert!(crypto.decrypt("v1:bad:bad").is_err());
    assert!(crypto.decrypt("v2:bad:bad").is_err());
}
