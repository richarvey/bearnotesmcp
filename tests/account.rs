mod common;

use std::{sync::Arc, time::Duration};

use axum::http::{
    header::{LOCATION, SET_COOKIE},
    Method, StatusCode,
};
use bearnotesmcp::security::{unix_now, RateLimiter};
use common::*;

#[tokio::test]
async fn registration_validates_input_and_duplicate_email() {
    let (app, state) = app_and_state().await;

    let response = send(
        &app,
        form_request(
            Method::POST,
            "/register",
            &[
                ("email", "not-an-email"),
                ("password", PASSWORD),
                ("next", "/account"),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert!(response.body.contains("valid email address"));

    let response = send(
        &app,
        form_request(
            Method::POST,
            "/register",
            &[
                ("email", "alice@example.com"),
                ("password", "short"),
                ("next", "/account"),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert!(response.body.contains("at least 12 characters"));

    let response = send(
        &app,
        form_request(
            Method::POST,
            "/register",
            &[
                ("email", "alice@example.com"),
                ("password", PASSWORD),
                ("next", "/account"),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    let cookie = header(&response, SET_COOKIE);
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Lax"));
    assert!(!cookie.contains("Secure"));

    let response = send(
        &app,
        form_request(
            Method::POST,
            "/register",
            &[
                ("email", "ALICE@example.com"),
                ("password", PASSWORD),
                ("next", "/account"),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::CONFLICT);
    assert!(response.body.contains("already exists"));
    assert_eq!(count_rows(&state, "users").await, 1);
}

#[tokio::test]
async fn login_logout_and_session_invalidation() {
    let (app, state) = app_and_state().await;
    let (cookie, csrf) = register_account(&app, &state, "alice@example.com").await;

    let response = logout(&app, &cookie, "wrong-csrf").await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);

    let response = logout(&app, &cookie, &csrf).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert!(header(&response, SET_COOKIE).contains("Max-Age=0"));

    let response = send(&app, get_request("/account", Some(&cookie))).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert_eq!(header(&response, LOCATION), "/login?next=/account");

    let response = send(
        &app,
        form_request(
            Method::POST,
            "/login",
            &[
                ("email", "alice@example.com"),
                ("password", "incorrect password"),
                ("next", "/account"),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert!(response.body.contains("Email or password is incorrect"));

    let response = send(
        &app,
        form_request(
            Method::POST,
            "/login",
            &[
                ("email", "nobody@example.com"),
                ("password", "incorrect password"),
                ("next", "/account"),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert!(response.body.contains("Email or password is incorrect"));

    let response = send(
        &app,
        form_request(
            Method::POST,
            "/login",
            &[
                ("email", "alice@example.com"),
                ("password", PASSWORD),
                ("next", "/account"),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    let new_cookie = header(&response, SET_COOKIE)
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert_ne!(new_cookie, cookie);

    let response = send(&app, get_request("/account", Some(&new_cookie))).await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(response.body.contains("alice@example.com"));
}

#[tokio::test]
async fn account_rejects_missing_auth_cross_origin_and_bad_csrf() {
    let (app, state) = app_and_state().await;
    let response = send(&app, get_request("/account", None)).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);

    let (cookie, csrf) = register_account(&app, &state, "alice@example.com").await;
    let response = send(
        &app,
        form_request_with_origin(
            Method::POST,
            "/account/bear-token",
            &[("csrf_token", &csrf), ("api_token", "dummy-token")],
            Some(&cookie),
            Some("https://attacker.example"),
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);

    let response = save_bear_token(&app, &cookie, "wrong-csrf", "dummy-token").await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(count_rows(&state, "bear_credentials").await, 0);
}

#[tokio::test]
async fn bear_token_update_and_delete_are_encrypted_and_clean_up_launches() {
    let (app, state) = app_and_state().await;
    let email = "alice@example.com";
    let (cookie, csrf) = register_account(&app, &state, email).await;
    let user_id = user_id(&state, email).await;

    let response = save_bear_token(&app, &cookie, &csrf, "first-dummy-token").await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(!response.body.contains("first-dummy-token"));
    let first_ciphertext = sqlx::query_scalar::<_, String>(
        "SELECT ciphertext FROM bear_credentials WHERE user_id = ?",
    )
    .bind(&user_id)
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert!(!first_ciphertext.contains("first-dummy-token"));
    assert_eq!(
        state.crypto.decrypt(&first_ciphertext).unwrap(),
        "first-dummy-token"
    );

    let response = save_bear_token(&app, &cookie, &csrf, "second-dummy-token").await;
    assert_eq!(response.status, StatusCode::OK);
    let second_ciphertext = sqlx::query_scalar::<_, String>(
        "SELECT ciphertext FROM bear_credentials WHERE user_id = ?",
    )
    .bind(&user_id)
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_ne!(first_ciphertext, second_ciphertext);
    assert_eq!(
        state.crypto.decrypt(&second_ciphertext).unwrap(),
        "second-dummy-token"
    );

    let now = unix_now();
    sqlx::query(
        "INSERT INTO launch_grants \
         (id_hash, user_id, action, parameters, include_token, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind("test-launch-hash")
    .bind(&user_id)
    .bind("tags")
    .bind("{}")
    .bind(true)
    .bind(now)
    .bind(now + 120)
    .execute(&state.pool)
    .await
    .unwrap();

    let response = delete_bear_token(&app, &cookie, &csrf).await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(!response.body.contains("second-dummy-token"));
    assert_eq!(count_rows(&state, "bear_credentials").await, 0);
    assert_eq!(count_rows(&state, "launch_grants").await, 0);
}

#[tokio::test]
async fn secure_cookies_security_headers_and_accessible_forms() {
    let state = test_state_with_origin("https://localhost:8080", true).await;
    let app = bearnotesmcp::app(state.clone());
    let response = send(
        &app,
        form_request_with_origin(
            Method::POST,
            "/register",
            &[
                ("email", "alice@example.com"),
                ("password", PASSWORD),
                ("next", "/account"),
            ],
            None,
            Some("https://localhost:8080"),
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert!(header(&response, SET_COOKIE).contains("Secure"));

    let response = send(&app, get_request("/register", None)).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_security_headers(&response);
    assert!(response.body.contains("<html lang=\"en\">"));
    assert!(response.body.contains("Skip to main content"));
    assert!(response.body.contains("<main id=\"main-content\""));
    assert!(response.body.contains("<nav aria-label=\"Primary\">"));
    assert_eq!(response.body.matches("<h1>").count(), 1);
    assert!(response.body.contains("for=\"email\""));
    assert!(response.body.contains("for=\"password\""));
    assert!(response.body.contains("autocomplete=\"new-password\""));
    assert!(!response.body.contains("autofocus"));
    assert!(!response.body.contains("<script"));
}

#[tokio::test]
async fn authentication_rate_limits_are_enforced() {
    let mut state = test_state().await;
    state.auth_rate_limiter = Arc::new(RateLimiter::new(2, Duration::from_secs(60)));
    let app = bearnotesmcp::app(state);

    for expected in [
        StatusCode::UNAUTHORIZED,
        StatusCode::UNAUTHORIZED,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let response = send(
            &app,
            form_request(
                Method::POST,
                "/login",
                &[
                    ("email", "nobody@example.com"),
                    ("password", "incorrect password"),
                    ("next", "/account"),
                ],
                None,
            ),
        )
        .await;
        assert_eq!(response.status, expected);
    }
}
