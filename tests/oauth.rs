mod common;

use axum::http::{header::LOCATION, Method, StatusCode};
use bearnotesmcp::security::{hash_token, pkce_s256, MCP_SCOPE};
use common::*;
use serde_json::{json, Value};

fn refresh_pairs(client_id: &str, refresh_token: &str) -> Vec<(String, String)> {
    vec![
        ("grant_type".to_owned(), "refresh_token".to_owned()),
        ("client_id".to_owned(), client_id.to_owned()),
        ("resource".to_owned(), RESOURCE_URL.to_owned()),
        ("refresh_token".to_owned(), refresh_token.to_owned()),
    ]
}

#[tokio::test]
async fn metadata_and_dynamic_client_registration() {
    let (app, _) = app_and_state().await;

    let response = send(
        &app,
        get_request("/.well-known/oauth-authorization-server", None),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);
    let metadata = response_json(&response);
    assert_eq!(metadata["issuer"], ORIGIN_URL);
    assert_eq!(metadata["code_challenge_methods_supported"][0], "S256");
    assert_eq!(metadata["token_endpoint_auth_methods_supported"][0], "none");
    assert_eq!(metadata["scopes_supported"][0], MCP_SCOPE);
    assert_security_headers(&response);

    let response = send(
        &app,
        get_request("/.well-known/oauth-protected-resource", None),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);
    let metadata = response_json(&response);
    assert_eq!(metadata["resource"], RESOURCE_URL);
    assert_eq!(metadata["authorization_servers"][0], ORIGIN_URL);
    assert_eq!(metadata["bearer_methods_supported"][0], "header");

    let response = send(
        &app,
        json_request(
            Method::POST,
            "/oauth/register",
            json!({
                "client_name": "Public MCP Client",
                "redirect_uris": [REDIRECT_URI],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none"
            }),
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::CREATED);
    let client = response_json(&response);
    assert!(client["client_id"]
        .as_str()
        .is_some_and(|id| !id.is_empty()));
    assert_eq!(client["token_endpoint_auth_method"], "none");
    assert_eq!(client["redirect_uris"][0], REDIRECT_URI);
    assert!(client.get("client_secret").is_none());
}

#[tokio::test]
async fn registration_rejects_invalid_clients() {
    let (app, _) = app_and_state().await;
    let cases = vec![
        json!({"client_name": "Bad", "redirect_uris": ["http://remote.example/callback"]}),
        json!({"client_name": "Bad", "redirect_uris": ["https://client.example/callback#fragment"]}),
        json!({"client_name": "Bad", "redirect_uris": [REDIRECT_URI, REDIRECT_URI]}),
        json!({"client_name": "Bad", "redirect_uris": [REDIRECT_URI], "token_endpoint_auth_method": "client_secret_basic"}),
        json!({"client_name": "Bad", "redirect_uris": [REDIRECT_URI], "scope": "admin"}),
        json!({"client_name": "Bad", "redirect_uris": [REDIRECT_URI], "response_types": ["token"]}),
        json!({"client_name": "Bad", "redirect_uris": [REDIRECT_URI], "grant_types": ["password"]}),
        json!({"client_name": "", "redirect_uris": [REDIRECT_URI]}),
        json!({"client_name": "Bad", "redirect_uris": []}),
    ];

    for case in cases {
        let response = send(&app, json_request(Method::POST, "/oauth/register", case)).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
        assert_eq!(response_json(&response)["error"], "invalid_request");
    }
}

#[tokio::test]
async fn authorization_rejects_invalid_parameters() {
    let (app, state) = app_and_state().await;
    let (cookie, _) = register_account(&app, &state, "alice@example.com").await;
    let client_id = register_client(&app).await;
    let valid = authorization_pairs(&client_id, &pkce_s256(VERIFIER));

    let cases = vec![
        ("response_type", "token", StatusCode::BAD_REQUEST),
        (
            "redirect_uri",
            "http://127.0.0.1:49152/other",
            StatusCode::BAD_REQUEST,
        ),
        ("code_challenge_method", "plain", StatusCode::BAD_REQUEST),
        ("code_challenge", "short", StatusCode::BAD_REQUEST),
        (
            "resource",
            "https://example.com/mcp",
            StatusCode::BAD_REQUEST,
        ),
        ("scope", "admin", StatusCode::BAD_REQUEST),
        ("client_id", "unknown-client", StatusCode::UNAUTHORIZED),
    ];
    for (key, value, expected) in cases {
        let mut pairs = valid.clone();
        set_pair(&mut pairs, key, value);
        let uri = format!("/oauth/authorize?{}", query_string(&pairs));
        let response = send(&app, get_request(&uri, Some(&cookie))).await;
        assert_eq!(response.status, expected, "parameter {key}");
    }
}

#[tokio::test]
async fn consent_denial_csrf_and_code_storage() {
    let (app, state) = app_and_state().await;
    let (cookie, csrf) = register_account(&app, &state, "alice@example.com").await;
    let client_id = register_client(&app).await;
    let challenge = pkce_s256(VERIFIER);
    let pairs = authorization_pairs(&client_id, &challenge);
    let uri = format!("/oauth/authorize?{}", query_string(&pairs));

    let response = send(&app, get_request(&uri, None)).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert!(header(&response, LOCATION).starts_with("/login?next="));

    let response = send(&app, get_request(&uri, Some(&cookie))).await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(response.body.contains("Authorize Integration Test Client"));
    assert_eq!(response.body.matches("<h1>").count(), 1);
    assert!(response.body.contains("name=\"csrf_token\""));
    assert!(response.body.contains("value=\"deny\""));

    let response = authorize(
        &app,
        &cookie,
        "wrong-csrf",
        &client_id,
        &challenge,
        "approve",
    )
    .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(count_rows(&state, "oauth_codes").await, 0);

    let response = authorize(&app, &cookie, &csrf, &client_id, &challenge, "deny").await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    let callback = callback_params(&response);
    assert_eq!(
        callback.get("error").map(String::as_str),
        Some("access_denied")
    );
    assert_eq!(
        callback.get("state").map(String::as_str),
        Some("test-state")
    );
    assert!(!callback.contains_key("code"));
    assert_eq!(count_rows(&state, "oauth_codes").await, 0);
}

#[tokio::test]
async fn authorization_code_expiry_and_client_binding() {
    let (app, state) = app_and_state().await;
    let (cookie, csrf) = register_user(&app, &state, "alice@example.com", "dummy-token").await;
    let client_id = register_client(&app).await;

    let expired_code = authorization_code(&app, &cookie, &csrf, &client_id).await;
    sqlx::query("UPDATE oauth_codes SET expires_at = 0")
        .execute(&state.pool)
        .await
        .unwrap();
    let response = exchange_code(&app, &client_id, &expired_code).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response_json(&response)["error"], "invalid_grant");

    let code = authorization_code(&app, &cookie, &csrf, &client_id).await;
    let other_client = register_client_named(&app, "Other Client").await;
    let response = exchange_code(&app, &other_client, &code).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response_json(&response)["error"], "invalid_grant");

    let response = exchange_code(&app, &client_id, &code).await;
    assert_eq!(response.status, StatusCode::OK);
}

#[tokio::test]
async fn refresh_token_validation_and_expiry() {
    let (app, state) = app_and_state().await;
    let fixture = oauth_fixture(&app, &state, "alice@example.com", "dummy-token").await;

    let mut wrong_resource = refresh_pairs(&fixture.client_id, &fixture.refresh_token);
    set_pair(&mut wrong_resource, "resource", "https://example.com/mcp");
    let response = send(
        &app,
        owned_form_request(Method::POST, "/oauth/token", &wrong_resource, None),
    )
    .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);

    let wrong_client = refresh_pairs("wrong-client", &fixture.refresh_token);
    let response = send(
        &app,
        owned_form_request(Method::POST, "/oauth/token", &wrong_client, None),
    )
    .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response_json(&response)["error"], "invalid_grant");

    let mut wrong_scope = refresh_pairs(&fixture.client_id, &fixture.refresh_token);
    wrong_scope.push(("scope".to_owned(), "admin".to_owned()));
    let response = send(
        &app,
        owned_form_request(Method::POST, "/oauth/token", &wrong_scope, None),
    )
    .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response_json(&response)["error"], "invalid_grant");

    let valid = refresh_pairs(&fixture.client_id, &fixture.refresh_token);
    let response = send(
        &app,
        owned_form_request(Method::POST, "/oauth/token", &valid, None),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);
    let rotated = response_json(&response);
    let rotated_refresh = rotated["refresh_token"].as_str().unwrap();
    assert_ne!(rotated_refresh, fixture.refresh_token);

    sqlx::query("UPDATE oauth_refresh_tokens SET expires_at = 0 WHERE token_hash = ?")
        .bind(hash_token(rotated_refresh))
        .execute(&state.pool)
        .await
        .unwrap();
    let expired = refresh_pairs(&fixture.client_id, rotated_refresh);
    let response = send(
        &app,
        owned_form_request(Method::POST, "/oauth/token", &expired, None),
    )
    .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response_json(&response)["error"], "invalid_grant");
}

#[tokio::test]
async fn token_endpoint_rejects_malformed_and_unsupported_grants() {
    let (app, _) = app_and_state().await;

    let unsupported = vec![
        ("grant_type".to_owned(), "password".to_owned()),
        ("client_id".to_owned(), "client".to_owned()),
        ("resource".to_owned(), RESOURCE_URL.to_owned()),
    ];
    let response = send(
        &app,
        owned_form_request(Method::POST, "/oauth/token", &unsupported, None),
    )
    .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response_json(&response)["error"], "unsupported_grant_type");

    let missing_resource = vec![
        ("grant_type".to_owned(), "authorization_code".to_owned()),
        ("client_id".to_owned(), "client".to_owned()),
    ];
    let response = send(
        &app,
        owned_form_request(Method::POST, "/oauth/token", &missing_resource, None),
    )
    .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response_json(&response)["error"], "invalid_request");

    let mut invalid_code = token_pairs("client");
    invalid_code.push(("code".to_owned(), "not-a-code".to_owned()));
    let response = send(
        &app,
        owned_form_request(Method::POST, "/oauth/token", &invalid_code, None),
    )
    .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response_json(&response)["error"], "invalid_grant");

    set_pair(&mut invalid_code, "code_verifier", "short");
    let response = send(
        &app,
        owned_form_request(Method::POST, "/oauth/token", &invalid_code, None),
    )
    .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response_json(&response)["error"], "invalid_grant");
}

#[tokio::test]
async fn token_responses_are_not_cacheable() {
    let (app, state) = app_and_state().await;
    let fixture = oauth_fixture(&app, &state, "alice@example.com", "dummy-token").await;
    let pairs = refresh_pairs(&fixture.client_id, &fixture.refresh_token);
    let response = send(
        &app,
        owned_form_request(Method::POST, "/oauth/token", &pairs, None),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        header(&response, axum::http::header::CACHE_CONTROL),
        "no-store"
    );
    assert_eq!(header(&response, axum::http::header::PRAGMA), "no-cache");
    let body: Value = response_json(&response);
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["expires_in"], 3600);
}
