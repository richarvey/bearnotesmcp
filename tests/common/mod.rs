#![allow(dead_code)]

use std::collections::HashMap;

use axum::{
    body::Body,
    http::{
        header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, LOCATION, ORIGIN, SET_COOKIE},
        HeaderMap, Method, Request, StatusCode,
    },
    Router,
};
use bearnotesmcp::{
    app,
    config::Config,
    security::{hash_token, pkce_s256, unix_now, MCP_SCOPE},
    AppState,
};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;
use url::Url;

pub const ORIGIN_URL: &str = "http://localhost:8080";
pub const RESOURCE_URL: &str = "http://localhost:8080/mcp";
pub const REDIRECT_URI: &str = "http://127.0.0.1:49152/callback";
pub const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub const PASSWORD: &str = "correct horse battery";

pub struct TestResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
}

pub struct OAuthFixture {
    pub email: String,
    pub cookie: String,
    pub csrf: String,
    pub client_id: String,
    pub access_token: String,
    pub refresh_token: String,
}

pub async fn test_state() -> AppState {
    test_state_with_origin(ORIGIN_URL, false).await
}

pub async fn test_state_with_origin(origin: &str, secure_cookies: bool) -> AppState {
    AppState::new(Config {
        bind_addr: "127.0.0.1:8080".parse().unwrap(),
        external_url: Url::parse(origin).unwrap(),
        database_url: "sqlite::memory:".to_owned(),
        encryption_key: [42_u8; 32],
        secure_cookies,
    })
    .await
    .unwrap()
}

pub async fn send(app: &Router, request: Request<Body>) -> TestResponse {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    TestResponse {
        status,
        headers,
        body: String::from_utf8(body.to_vec()).unwrap(),
    }
}

pub fn base_request(method: Method, uri: &str) -> axum::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(HOST, "localhost:8080")
}

pub fn get_request(uri: &str, cookie: Option<&str>) -> Request<Body> {
    let mut builder = base_request(Method::GET, uri);
    if let Some(cookie) = cookie {
        builder = builder.header(COOKIE, cookie);
    }
    builder.body(Body::empty()).unwrap()
}

pub fn form_request(
    method: Method,
    uri: &str,
    pairs: &[(&str, &str)],
    cookie: Option<&str>,
) -> Request<Body> {
    form_request_with_origin(method, uri, pairs, cookie, Some(ORIGIN_URL))
}

pub fn form_request_with_origin(
    method: Method,
    uri: &str,
    pairs: &[(&str, &str)],
    cookie: Option<&str>,
    origin: Option<&str>,
) -> Request<Body> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs.iter().copied())
        .finish();
    let mut builder =
        base_request(method, uri).header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(origin) = origin {
        builder = builder.header(ORIGIN, origin);
    }
    if let Some(cookie) = cookie {
        builder = builder.header(COOKIE, cookie);
    }
    builder.body(Body::from(body)).unwrap()
}

pub fn owned_form_request(
    method: Method,
    uri: &str,
    pairs: &[(String, String)],
    cookie: Option<&str>,
) -> Request<Body> {
    let pairs: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    form_request(method, uri, &pairs, cookie)
}

pub fn json_request(method: Method, uri: &str, value: Value) -> Request<Body> {
    base_request(method, uri)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(value.to_string()))
        .unwrap()
}

pub fn mcp_request(token: Option<&str>, value: Value) -> Request<Body> {
    let mut builder = base_request(Method::POST, "/mcp")
        .header(ACCEPT, "application/json, text/event-stream")
        .header(CONTENT_TYPE, "application/json")
        .header("mcp-protocol-version", "2025-06-18");
    if let Some(token) = token {
        builder = builder.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    builder.body(Body::from(value.to_string())).unwrap()
}

pub fn response_json(response: &TestResponse) -> Value {
    let content_type = response
        .headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if content_type.starts_with("text/event-stream") {
        let data = response
            .body
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .map(str::trim_start)
            .collect::<Vec<_>>()
            .join("\n");
        serde_json::from_str(&data).unwrap()
    } else {
        serde_json::from_str(&response.body).unwrap()
    }
}

pub fn query_string(pairs: &[(String, String)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(
            pairs
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str())),
        )
        .finish()
}

pub fn header(response: &TestResponse, name: axum::http::HeaderName) -> &str {
    response.headers.get(name).unwrap().to_str().unwrap()
}

pub fn set_pair(pairs: &mut Vec<(String, String)>, key: &str, value: &str) {
    pairs.retain(|(candidate, _)| candidate != key);
    pairs.push((key.to_owned(), value.to_owned()));
}

pub fn callback_params(response: &TestResponse) -> HashMap<String, String> {
    Url::parse(header(response, LOCATION))
        .unwrap()
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

pub async fn csrf_for(state: &AppState, email: &str) -> String {
    sqlx::query_scalar(
        "SELECT s.csrf_token FROM sessions s \
         JOIN users u ON u.id = s.user_id WHERE u.email = ?",
    )
    .bind(email)
    .fetch_one(&state.pool)
    .await
    .unwrap()
}

pub async fn user_id(state: &AppState, email: &str) -> String {
    sqlx::query_scalar("SELECT id FROM users WHERE email = ?")
        .bind(email)
        .fetch_one(&state.pool)
        .await
        .unwrap()
}

pub async fn register_account(app: &Router, state: &AppState, email: &str) -> (String, String) {
    let response = send(
        app,
        form_request(
            Method::POST,
            "/register",
            &[
                ("email", email),
                ("password", PASSWORD),
                ("next", "/account"),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    let cookie = header(&response, SET_COOKIE)
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let csrf = csrf_for(state, email).await;
    (cookie, csrf)
}

pub async fn save_bear_token(
    app: &Router,
    cookie: &str,
    csrf: &str,
    bear_token: &str,
) -> TestResponse {
    send(
        app,
        form_request(
            Method::POST,
            "/account/bear-token",
            &[("csrf_token", csrf), ("api_token", bear_token)],
            Some(cookie),
        ),
    )
    .await
}

pub async fn register_user(
    app: &Router,
    state: &AppState,
    email: &str,
    bear_token: &str,
) -> (String, String) {
    let (cookie, csrf) = register_account(app, state, email).await;
    let response = save_bear_token(app, &cookie, &csrf, bear_token).await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(!response.body.contains(bear_token));
    (cookie, csrf)
}

pub async fn register_client(app: &Router) -> String {
    register_client_named(app, "Integration Test Client").await
}

pub async fn register_client_named(app: &Router, name: &str) -> String {
    let response = send(
        app,
        json_request(
            Method::POST,
            "/oauth/register",
            json!({
                "client_name": name,
                "redirect_uris": [REDIRECT_URI],
                "token_endpoint_auth_method": "none"
            }),
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::CREATED);
    response_json(&response)["client_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

pub fn authorization_pairs(client_id: &str, challenge: &str) -> Vec<(String, String)> {
    vec![
        ("response_type".to_owned(), "code".to_owned()),
        ("client_id".to_owned(), client_id.to_owned()),
        ("redirect_uri".to_owned(), REDIRECT_URI.to_owned()),
        ("scope".to_owned(), MCP_SCOPE.to_owned()),
        ("state".to_owned(), "test-state".to_owned()),
        ("code_challenge".to_owned(), challenge.to_owned()),
        ("code_challenge_method".to_owned(), "S256".to_owned()),
        ("resource".to_owned(), RESOURCE_URL.to_owned()),
    ]
}

pub fn token_pairs(client_id: &str) -> Vec<(String, String)> {
    vec![
        ("grant_type".to_owned(), "authorization_code".to_owned()),
        ("client_id".to_owned(), client_id.to_owned()),
        ("resource".to_owned(), RESOURCE_URL.to_owned()),
        ("redirect_uri".to_owned(), REDIRECT_URI.to_owned()),
        ("code_verifier".to_owned(), VERIFIER.to_owned()),
    ]
}

pub async fn authorize(
    app: &Router,
    cookie: &str,
    csrf: &str,
    client_id: &str,
    challenge: &str,
    decision: &str,
) -> TestResponse {
    let mut pairs = authorization_pairs(client_id, challenge);
    pairs.push(("csrf_token".to_owned(), csrf.to_owned()));
    pairs.push(("decision".to_owned(), decision.to_owned()));
    send(
        app,
        owned_form_request(Method::POST, "/oauth/authorize", &pairs, Some(cookie)),
    )
    .await
}

pub async fn authorization_code(app: &Router, cookie: &str, csrf: &str, client_id: &str) -> String {
    let challenge = pkce_s256(VERIFIER);
    let response = authorize(app, cookie, csrf, client_id, &challenge, "approve").await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    callback_params(&response).get("code").unwrap().clone()
}

pub async fn exchange_code(app: &Router, client_id: &str, code: &str) -> TestResponse {
    let mut pairs = token_pairs(client_id);
    pairs.push(("code".to_owned(), code.to_owned()));
    send(
        app,
        owned_form_request(Method::POST, "/oauth/token", &pairs, None),
    )
    .await
}

pub async fn issue_tokens(app: &Router, client_id: &str, code: &str) -> Value {
    let response = exchange_code(app, client_id, code).await;
    assert_eq!(response.status, StatusCode::OK);
    response_json(&response)
}

pub async fn oauth_fixture(
    app: &Router,
    state: &AppState,
    email: &str,
    bear_token: &str,
) -> OAuthFixture {
    let (cookie, csrf) = register_user(app, state, email, bear_token).await;
    let client_id = register_client(app).await;
    let code = authorization_code(app, &cookie, &csrf, &client_id).await;
    let tokens = issue_tokens(app, &client_id, &code).await;
    OAuthFixture {
        email: email.to_owned(),
        cookie,
        csrf,
        client_id,
        access_token: tokens["access_token"].as_str().unwrap().to_owned(),
        refresh_token: tokens["refresh_token"].as_str().unwrap().to_owned(),
    }
}

pub async fn insert_access_token(
    state: &AppState,
    client_id: &str,
    email: &str,
    token: &str,
    scope: &str,
    resource: &str,
    expires_at: i64,
) {
    let user_id = user_id(state, email).await;
    sqlx::query(
        "INSERT INTO oauth_access_tokens \
         (token_hash, client_id, user_id, scope, resource, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(hash_token(token))
    .bind(client_id)
    .bind(user_id)
    .bind(scope)
    .bind(resource)
    .bind(unix_now())
    .bind(expires_at)
    .execute(&state.pool)
    .await
    .unwrap();
}

pub async fn call_tool(
    app: &Router,
    access_token: &str,
    id: i64,
    name: &str,
    arguments: Value,
) -> TestResponse {
    send(
        app,
        mcp_request(
            Some(access_token),
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments}
            }),
        ),
    )
    .await
}

pub async fn create_launch(
    app: &Router,
    access_token: &str,
    id: i64,
    name: &str,
    arguments: Value,
) -> Url {
    let response = call_tool(app, access_token, id, name, arguments).await;
    assert_eq!(response.status, StatusCode::OK);
    let body = response_json(&response);
    assert_eq!(body["result"]["isError"], false);
    Url::parse(
        body["result"]["structuredContent"]["launch_url"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
}

pub async fn confirm_launch(
    app: &Router,
    launch_url: &Url,
    cookie: &str,
    csrf: &str,
) -> TestResponse {
    let preview = send(app, get_request(launch_url.path(), Some(cookie))).await;
    assert_eq!(preview.status, StatusCode::OK);
    assert!(preview.body.contains("Review Bear action"));
    send(
        app,
        form_request(
            Method::POST,
            launch_url.path(),
            &[("csrf_token", csrf)],
            Some(cookie),
        ),
    )
    .await
}

pub fn initialize_message(id: i64, version: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "initialize",
        "params": {
            "protocolVersion": version,
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"}
        }
    })
}

pub async fn app_and_state() -> (Router, AppState) {
    let state = test_state().await;
    let app = app(state.clone());
    (app, state)
}

pub async fn count_rows(state: &AppState, table: &str) -> i64 {
    let query = format!("SELECT COUNT(*) FROM {table}");
    sqlx::query_scalar(&query)
        .fetch_one(&state.pool)
        .await
        .unwrap()
}

pub fn assert_security_headers(response: &TestResponse) {
    assert_eq!(
        header(response, axum::http::header::CACHE_CONTROL),
        "no-store"
    );
    assert_eq!(
        header(
            response,
            axum::http::HeaderName::from_static("x-content-type-options")
        ),
        "nosniff"
    );
    assert_eq!(
        header(
            response,
            axum::http::HeaderName::from_static("referrer-policy")
        ),
        "no-referrer"
    );
    assert!(header(
        response,
        axum::http::HeaderName::from_static("content-security-policy")
    )
    .contains("frame-ancestors 'none'"));
}

pub async fn delete_bear_token(app: &Router, cookie: &str, csrf: &str) -> TestResponse {
    send(
        app,
        form_request(
            Method::POST,
            "/account/bear-token/delete",
            &[("csrf_token", csrf)],
            Some(cookie),
        ),
    )
    .await
}

pub async fn logout(app: &Router, cookie: &str, csrf: &str) -> TestResponse {
    send(
        app,
        form_request(
            Method::POST,
            "/logout",
            &[("csrf_token", csrf)],
            Some(cookie),
        ),
    )
    .await
}

pub fn bear_scope() -> &'static str {
    MCP_SCOPE
}

pub fn now() -> i64 {
    unix_now()
}
