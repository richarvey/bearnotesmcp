mod common;

use std::{sync::Arc, time::Duration};

use axum::{
    body::Body,
    http::{
        header::{ACCEPT, ALLOW, AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN},
        HeaderValue, Method, Request, StatusCode,
    },
};
use bearnotesmcp::security::{unix_now, RateLimiter, MCP_SCOPE};
use common::*;
use serde_json::json;

fn raw_mcp_body(token: &str, body: &str) -> Request<Body> {
    base_request(Method::POST, "/mcp")
        .header(ACCEPT, "application/json, text/event-stream")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(body.to_owned()))
        .unwrap()
}

#[tokio::test]
async fn initialize_ping_and_version_negotiation() {
    let (app, state) = app_and_state().await;
    let fixture = oauth_fixture(&app, &state, "alice@example.com", "dummy-token").await;

    for (requested, expected) in [("2025-03-26", "2025-03-26"), ("2099-01-01", "2025-06-18")] {
        let response = send(
            &app,
            mcp_request(
                Some(&fixture.access_token),
                initialize_message(1, requested),
            ),
        )
        .await;
        assert_eq!(response.status, StatusCode::OK);
        assert!(header(&response, CONTENT_TYPE).starts_with("text/event-stream"));
        assert_eq!(
            response_json(&response)["result"]["protocolVersion"],
            expected
        );
        assert_security_headers(&response);
    }

    let response = send(
        &app,
        mcp_request(
            Some(&fixture.access_token),
            json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response_json(&response)["result"], json!({}));
}

#[tokio::test]
async fn transport_rejects_invalid_headers() {
    let (app, state) = app_and_state().await;
    let fixture = oauth_fixture(&app, &state, "alice@example.com", "dummy-token").await;
    let message = initialize_message(1, "2025-06-18");

    let mut request = mcp_request(Some(&fixture.access_token), message.clone());
    request
        .headers_mut()
        .insert(ACCEPT, HeaderValue::from_static("application/json"));
    let response = send(&app, request).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);

    let mut request = mcp_request(Some(&fixture.access_token), message.clone());
    request.headers_mut().insert(
        ACCEPT,
        HeaderValue::from_static("application/jsonp, text/event-stream"),
    );
    let response = send(&app, request).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);

    let mut request = mcp_request(Some(&fixture.access_token), message.clone());
    request
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/jsonp"));
    let response = send(&app, request).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);

    let mut request = mcp_request(Some(&fixture.access_token), message.clone());
    request
        .headers_mut()
        .insert(HOST, HeaderValue::from_static("attacker.example"));
    let response = send(&app, request).await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);

    let mut request = mcp_request(Some(&fixture.access_token), message.clone());
    request
        .headers_mut()
        .insert(ORIGIN, HeaderValue::from_static("https://attacker.example"));
    let response = send(&app, request).await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);

    let mut request = mcp_request(Some(&fixture.access_token), message.clone());
    request
        .headers_mut()
        .insert(AUTHORIZATION, HeaderValue::from_static("Basic credentials"));
    let response = send(&app, request).await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);

    let mut request = mcp_request(Some(&fixture.access_token), message);
    request.headers_mut().append(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer second-token"),
    );
    let response = send(&app, request).await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn json_rpc_parse_and_request_validation() {
    let (app, state) = app_and_state().await;
    let fixture = oauth_fixture(&app, &state, "alice@example.com", "dummy-token").await;

    let response = send(&app, raw_mcp_body(&fixture.access_token, "{")).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response_json(&response)["error"]["code"], -32700);

    for message in [
        json!([]),
        json!({"jsonrpc": "1.0", "id": 1, "method": "ping"}),
        json!({"jsonrpc": "2.0", "id": null, "method": "ping"}),
        json!({"jsonrpc": "2.0", "method": "tools/list"}),
    ] {
        let response = send(&app, mcp_request(Some(&fixture.access_token), message)).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
        assert_eq!(response_json(&response)["error"]["code"], -32600);
    }

    let response = send(
        &app,
        mcp_request(
            Some(&fixture.access_token),
            json!({"jsonrpc": "2.0", "id": 9, "result": {}}),
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn json_rpc_methods_headers_and_sessions_are_validated() {
    let (app, state) = app_and_state().await;
    let fixture = oauth_fixture(&app, &state, "alice@example.com", "dummy-token").await;

    let response = send(
        &app,
        mcp_request(
            Some(&fixture.access_token),
            json!({"jsonrpc": "2.0", "id": 1, "method": "unknown/method"}),
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response_json(&response)["error"]["code"], -32601);

    let mut request = mcp_request(
        Some(&fixture.access_token),
        initialize_message(2, "2025-06-18"),
    );
    request.headers_mut().insert(
        "mcp-protocol-version",
        HeaderValue::from_static("2099-01-01"),
    );
    let response = send(&app, request).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);

    let mut request = mcp_request(
        Some(&fixture.access_token),
        initialize_message(3, "2025-06-18"),
    );
    request.headers_mut().insert(
        "mcp-session-id",
        HeaderValue::from_static("unsupported-session"),
    );
    let response = send(&app, request).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn get_and_delete_do_not_offer_standalone_sessions() {
    let (app, state) = app_and_state().await;
    let fixture = oauth_fixture(&app, &state, "alice@example.com", "dummy-token").await;

    for method in [Method::GET, Method::DELETE] {
        let request = base_request(method, "/mcp")
            .header(AUTHORIZATION, format!("Bearer {}", fixture.access_token))
            .header(ACCEPT, "text/event-stream")
            .body(Body::empty())
            .unwrap();
        let response = send(&app, request).await;
        assert_eq!(response.status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(header(&response, ALLOW), "POST");
    }
}

#[tokio::test]
async fn tool_listing_and_argument_validation() {
    let (app, state) = app_and_state().await;
    let fixture = oauth_fixture(&app, &state, "alice@example.com", "dummy-token").await;

    let response = send(
        &app,
        mcp_request(
            Some(&fixture.access_token),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        ),
    )
    .await;
    let tools = response_json(&response)["result"]["tools"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(tools.len(), 11);
    for tool in &tools {
        assert!(tool["inputSchema"].is_object());
        assert!(tool["outputSchema"].is_object());
        assert!(tool["description"]
            .as_str()
            .unwrap()
            .contains("single-use URL"));
    }

    let response = send(
        &app,
        mcp_request(
            Some(&fixture.access_token),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"cursor": "next"}}),
        ),
    )
    .await;
    assert_eq!(response_json(&response)["error"]["code"], -32602);

    for (id, name, arguments) in [
        (3, "unknown_tool", json!({})),
        (
            4,
            "bear_create_note",
            json!({"text": "Hello", "extra": true}),
        ),
        (5, "bear_create_note", json!({"title": "Missing text"})),
        (6, "bear_trash", json!({})),
        (
            7,
            "bear_add_text",
            json!({"id": "note", "text": "Hello", "mode": "invalid"}),
        ),
        (8, "bear_create_note", json!({"text": "bad\u{0}text"})),
    ] {
        let response = call_tool(&app, &fixture.access_token, id, name, arguments).await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(
            response_json(&response)["error"]["code"],
            -32602,
            "tool {name}"
        );
    }
}

#[tokio::test]
async fn tools_require_a_bear_credential() {
    let (app, state) = app_and_state().await;
    register_account(&app, &state, "alice@example.com").await;
    let client_id = register_client(&app).await;
    insert_access_token(
        &state,
        &client_id,
        "alice@example.com",
        "access-token",
        MCP_SCOPE,
        RESOURCE_URL,
        unix_now() + 3600,
    )
    .await;

    let response = call_tool(&app, "access-token", 1, "bear_list_tags", json!({})).await;
    assert_eq!(response.status, StatusCode::OK);
    let body = response_json(&response);
    assert_eq!(body["result"]["isError"], true);
    assert!(body["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Add a Bear API token"));
}

#[tokio::test]
async fn launch_expiry_csrf_escaping_and_credential_revocation() {
    let (app, state) = app_and_state().await;
    let fixture = oauth_fixture(&app, &state, "alice@example.com", "dummy-token").await;

    let expired = create_launch(
        &app,
        &fixture.access_token,
        1,
        "bear_create_note",
        json!({"text": "Expired"}),
    )
    .await;
    sqlx::query("UPDATE launch_grants SET expires_at = 0")
        .execute(&state.pool)
        .await
        .unwrap();
    let response = send(&app, get_request(expired.path(), Some(&fixture.cookie))).await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);

    let launch = create_launch(
        &app,
        &fixture.access_token,
        2,
        "bear_create_note",
        json!({"title": "<script>alert(1)</script>", "text": "Hello"}),
    )
    .await;
    let response = send(&app, get_request(launch.path(), Some(&fixture.cookie))).await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(response
        .body
        .contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!response.body.contains("<script>alert(1)</script>"));
    assert!(response
        .body
        .contains("aria-describedby=\"launch-details\""));

    let response = send(
        &app,
        form_request(
            Method::POST,
            launch.path(),
            &[("csrf_token", "wrong-csrf")],
            Some(&fixture.cookie),
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    let response = confirm_launch(&app, &launch, &fixture.cookie, &fixture.csrf).await;
    assert_eq!(response.status, StatusCode::FOUND);

    let revoked = create_launch(&app, &fixture.access_token, 3, "bear_list_tags", json!({})).await;
    sqlx::query(
        "DELETE FROM bear_credentials WHERE user_id = (SELECT id FROM users WHERE email = ?)",
    )
    .bind(&fixture.email)
    .execute(&state.pool)
    .await
    .unwrap();
    let response = confirm_launch(&app, &revoked, &fixture.cookie, &fixture.csrf).await;
    assert_eq!(response.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn mcp_tool_rate_limits_are_enforced() {
    let mut state = test_state().await;
    state.mcp_rate_limiter = Arc::new(RateLimiter::new(2, Duration::from_secs(60)));
    let app = bearnotesmcp::app(state.clone());
    let fixture = oauth_fixture(&app, &state, "alice@example.com", "dummy-token").await;

    for id in 1..=2 {
        let response =
            call_tool(&app, &fixture.access_token, id, "bear_list_tags", json!({})).await;
        assert_eq!(response.status, StatusCode::OK);
    }
    let response = call_tool(&app, &fixture.access_token, 3, "bear_list_tags", json!({})).await;
    assert_eq!(response.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn access_token_expiry_audience_and_scope_are_enforced() {
    let (app, state) = app_and_state().await;
    register_account(&app, &state, "alice@example.com").await;
    let client_id = register_client(&app).await;
    let message = initialize_message(1, "2025-06-18");

    for (token, scope, resource, expires_at, expected) in [
        (
            "expired",
            MCP_SCOPE,
            RESOURCE_URL,
            unix_now() - 1,
            StatusCode::UNAUTHORIZED,
        ),
        (
            "wrong-audience",
            MCP_SCOPE,
            "https://example.com/mcp",
            unix_now() + 3600,
            StatusCode::UNAUTHORIZED,
        ),
        (
            "wrong-scope",
            "other",
            RESOURCE_URL,
            unix_now() + 3600,
            StatusCode::FORBIDDEN,
        ),
        (
            "valid",
            MCP_SCOPE,
            RESOURCE_URL,
            unix_now() + 3600,
            StatusCode::OK,
        ),
    ] {
        insert_access_token(
            &state,
            &client_id,
            "alice@example.com",
            token,
            scope,
            resource,
            expires_at,
        )
        .await;
        let response = send(&app, mcp_request(Some(token), message.clone())).await;
        assert_eq!(response.status, expected, "token {token}");
    }
}

#[tokio::test]
async fn every_bear_tool_maps_to_its_expected_local_action() {
    let (app, state) = app_and_state().await;
    let fixture = oauth_fixture(&app, &state, "alice@example.com", "dummy-token").await;
    let cases = vec![
        ("bear_open_note", json!({"id": "note"}), "open-note", false),
        (
            "bear_create_note",
            json!({"text": "Hello"}),
            "create",
            false,
        ),
        (
            "bear_add_text",
            json!({"id": "note", "text": "More"}),
            "add-text",
            false,
        ),
        ("bear_search", json!({"term": "query"}), "search", true),
        ("bear_open_tag", json!({"name": "tag"}), "open-tag", true),
        ("bear_list_tags", json!({}), "tags", true),
        ("bear_today", json!({}), "today", true),
        ("bear_todo", json!({}), "todo", true),
        ("bear_untagged", json!({}), "untagged", true),
        ("bear_trash", json!({"id": "note"}), "trash", false),
        ("bear_archive", json!({"id": "note"}), "archive", false),
    ];

    for (index, (name, arguments, path, requires_token)) in cases.into_iter().enumerate() {
        let launch = create_launch(
            &app,
            &fixture.access_token,
            index as i64 + 1,
            name,
            arguments,
        )
        .await;
        let response = confirm_launch(&app, &launch, &fixture.cookie, &fixture.csrf).await;
        assert_eq!(response.status, StatusCode::FOUND, "tool {name}");
        let location = header(&response, axum::http::header::LOCATION);
        assert!(
            location.starts_with(&format!("bear://x-callback-url/{path}")),
            "tool {name}: {location}"
        );
        assert_eq!(
            location.contains("token=dummy-token"),
            requires_token,
            "tool {name}"
        );
    }
}

#[tokio::test]
async fn invalid_launch_ids_are_rejected() {
    let (app, state) = app_and_state().await;
    let (cookie, _) = register_account(&app, &state, "alice@example.com").await;
    let response = send(&app, get_request("/bear/launch/short", Some(&cookie))).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
}
