mod common;

use axum::http::{
    header::{CONTENT_TYPE, LOCATION},
    Method, StatusCode,
};
use bearnotesmcp::{
    app,
    security::{hash_token, pkce_s256, unix_now, MCP_SCOPE},
};
use common::*;
use serde_json::json;
use url::Url;

#[tokio::test]
async fn complete_oauth_mcp_and_multi_tenant_launch_flow() {
    let state = test_state().await;
    let app = app(state.clone());
    let alice_token = "dummy-bear-token-alice";
    let (cookie, csrf) = register_user(&app, &state, "alice@example.com", alice_token).await;
    let client_id = register_client(&app).await;
    let challenge = pkce_s256(VERIFIER);
    let authorize = authorization_pairs(&client_id, &challenge);
    let authorize_uri = format!("/oauth/authorize?{}", query_string(&authorize));

    let response = send(&app, get_request(&authorize_uri, None)).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert!(header(&response, LOCATION).starts_with("/login?next="));

    let response = send(&app, get_request(&authorize_uri, Some(&cookie))).await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(response.body.contains("Integration Test Client"));

    let mut approval = authorize.clone();
    approval.push(("csrf_token".to_owned(), csrf.clone()));
    approval.push(("decision".to_owned(), "approve".to_owned()));
    let response = send(
        &app,
        owned_form_request(Method::POST, "/oauth/authorize", &approval, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    let callback = Url::parse(header(&response, LOCATION)).unwrap();
    let callback_params: std::collections::HashMap<_, _> = callback.query_pairs().collect();
    assert_eq!(
        callback_params.get("state").map(|value| value.as_ref()),
        Some("test-state")
    );
    assert_eq!(
        callback_params.get("iss").map(|value| value.as_ref()),
        Some(ORIGIN_URL)
    );
    let code = callback_params.get("code").unwrap().to_string();

    let mut token_request = token_pairs(&client_id);
    token_request.push(("code".to_owned(), code.clone()));
    let mut wrong_verifier = token_request.clone();
    wrong_verifier.retain(|(key, _)| key != "code_verifier");
    wrong_verifier.push((
        "code_verifier".to_owned(),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
    ));
    let response = send(
        &app,
        owned_form_request(Method::POST, "/oauth/token", &wrong_verifier, None),
    )
    .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response_json(&response)["error"], "invalid_grant");

    let mut wrong_resource = token_request.clone();
    wrong_resource.retain(|(key, _)| key != "resource");
    wrong_resource.push(("resource".to_owned(), "https://example.com/mcp".to_owned()));
    let response = send(
        &app,
        owned_form_request(Method::POST, "/oauth/token", &wrong_resource, None),
    )
    .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);

    let response = send(
        &app,
        owned_form_request(Method::POST, "/oauth/token", &token_request, None),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);
    let tokens = response_json(&response);
    let access_token = tokens["access_token"].as_str().unwrap().to_owned();
    let refresh_token = tokens["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(tokens["resource"], RESOURCE_URL);

    let response = send(
        &app,
        owned_form_request(Method::POST, "/oauth/token", &token_request, None),
    )
    .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);

    let initialize = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"}
        }
    });
    let response = send(&app, mcp_request(None, initialize.clone())).await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert!(header(&response, axum::http::header::WWW_AUTHENTICATE).contains("resource_metadata="));

    let response = send(&app, mcp_request(Some(&access_token), initialize)).await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(header(&response, CONTENT_TYPE).starts_with("text/event-stream"));
    assert_eq!(
        response_json(&response)["result"]["protocolVersion"],
        "2025-06-18"
    );

    let response = send(
        &app,
        mcp_request(
            Some(&access_token),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::ACCEPTED);
    assert!(response.body.is_empty());

    let response = send(
        &app,
        mcp_request(
            Some(&access_token),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        ),
    )
    .await;
    let tools = response_json(&response)["result"]["tools"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(tools.len(), 11);

    let response = call_tool(
        &app,
        &access_token,
        3,
        "bear_create_note",
        json!({"title": "Test note", "text": "Hello Bear"}),
    )
    .await;
    let created = response_json(&response);
    assert_eq!(created["result"]["isError"], false);
    let create_launch = created["result"]["structuredContent"]["launch_url"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!created.to_string().contains(alice_token));
    let create_launch = Url::parse(&create_launch).unwrap();
    let response = send(&app, get_request(create_launch.path(), None)).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert!(header(&response, LOCATION).starts_with("/login?next="));
    let response = confirm_launch(&app, &create_launch, &cookie, &csrf).await;
    assert_eq!(response.status, StatusCode::FOUND);
    assert!(!header(&response, LOCATION).contains("token="));

    let response = call_tool(&app, &access_token, 4, "bear_list_tags", json!({})).await;
    let listed = response_json(&response);
    assert!(!listed.to_string().contains(alice_token));
    let launch_url = listed["result"]["structuredContent"]["launch_url"]
        .as_str()
        .unwrap()
        .to_owned();
    let launch_url = Url::parse(&launch_url).unwrap();
    let response = confirm_launch(&app, &launch_url, &cookie, &csrf).await;
    assert_eq!(response.status, StatusCode::FOUND);
    let bear_location = header(&response, LOCATION);
    assert!(bear_location.starts_with("bear://x-callback-url/tags?"));
    assert!(bear_location.contains(alice_token));
    let response = send(
        &app,
        form_request(
            Method::POST,
            launch_url.path(),
            &[("csrf_token", &csrf)],
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);

    let refresh = vec![
        ("grant_type".to_owned(), "refresh_token".to_owned()),
        ("client_id".to_owned(), client_id.clone()),
        ("resource".to_owned(), RESOURCE_URL.to_owned()),
        ("refresh_token".to_owned(), refresh_token.clone()),
    ];
    let response = send(
        &app,
        owned_form_request(Method::POST, "/oauth/token", &refresh, None),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);
    let rotated = response_json(&response);
    let rotated_refresh = rotated["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(rotated_refresh, refresh_token);

    let response = send(
        &app,
        owned_form_request(Method::POST, "/oauth/token", &refresh, None),
    )
    .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    let mut rotated_request = refresh.clone();
    rotated_request.retain(|(key, _)| key != "refresh_token");
    rotated_request.push(("refresh_token".to_owned(), rotated_refresh));
    let response = send(
        &app,
        owned_form_request(Method::POST, "/oauth/token", &rotated_request, None),
    )
    .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);

    let bob_token = "dummy-bear-token-bob";
    let (bob_cookie, bob_csrf) = register_user(&app, &state, "bob@example.com", bob_token).await;
    let bob_id = sqlx::query_scalar::<_, String>("SELECT id FROM users WHERE email = ?")
        .bind("bob@example.com")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    let bob_access_token = "dummy-access-token-bob";
    let now = unix_now();
    sqlx::query(
        "INSERT INTO oauth_access_tokens \
         (token_hash, client_id, user_id, scope, resource, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(hash_token(bob_access_token))
    .bind(&client_id)
    .bind(bob_id)
    .bind(MCP_SCOPE)
    .bind(RESOURCE_URL)
    .bind(now)
    .bind(now + 3600)
    .execute(&state.pool)
    .await
    .unwrap();

    let response = call_tool(&app, &access_token, 5, "bear_list_tags", json!({})).await;
    let alice_launch = response_json(&response)["result"]["structuredContent"]["launch_url"]
        .as_str()
        .unwrap()
        .to_owned();
    let alice_launch = Url::parse(&alice_launch).unwrap();
    let response = send(&app, get_request(alice_launch.path(), Some(&bob_cookie))).await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    let response = send(
        &app,
        form_request(
            Method::POST,
            alice_launch.path(),
            &[("csrf_token", &bob_csrf)],
            Some(&bob_cookie),
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    let response = confirm_launch(&app, &alice_launch, &cookie, &csrf).await;
    assert_eq!(response.status, StatusCode::FOUND);

    let response = call_tool(&app, bob_access_token, 6, "bear_list_tags", json!({})).await;
    let bob_launch = response_json(&response)["result"]["structuredContent"]["launch_url"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!bob_launch.contains(alice_token));
    let bob_launch = Url::parse(&bob_launch).unwrap();
    let response = confirm_launch(&app, &bob_launch, &bob_cookie, &bob_csrf).await;
    assert_eq!(response.status, StatusCode::FOUND);
    assert!(header(&response, LOCATION).contains(bob_token));
    assert!(!header(&response, LOCATION).contains(alice_token));
}
