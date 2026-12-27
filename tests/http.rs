mod common;

use axum::{
    body::Body,
    http::{header::CONTENT_TYPE, Method, StatusCode},
};
use common::*;
use serde_json::json;

#[tokio::test]
async fn health_unknown_routes_and_methods() {
    let (app, _) = app_and_state().await;

    let response = send(&app, get_request("/health", None)).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response_json(&response)["status"], "ok");
    assert_security_headers(&response);

    let response = send(&app, get_request("/does-not-exist", None)).await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);

    let response = send(
        &app,
        base_request(Method::POST, "/health")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(response.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn body_limits_and_media_types_are_enforced() {
    let (app, _) = app_and_state().await;

    let response = send(
        &app,
        json_request(
            Method::POST,
            "/oauth/register",
            json!({
                "client_name": "a".repeat(70 * 1024),
                "redirect_uris": [REDIRECT_URI]
            }),
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::PAYLOAD_TOO_LARGE);

    let response = send(
        &app,
        base_request(Method::POST, "/oauth/register")
            .header(CONTENT_TYPE, "text/plain")
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(response.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
}
