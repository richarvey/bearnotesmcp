pub mod bear;
pub mod config;
pub mod db;
pub mod error;
pub mod mcp;
pub mod oauth;
pub mod security;
pub mod session;
pub mod web;

use std::{sync::Arc, time::Duration};

use axum::{
    extract::Request,
    http::{
        header::{HeaderName, CACHE_CONTROL},
        HeaderValue,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use config::Config;
use error::AppResult;
use security::{hash_password, Crypto, RateLimiter};
use serde_json::json;
use sqlx::SqlitePool;
use tower_http::catch_panic::CatchPanicLayer;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub pool: SqlitePool,
    pub crypto: Crypto,
    pub dummy_password_hash: Arc<String>,
    pub auth_rate_limiter: Arc<RateLimiter>,
    pub mcp_rate_limiter: Arc<RateLimiter>,
}

impl AppState {
    pub async fn new(config: Config) -> AppResult<Self> {
        let pool = db::connect(&config).await?;
        let crypto = Crypto::new(config.encryption_key);
        let dummy_password_hash = hash_password("dummy-password-for-timing-equalization")?;
        Ok(Self {
            config: Arc::new(config),
            pool,
            crypto,
            dummy_password_hash: Arc::new(dummy_password_hash),
            auth_rate_limiter: Arc::new(RateLimiter::new(30, Duration::from_secs(5 * 60))),
            mcp_rate_limiter: Arc::new(RateLimiter::new(60, Duration::from_secs(60))),
        })
    }
}

pub fn app(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .merge(web::routes())
        .merge(oauth::routes())
        .merge(mcp::routes())
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn(security_headers))
        .layer(CatchPanicLayer::new())
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(json!({"status": "ok"}))
}

async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers
        .entry(CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    response
}
