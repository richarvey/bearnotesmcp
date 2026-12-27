use std::collections::HashSet;

use askama::Template;
use axum::{
    extract::{Form, OriginalUri, Query, State},
    http::{
        header::{CACHE_CONTROL, PRAGMA},
        HeaderMap, StatusCode,
    },
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{FromRow, Sqlite, Transaction};
use url::Url;

use crate::{
    error::AppError,
    security::{
        constant_time_eq, hash_token, pkce_s256, random_token, unix_now, valid_pkce_value,
        MCP_SCOPE,
    },
    session::{current_session, require_session, validate_origin, verify_csrf},
    AppState,
};

const AUTHORIZATION_CODE_TTL_SECONDS: i64 = 5 * 60;
const ACCESS_TOKEN_TTL_SECONDS: i64 = 60 * 60;
const REFRESH_TOKEN_TTL_SECONDS: i64 = 30 * 24 * 60 * 60;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route("/oauth/register", post(register_client))
        .route("/oauth/authorize", get(get_authorize).post(post_authorize))
        .route("/oauth/token", post(token))
}

#[derive(Debug)]
struct OAuthError {
    status: StatusCode,
    code: &'static str,
    description: String,
}

impl OAuthError {
    fn new(status: StatusCode, code: &'static str, description: impl Into<String>) -> Self {
        Self {
            status,
            code,
            description: description.into(),
        }
    }

    fn invalid_request(description: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request", description)
    }

    fn invalid_client(description: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "invalid_client", description)
    }

    fn invalid_grant(description: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_grant", description)
    }

    fn internal(error: impl std::fmt::Display) -> Self {
        tracing::error!(error = %error, "OAuth internal server error");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Internal server error",
        )
    }
}

impl IntoResponse for OAuthError {
    fn into_response(self) -> Response {
        (
            self.status,
            [(CACHE_CONTROL, "no-store")],
            Json(json!({
                "error": self.code,
                "error_description": self.description,
            })),
        )
            .into_response()
    }
}

impl From<sqlx::Error> for OAuthError {
    fn from(error: sqlx::Error) -> Self {
        Self::internal(error)
    }
}

impl From<AppError> for OAuthError {
    fn from(error: AppError) -> Self {
        if error.status.is_server_error() {
            Self::internal(error.message)
        } else {
            Self::new(error.status, "invalid_request", error.message)
        }
    }
}

impl From<askama::Error> for OAuthError {
    fn from(error: askama::Error) -> Self {
        Self::internal(error)
    }
}

impl From<serde_json::Error> for OAuthError {
    fn from(error: serde_json::Error) -> Self {
        Self::internal(error)
    }
}

type OAuthResult<T> = Result<T, OAuthError>;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
struct RegisterRequest {
    client_name: String,
    redirect_uris: Vec<String>,
    scope: Option<String>,
    grant_types: Option<Vec<String>>,
    response_types: Option<Vec<String>>,
    token_endpoint_auth_method: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
struct RegisterResponse {
    client_id: String,
    client_name: String,
    redirect_uris: Vec<String>,
    scope: String,
    grant_types: Vec<String>,
    response_types: Vec<String>,
    token_endpoint_auth_method: String,
    client_id_issued_at: i64,
}

#[derive(Debug, FromRow)]
struct OAuthClientRow {
    client_name: String,
    redirect_uris: String,
    scope: String,
}

#[derive(Debug, Clone, Deserialize)]
struct AuthorizeParams {
    response_type: String,
    client_id: String,
    redirect_uri: String,
    scope: Option<String>,
    state: Option<String>,
    code_challenge: String,
    code_challenge_method: String,
    resource: String,
}

#[derive(Debug, Deserialize)]
struct AuthorizeForm {
    csrf_token: String,
    decision: String,
    #[serde(flatten)]
    params: AuthorizeParams,
}

#[derive(Debug)]
struct ValidatedAuthorization {
    client_name: String,
    scope: String,
}

#[derive(Template)]
#[template(path = "authorize.html")]
struct AuthorizeTemplate {
    client_name: String,
    scope: String,
    resource: String,
    csrf_token: String,
    params: AuthorizeParams,
}

#[derive(Debug, Deserialize)]
struct TokenRequest {
    grant_type: Option<String>,
    client_id: Option<String>,
    resource: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    scope: Option<String>,
}

#[derive(Debug, FromRow)]
struct CodeRow {
    client_id: String,
    user_id: String,
    redirect_uri: String,
    scope: String,
    resource: String,
    code_challenge: String,
    code_challenge_method: String,
    expires_at: i64,
}

#[derive(Debug, FromRow)]
struct RefreshRow {
    family_id: String,
    client_id: String,
    user_id: String,
    scope: String,
    resource: String,
    expires_at: i64,
    revoked_at: Option<i64>,
}

struct IssuedTokens {
    access_token: String,
    access_hash: String,
    refresh_token: String,
    refresh_hash: String,
    family_id: String,
    user_id: String,
    client_id: String,
    scope: String,
    resource: String,
    created_at: i64,
    access_expires_at: i64,
    refresh_expires_at: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: i64,
    refresh_token: String,
    scope: String,
    resource: String,
}

async fn authorization_server_metadata(State(state): State<AppState>) -> Json<Value> {
    let issuer = state.config.issuer();
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "registration_endpoint": format!("{issuer}/oauth/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": [MCP_SCOPE],
        "authorization_response_iss_parameter_supported": true,
    }))
}

async fn protected_resource_metadata(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "resource": state.config.resource_url(),
        "authorization_servers": [state.config.issuer()],
        "scopes_supported": [MCP_SCOPE],
        "bearer_methods_supported": ["header"],
    }))
}

async fn register_client(
    State(state): State<AppState>,
    Json(request): Json<RegisterRequest>,
) -> OAuthResult<Response> {
    if !state.auth_rate_limiter.check("oauth-register") {
        return Err(OAuthError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "invalid_request",
            "Too many client registrations. Try again later.",
        ));
    }
    let client_name = request.client_name.trim();
    if client_name.is_empty()
        || client_name.len() > 128
        || client_name.chars().any(char::is_control)
    {
        return Err(OAuthError::invalid_request(
            "client_name must contain 1 to 128 printable characters",
        ));
    }
    if request.redirect_uris.is_empty() || request.redirect_uris.len() > 10 {
        return Err(OAuthError::invalid_request(
            "redirect_uris must contain between 1 and 10 URIs",
        ));
    }
    let unique_uris: HashSet<_> = request.redirect_uris.iter().collect();
    if unique_uris.len() != request.redirect_uris.len()
        || request.redirect_uris.len() > 10
        || request
            .redirect_uris
            .iter()
            .any(|uri| uri.len() > 2048 || !valid_redirect_uri(uri))
    {
        return Err(OAuthError::invalid_request(
            "Each redirect URI must be unique, at most 2048 characters, use HTTPS or loopback HTTP, and have no fragment",
        ));
    }
    let scope = request.scope.as_deref().unwrap_or(MCP_SCOPE);
    if scope != MCP_SCOPE {
        return Err(OAuthError::invalid_request("Unsupported scope"));
    }
    if request
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or("none")
        != "none"
    {
        return Err(OAuthError::invalid_request(
            "Only public clients using token_endpoint_auth_method=none are supported",
        ));
    }
    if let Some(grant_types) = &request.grant_types {
        if !grant_types
            .iter()
            .any(|grant| grant == "authorization_code")
            || grant_types
                .iter()
                .any(|grant| !matches!(grant.as_str(), "authorization_code" | "refresh_token"))
        {
            return Err(OAuthError::invalid_request("Unsupported grant_types"));
        }
    }
    if let Some(response_types) = &request.response_types {
        if response_types.len() != 1 || response_types[0] != "code" {
            return Err(OAuthError::invalid_request("Unsupported response_types"));
        }
    }

    let client_id = random_token(18);
    let now = unix_now();
    sqlx::query(
        "INSERT INTO oauth_clients (client_id, client_name, redirect_uris, scope, created_at) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&client_id)
    .bind(client_name)
    .bind(serde_json::to_string(&request.redirect_uris)?)
    .bind(scope)
    .bind(now)
    .execute(&state.pool)
    .await?;

    Ok((
        StatusCode::CREATED,
        [(CACHE_CONTROL, "no-store")],
        Json(RegisterResponse {
            client_id,
            client_name: client_name.to_owned(),
            redirect_uris: request.redirect_uris,
            scope: scope.to_owned(),
            grant_types: vec!["authorization_code".to_owned(), "refresh_token".to_owned()],
            response_types: vec!["code".to_owned()],
            token_endpoint_auth_method: "none".to_owned(),
            client_id_issued_at: now,
        }),
    )
        .into_response())
}

async fn get_authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    Query(params): Query<AuthorizeParams>,
) -> OAuthResult<Response> {
    let validated = validate_authorization(&state, &params).await?;
    let Some(session) = current_session(&state, &headers).await? else {
        let next = uri
            .path_and_query()
            .map(|value| value.as_str())
            .unwrap_or("/oauth/authorize");
        return Ok(
            Redirect::to(&format!("/login?next={}", encode_query_component(next))).into_response(),
        );
    };
    let ValidatedAuthorization { client_name, scope } = validated;
    Ok((
        StatusCode::OK,
        Html(
            AuthorizeTemplate {
                client_name,
                scope,
                resource: params.resource.clone(),
                csrf_token: session.csrf_token,
                params,
            }
            .render()?,
        ),
    )
        .into_response())
}

async fn post_authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AuthorizeForm>,
) -> OAuthResult<Response> {
    validate_origin(&state, &headers)?;
    let session = require_session(&state, &headers).await?;
    verify_csrf(&session, &form.csrf_token)?;
    validate_authorization(&state, &form.params).await?;

    if form.decision == "deny" {
        return authorization_redirect(&form.params, None, Some("access_denied"));
    }
    if form.decision != "approve" {
        return Err(OAuthError::invalid_request(
            "Unknown authorization decision",
        ));
    }

    let code = random_token(32);
    let now = unix_now();
    let scope = form.params.scope.as_deref().unwrap_or(MCP_SCOPE);
    sqlx::query("DELETE FROM oauth_codes WHERE expires_at <= ?")
        .bind(now)
        .execute(&state.pool)
        .await?;
    sqlx::query(
        "INSERT INTO oauth_codes \
         (code_hash, client_id, user_id, redirect_uri, scope, resource, \
         code_challenge, code_challenge_method, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(hash_token(&code))
    .bind(&form.params.client_id)
    .bind(&session.user_id)
    .bind(&form.params.redirect_uri)
    .bind(scope)
    .bind(&form.params.resource)
    .bind(&form.params.code_challenge)
    .bind(&form.params.code_challenge_method)
    .bind(now)
    .bind(now + AUTHORIZATION_CODE_TTL_SECONDS)
    .execute(&state.pool)
    .await?;

    authorization_redirect(&form.params, Some(&code), None)
}

async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(request): Form<TokenRequest>,
) -> OAuthResult<Response> {
    validate_origin(&state, &headers)?;
    let grant_type = required(request.grant_type.as_deref(), "grant_type")?;
    let client_id = required(request.client_id.as_deref(), "client_id")?;
    let resource = required(request.resource.as_deref(), "resource")?;
    if resource != state.config.resource_url() {
        return Err(OAuthError::invalid_request("Unknown resource indicator"));
    }
    if !state
        .auth_rate_limiter
        .check(&format!("oauth-token:{client_id}"))
    {
        return Err(OAuthError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "invalid_request",
            "Too many token requests. Try again later.",
        ));
    }

    let issued = match grant_type {
        "authorization_code" => {
            redeem_authorization_code(&state, &request, client_id, resource).await?
        }
        "refresh_token" => redeem_refresh_token(&state, &request, client_id, resource).await?,
        _ => {
            return Err(OAuthError::new(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                "Supported grant types are authorization_code and refresh_token",
            ))
        }
    };
    let response = TokenResponse {
        access_token: issued.access_token,
        token_type: "Bearer",
        expires_in: ACCESS_TOKEN_TTL_SECONDS,
        refresh_token: issued.refresh_token,
        scope: issued.scope,
        resource: issued.resource,
    };
    Ok((
        StatusCode::OK,
        [(CACHE_CONTROL, "no-store"), (PRAGMA, "no-cache")],
        Json(response),
    )
        .into_response())
}

async fn validate_authorization(
    state: &AppState,
    params: &AuthorizeParams,
) -> OAuthResult<ValidatedAuthorization> {
    if params.response_type != "code" {
        return Err(OAuthError::invalid_request("response_type must be code"));
    }
    if params.code_challenge_method != "S256" || !valid_pkce_value(&params.code_challenge) {
        return Err(OAuthError::invalid_request(
            "A valid code_challenge and code_challenge_method=S256 are required",
        ));
    }
    if params.resource != state.config.resource_url() {
        return Err(OAuthError::invalid_request("Unknown resource indicator"));
    }
    if let Some(state_value) = &params.state {
        if state_value.len() > 1024 || state_value.chars().any(char::is_control) {
            return Err(OAuthError::invalid_request("Invalid state parameter"));
        }
    }
    let scope = params.scope.as_deref().unwrap_or(MCP_SCOPE);
    if scope != MCP_SCOPE {
        return Err(OAuthError::invalid_request("Unsupported scope"));
    }
    let client = sqlx::query_as::<_, OAuthClientRow>(
        "SELECT client_name, redirect_uris, scope FROM oauth_clients WHERE client_id = ?",
    )
    .bind(&params.client_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| OAuthError::invalid_client("Unknown client_id"))?;
    let redirect_uris: Vec<String> = serde_json::from_str(&client.redirect_uris)?;
    if !redirect_uris
        .iter()
        .any(|registered| registered == &params.redirect_uri)
    {
        return Err(OAuthError::invalid_request(
            "redirect_uri does not exactly match a registered URI",
        ));
    }
    if client.scope != scope {
        return Err(OAuthError::invalid_request(
            "Scope exceeds client registration",
        ));
    }
    Ok(ValidatedAuthorization {
        client_name: client.client_name,
        scope: scope.to_owned(),
    })
}

fn authorization_redirect(
    params: &AuthorizeParams,
    code: Option<&str>,
    error: Option<&str>,
) -> OAuthResult<Response> {
    let mut url = Url::parse(&params.redirect_uri)
        .map_err(|_| OAuthError::invalid_request("Invalid redirect URI"))?;
    {
        let mut query = url.query_pairs_mut();
        if let Some(code) = code {
            query.append_pair("code", code);
        }
        if let Some(error) = error {
            query.append_pair("error", error);
        }
        if let Some(state) = &params.state {
            query.append_pair("state", state);
        }
        query.append_pair("iss", params.resource.trim_end_matches("/mcp"));
    }
    Ok(Redirect::to(url.as_str()).into_response())
}

async fn redeem_authorization_code(
    state: &AppState,
    request: &TokenRequest,
    client_id: &str,
    resource: &str,
) -> OAuthResult<IssuedTokens> {
    let code = required(request.code.as_deref(), "code")?;
    let redirect_uri = required(request.redirect_uri.as_deref(), "redirect_uri")?;
    let verifier = required(request.code_verifier.as_deref(), "code_verifier")?;
    if !valid_pkce_value(verifier) {
        return Err(OAuthError::invalid_grant("Invalid code_verifier"));
    }

    let mut transaction = state.pool.begin().await?;
    let row = sqlx::query_as::<Sqlite, CodeRow>("SELECT * FROM oauth_codes WHERE code_hash = ?")
        .bind(hash_token(code))
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or_else(|| OAuthError::invalid_grant("Invalid authorization code"))?;
    let now = unix_now();
    if row.expires_at <= now
        || row.client_id != client_id
        || row.redirect_uri != redirect_uri
        || row.resource != resource
        || row.code_challenge_method != "S256"
        || !constant_time_eq(&row.code_challenge, &pkce_s256(verifier))
    {
        return Err(OAuthError::invalid_grant(
            "Authorization code validation failed",
        ));
    }
    let deleted = sqlx::query("DELETE FROM oauth_codes WHERE code_hash = ?")
        .bind(hash_token(code))
        .execute(&mut *transaction)
        .await?;
    if deleted.rows_affected() != 1 {
        return Err(OAuthError::invalid_grant(
            "Authorization code was already used",
        ));
    }
    let issued = IssuedTokens::new(
        &row.user_id,
        &row.client_id,
        &row.scope,
        &row.resource,
        uuid::Uuid::new_v4().to_string(),
    );
    issued.insert(&mut transaction).await?;
    transaction.commit().await?;
    Ok(issued)
}

async fn redeem_refresh_token(
    state: &AppState,
    request: &TokenRequest,
    client_id: &str,
    resource: &str,
) -> OAuthResult<IssuedTokens> {
    let refresh_token = required(request.refresh_token.as_deref(), "refresh_token")?;
    let mut transaction = state.pool.begin().await?;
    let row = sqlx::query_as::<Sqlite, RefreshRow>(
        "SELECT * FROM oauth_refresh_tokens WHERE token_hash = ?",
    )
    .bind(hash_token(refresh_token))
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| OAuthError::invalid_grant("Invalid refresh token"))?;
    let now = unix_now();
    if row.revoked_at.is_some() {
        sqlx::query(
            "UPDATE oauth_refresh_tokens SET revoked_at = ? \
             WHERE family_id = ? AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(&row.family_id)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        return Err(OAuthError::invalid_grant(
            "Refresh token reuse detected; the token family was revoked",
        ));
    }
    if row.expires_at <= now
        || row.client_id != client_id
        || row.resource != resource
        || request
            .scope
            .as_deref()
            .is_some_and(|scope| scope != row.scope)
    {
        return Err(OAuthError::invalid_grant("Refresh token validation failed"));
    }

    let issued = IssuedTokens::new(
        &row.user_id,
        &row.client_id,
        &row.scope,
        &row.resource,
        row.family_id.clone(),
    );
    let rotated = sqlx::query(
        "UPDATE oauth_refresh_tokens SET revoked_at = ?, replaced_by_hash = ? \
         WHERE token_hash = ? AND revoked_at IS NULL",
    )
    .bind(now)
    .bind(&issued.refresh_hash)
    .bind(hash_token(refresh_token))
    .execute(&mut *transaction)
    .await?;
    if rotated.rows_affected() != 1 {
        return Err(OAuthError::invalid_grant("Refresh token was already used"));
    }
    issued.insert(&mut transaction).await?;
    transaction.commit().await?;
    Ok(issued)
}

impl IssuedTokens {
    fn new(user_id: &str, client_id: &str, scope: &str, resource: &str, family_id: String) -> Self {
        let access_token = random_token(32);
        let refresh_token = random_token(32);
        let now = unix_now();
        Self {
            access_hash: hash_token(&access_token),
            refresh_hash: hash_token(&refresh_token),
            access_token,
            refresh_token,
            family_id,
            user_id: user_id.to_owned(),
            client_id: client_id.to_owned(),
            scope: scope.to_owned(),
            resource: resource.to_owned(),
            created_at: now,
            access_expires_at: now + ACCESS_TOKEN_TTL_SECONDS,
            refresh_expires_at: now + REFRESH_TOKEN_TTL_SECONDS,
        }
    }

    async fn insert(&self, transaction: &mut Transaction<'_, Sqlite>) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO oauth_access_tokens \
             (token_hash, client_id, user_id, scope, resource, created_at, expires_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&self.access_hash)
        .bind(&self.client_id)
        .bind(&self.user_id)
        .bind(&self.scope)
        .bind(&self.resource)
        .bind(self.created_at)
        .bind(self.access_expires_at)
        .execute(&mut **transaction)
        .await?;
        sqlx::query(
            "INSERT INTO oauth_refresh_tokens \
             (token_hash, family_id, client_id, user_id, scope, resource, created_at, expires_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&self.refresh_hash)
        .bind(&self.family_id)
        .bind(&self.client_id)
        .bind(&self.user_id)
        .bind(&self.scope)
        .bind(&self.resource)
        .bind(self.created_at)
        .bind(self.refresh_expires_at)
        .execute(&mut **transaction)
        .await?;
        Ok(())
    }
}

fn required<'a>(value: Option<&'a str>, name: &str) -> OAuthResult<&'a str> {
    value
        .filter(|value| !value.is_empty())
        .ok_or_else(|| OAuthError::invalid_request(format!("Missing required parameter: {name}")))
}

fn valid_redirect_uri(value: &str) -> bool {
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    if url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.host_str().is_none()
    {
        return false;
    }
    let loopback_http =
        url.scheme() == "http" && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "::1"));
    url.scheme() == "https" || loopback_http
}

fn encode_query_component(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uri_requires_https_or_loopback() {
        assert!(valid_redirect_uri("https://client.example/callback"));
        assert!(valid_redirect_uri("http://127.0.0.1:49152/callback"));
        assert!(!valid_redirect_uri("http://client.example/callback"));
        assert!(!valid_redirect_uri(
            "https://client.example/callback#fragment"
        ));
    }
}
