use axum::http::{
    header::{COOKIE, ORIGIN, SET_COOKIE},
    HeaderMap, HeaderValue,
};
use sqlx::FromRow;
use url::Url;

use crate::{
    error::{AppError, AppResult},
    security::{constant_time_eq, hash_token, random_token, unix_now, valid_launch_id},
    AppState,
};

pub const SESSION_COOKIE: &str = "bearnotes_session";
pub const SESSION_TTL_SECONDS: i64 = 7 * 24 * 60 * 60;

#[derive(Debug, Clone, FromRow)]
pub struct Session {
    pub user_id: String,
    pub email: String,
    pub csrf_token: String,
    pub expires_at: i64,
}

pub async fn current_session(state: &AppState, headers: &HeaderMap) -> AppResult<Option<Session>> {
    let Some(token) = cookie_value(headers, SESSION_COOKIE) else {
        return Ok(None);
    };
    let session = sqlx::query_as::<_, Session>(
        "SELECT s.user_id, u.email, s.csrf_token, s.expires_at \
         FROM sessions s JOIN users u ON u.id = s.user_id \
         WHERE s.token_hash = ? AND s.expires_at > ?",
    )
    .bind(hash_token(&token))
    .bind(unix_now())
    .fetch_optional(&state.pool)
    .await?;
    Ok(session)
}

pub async fn require_session(state: &AppState, headers: &HeaderMap) -> AppResult<Session> {
    current_session(state, headers)
        .await?
        .ok_or_else(|| AppError::unauthorized("Sign in to continue."))
}

pub async fn create_session(state: &AppState, user_id: &str) -> AppResult<String> {
    let token = random_token(32);
    let csrf_token = random_token(32);
    let now = unix_now();
    sqlx::query("DELETE FROM sessions WHERE expires_at <= ?")
        .bind(now)
        .execute(&state.pool)
        .await?;
    sqlx::query(
        "INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(hash_token(&token))
    .bind(user_id)
    .bind(csrf_token)
    .bind(now)
    .bind(now + SESSION_TTL_SECONDS)
    .execute(&state.pool)
    .await?;
    Ok(session_cookie(state, &token, SESSION_TTL_SECONDS))
}

pub async fn delete_session(state: &AppState, headers: &HeaderMap) -> AppResult<()> {
    if let Some(token) = cookie_value(headers, SESSION_COOKIE) {
        sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
            .bind(hash_token(&token))
            .execute(&state.pool)
            .await?;
    }
    Ok(())
}

pub fn clear_session_cookie(state: &AppState) -> String {
    session_cookie(state, "", 0)
}

pub fn append_cookie(headers: &mut HeaderMap, cookie: String) -> AppResult<()> {
    let value = HeaderValue::from_str(&cookie)
        .map_err(|_| AppError::internal("Failed to construct session cookie"))?;
    headers.append(SET_COOKIE, value);
    Ok(())
}

pub fn verify_csrf(session: &Session, supplied: &str) -> AppResult<()> {
    if supplied.is_empty() || !constant_time_eq(&session.csrf_token, supplied) {
        return Err(AppError::forbidden(
            "Your session token is invalid. Reload the page and try again.",
        ));
    }
    Ok(())
}

pub fn validate_origin(state: &AppState, headers: &HeaderMap) -> AppResult<()> {
    if headers.get_all(ORIGIN).iter().count() > 1 {
        return Err(AppError::bad_request(
            "Multiple Origin headers are not allowed.",
        ));
    }
    let Some(origin) = headers.get(ORIGIN) else {
        return Ok(());
    };
    let origin = origin
        .to_str()
        .map_err(|_| AppError::bad_request("Invalid Origin header."))?;
    let parsed = Url::parse(origin).map_err(|_| AppError::bad_request("Invalid Origin header."))?;
    if parsed.origin().ascii_serialization() != state.config.origin() {
        return Err(AppError::forbidden("Cross-origin request rejected."));
    }
    Ok(())
}

pub fn safe_next(value: Option<&str>) -> &str {
    match value {
        Some(value)
            if (value.starts_with("/oauth/authorize?")
                || value == "/account"
                || value
                    .strip_prefix("/bear/launch/")
                    .is_some_and(valid_launch_id))
                && !value.starts_with("//")
                && !value.contains(['\\', '\r', '\n']) =>
        {
            value
        }
        _ => "/account",
    }
}

fn session_cookie(state: &AppState, token: &str, max_age: i64) -> String {
    let secure = if state.config.secure_cookies {
        "; Secure"
    } else {
        ""
    };
    format!("{SESSION_COOKIE}={token}; Path=/; HttpOnly{secure}; SameSite=Lax; Max-Age={max_age}")
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_path_cannot_redirect_off_site() {
        assert_eq!(safe_next(Some("//evil.example")), "/account");
        assert_eq!(safe_next(Some("/\\evil.example")), "/account");
        assert_eq!(safe_next(Some("/account")), "/account");
        assert_eq!(
            safe_next(Some("/oauth/authorize?client_id=abc")),
            "/oauth/authorize?client_id=abc"
        );
        let launch = format!("/bear/launch/{}", "a".repeat(43));
        assert_eq!(safe_next(Some(&launch)), launch);
        assert_eq!(safe_next(Some("/bear/launch/short")), "/account");
    }
}
