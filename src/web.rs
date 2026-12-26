use askama::Template;
use axum::{
    extract::{Form, Path, Query, State},
    http::{
        header::{CACHE_CONTROL, LOCATION},
        HeaderMap, HeaderValue, StatusCode,
    },
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Router,
};
use serde::Deserialize;
use sqlx::FromRow;

use crate::{
    bear::{consume_launch, preview_launch, BearAction, BearParams},
    error::{AppError, AppResult},
    security::{
        hash_password, normalize_email, unix_now, valid_launch_id, validate_bear_token,
        validate_password, verify_password,
    },
    session::{
        append_cookie, clear_session_cookie, create_session, current_session, delete_session,
        require_session, safe_next, validate_origin, verify_csrf, Session,
    },
    AppState,
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/register", get(get_register).post(post_register))
        .route("/login", get(get_login).post(post_login))
        .route("/logout", post(post_logout))
        .route("/account", get(get_account))
        .route("/account/bear-token", post(post_bear_token))
        .route("/account/bear-token/delete", post(post_delete_bear_token))
        .route("/bear/launch/{id}", get(get_launch).post(post_launch))
}

#[derive(Debug, Deserialize)]
pub struct NextQuery {
    next: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RegisterForm {
    email: String,
    password: String,
    next: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LoginForm {
    email: String,
    password: String,
    next: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BearTokenForm {
    csrf_token: String,
    api_token: String,
}

#[derive(Debug, Deserialize)]
struct CsrfForm {
    csrf_token: String,
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    next: String,
    email: String,
    error: Option<String>,
}

#[derive(Template)]
#[template(path = "register.html")]
struct RegisterTemplate {
    next: String,
    email: String,
    error: Option<String>,
}

#[derive(Template)]
#[template(path = "account.html")]
struct AccountTemplate {
    email: String,
    csrf_token: String,
    has_bear_token: bool,
    mcp_url: String,
    status: Option<String>,
    error: Option<String>,
}

#[derive(Template)]
#[template(path = "message.html")]
struct MessageTemplate {
    title: String,
    message: String,
}

#[derive(Template)]
#[template(path = "launch.html")]
struct LaunchTemplate {
    action_title: String,
    details: String,
    launch_path: String,
    csrf_token: String,
    destructive: bool,
}

#[derive(FromRow)]
struct UserRow {
    id: String,
    password_hash: String,
}

async fn get_register(
    State(state): State<AppState>,
    Query(query): Query<NextQuery>,
) -> AppResult<Response> {
    let _ = state;
    render_register(StatusCode::OK, safe_next(query.next.as_deref()), "", None)
}

async fn post_register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<RegisterForm>,
) -> AppResult<Response> {
    validate_origin(&state, &headers)?;
    let next = safe_next(form.next.as_deref()).to_owned();
    let email = match normalize_email(&form.email) {
        Ok(email) => email,
        Err(error) => {
            return render_register(
                StatusCode::BAD_REQUEST,
                &next,
                &form.email,
                Some(error.message),
            )
        }
    };
    if let Err(error) = validate_password(&form.password) {
        return render_register(StatusCode::BAD_REQUEST, &next, &email, Some(error.message));
    }
    if !state.auth_rate_limiter.check(&format!("register:{email}")) {
        return render_register(
            StatusCode::TOO_MANY_REQUESTS,
            &next,
            &email,
            Some("Too many registration attempts. Wait a few minutes and try again.".to_owned()),
        );
    }

    let password_hash = hash_password(&form.password)?;
    let user_id = uuid::Uuid::new_v4().to_string();
    let now = unix_now();
    let insert = sqlx::query(
        "INSERT INTO users (id, email, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&user_id)
    .bind(&email)
    .bind(password_hash)
    .bind(now)
    .bind(now)
    .execute(&state.pool)
    .await;
    if let Err(error) = insert {
        if matches!(&error, sqlx::Error::Database(database) if database.is_unique_violation()) {
            return render_register(
                StatusCode::CONFLICT,
                &next,
                &email,
                Some(
                    "An account with that email address already exists. Sign in instead."
                        .to_owned(),
                ),
            );
        }
        return Err(AppError::internal(error));
    }

    let cookie = create_session(&state, &user_id).await?;
    let mut response = Redirect::to(&next).into_response();
    append_cookie(response.headers_mut(), cookie)?;
    Ok(response)
}

async fn get_login(Query(query): Query<NextQuery>) -> AppResult<Response> {
    render_login(StatusCode::OK, safe_next(query.next.as_deref()), "", None)
}

async fn post_login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> AppResult<Response> {
    validate_origin(&state, &headers)?;
    let next = safe_next(form.next.as_deref()).to_owned();
    let email = match normalize_email(&form.email) {
        Ok(email) => email,
        Err(_) => {
            return render_login(
                StatusCode::UNAUTHORIZED,
                &next,
                &form.email,
                Some("Email or password is incorrect.".to_owned()),
            )
        }
    };
    if !state.auth_rate_limiter.check(&format!("login:{email}")) {
        return render_login(
            StatusCode::TOO_MANY_REQUESTS,
            &next,
            &email,
            Some("Too many sign-in attempts. Wait a few minutes and try again.".to_owned()),
        );
    }

    let user = sqlx::query_as::<_, UserRow>("SELECT id, password_hash FROM users WHERE email = ?")
        .bind(&email)
        .fetch_optional(&state.pool)
        .await?;
    let password_hash = user
        .as_ref()
        .map(|user| user.password_hash.as_str())
        .unwrap_or(&state.dummy_password_hash);
    let password_valid = verify_password(&form.password, password_hash)?;
    let Some(user) = user.filter(|_| password_valid) else {
        return render_login(
            StatusCode::UNAUTHORIZED,
            &next,
            &email,
            Some("Email or password is incorrect.".to_owned()),
        );
    };

    let cookie = create_session(&state, &user.id).await?;
    let mut response = Redirect::to(&next).into_response();
    append_cookie(response.headers_mut(), cookie)?;
    Ok(response)
}

async fn post_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> AppResult<Response> {
    validate_origin(&state, &headers)?;
    let session = require_session(&state, &headers).await?;
    verify_csrf(&session, &form.csrf_token)?;
    delete_session(&state, &headers).await?;
    let mut response = Redirect::to("/login").into_response();
    append_cookie(response.headers_mut(), clear_session_cookie(&state))?;
    Ok(response)
}

async fn get_account(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Response> {
    let Some(session) = current_session(&state, &headers).await? else {
        return Ok(Redirect::to("/login?next=/account").into_response());
    };
    render_account(&state, &session, StatusCode::OK, None, None).await
}

async fn post_bear_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<BearTokenForm>,
) -> AppResult<Response> {
    validate_origin(&state, &headers)?;
    let session = require_session(&state, &headers).await?;
    verify_csrf(&session, &form.csrf_token)?;
    let token = match validate_bear_token(&form.api_token) {
        Ok(token) => token,
        Err(error) => {
            return render_account(
                &state,
                &session,
                StatusCode::BAD_REQUEST,
                None,
                Some(error.message),
            )
            .await
        }
    };
    let ciphertext = state.crypto.encrypt(token)?;
    let now = unix_now();
    sqlx::query(
        "INSERT INTO bear_credentials (user_id, ciphertext, created_at, updated_at) \
         VALUES (?, ?, ?, ?) \
         ON CONFLICT(user_id) DO UPDATE SET \
         ciphertext = excluded.ciphertext, updated_at = excluded.updated_at",
    )
    .bind(&session.user_id)
    .bind(ciphertext)
    .bind(now)
    .bind(now)
    .execute(&state.pool)
    .await?;
    render_account(
        &state,
        &session,
        StatusCode::OK,
        Some(
            "Bear API token saved. It will only be used when you open a Bear launch link."
                .to_owned(),
        ),
        None,
    )
    .await
}

async fn post_delete_bear_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> AppResult<Response> {
    validate_origin(&state, &headers)?;
    let session = require_session(&state, &headers).await?;
    verify_csrf(&session, &form.csrf_token)?;
    let mut transaction = state.pool.begin().await?;
    sqlx::query("DELETE FROM bear_credentials WHERE user_id = ?")
        .bind(&session.user_id)
        .execute(&mut *transaction)
        .await?;
    sqlx::query("DELETE FROM launch_grants WHERE user_id = ?")
        .bind(&session.user_id)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    render_account(
        &state,
        &session,
        StatusCode::OK,
        Some("Bear API token and unused launch links removed.".to_owned()),
        None,
    )
    .await
}

async fn get_launch(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult<Response> {
    if !valid_launch_id(&id) {
        return render_message(
            StatusCode::BAD_REQUEST,
            "Bear launch unavailable",
            "Invalid launch link.",
        );
    }
    let launch_path = format!("/bear/launch/{id}");
    let Some(session) = current_session(&state, &headers).await? else {
        return Ok(Redirect::to(&format!(
            "/login?next={}",
            encode_query_component(&launch_path)
        ))
        .into_response());
    };
    match preview_launch(&state, &id, &session.user_id).await {
        Ok(preview) => {
            let destructive = matches!(preview.action, BearAction::Trash | BearAction::Archive)
                || (preview.action == BearAction::AddText
                    && matches!(
                        preview.params.mode.as_deref(),
                        Some("replace" | "replace_all")
                    ));
            render(
                StatusCode::OK,
                LaunchTemplate {
                    action_title: action_title(preview.action).to_owned(),
                    details: launch_details(preview.action, &preview.params),
                    launch_path,
                    csrf_token: session.csrf_token,
                    destructive,
                },
            )
        }
        Err(error) => {
            let status = error.status;
            render_message(status, "Bear launch unavailable", &error.message)
        }
    }
}

async fn post_launch(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<CsrfForm>,
) -> AppResult<Response> {
    validate_origin(&state, &headers)?;
    if !valid_launch_id(&id) {
        return Err(AppError::bad_request("Invalid launch link."));
    }
    let session = require_session(&state, &headers).await?;
    verify_csrf(&session, &form.csrf_token)?;
    match consume_launch(&state, &id, &session.user_id).await {
        Ok(url) => launch_redirect(&url),
        Err(error) => {
            let status = error.status;
            render_message(status, "Bear launch unavailable", &error.message)
        }
    }
}

fn launch_redirect(url: &str) -> AppResult<Response> {
    let mut response = StatusCode::FOUND.into_response();
    response.headers_mut().insert(
        LOCATION,
        HeaderValue::from_str(url)
            .map_err(|_| AppError::internal("Failed to construct Bear launch redirect"))?,
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

fn action_title(action: BearAction) -> &'static str {
    match action {
        BearAction::OpenNote => "Open note",
        BearAction::CreateNote => "Create note",
        BearAction::AddText => "Add or replace note text",
        BearAction::Search => "Search notes",
        BearAction::OpenTag => "Open tag",
        BearAction::Tags => "Show tags",
        BearAction::Today => "Show Today notes",
        BearAction::Todo => "Show Todo notes",
        BearAction::Untagged => "Show untagged notes",
        BearAction::Trash => "Move note to trash",
        BearAction::Archive => "Archive note",
    }
}

fn launch_details(action: BearAction, params: &BearParams) -> String {
    let mut lines = Vec::new();
    match action {
        BearAction::OpenNote => push_selector(&mut lines, params),
        BearAction::CreateNote => {
            push_detail(&mut lines, "Title", params.title.as_deref());
            push_detail(&mut lines, "Text", params.text.as_deref());
            push_detail(&mut lines, "Tags", params.tags.as_deref());
        }
        BearAction::AddText => {
            push_selector(&mut lines, params);
            push_detail(
                &mut lines,
                "Mode",
                Some(params.mode.as_deref().unwrap_or("append")),
            );
            push_detail(&mut lines, "Text", params.text.as_deref());
            push_detail(&mut lines, "Tags", params.tags.as_deref());
            if params.new_line.unwrap_or(false) {
                lines.push("Start appended text on a new line: yes".to_owned());
            }
        }
        BearAction::Search => {
            push_detail(&mut lines, "Search term", params.term.as_deref());
            push_detail(&mut lines, "Tag", params.tag.as_deref());
        }
        BearAction::OpenTag => push_detail(&mut lines, "Tag", params.name.as_deref()),
        BearAction::Tags => lines.push("No additional parameters.".to_owned()),
        BearAction::Today | BearAction::Todo | BearAction::Untagged => {
            push_detail(&mut lines, "Search", params.search.as_deref());
        }
        BearAction::Trash | BearAction::Archive => {
            push_detail(&mut lines, "Note id", params.id.as_deref());
            push_detail(&mut lines, "Search", params.search.as_deref());
        }
    }
    if lines.is_empty() {
        lines.push("No additional parameters.".to_owned());
    }
    lines.join("\n")
}

fn push_selector(lines: &mut Vec<String>, params: &BearParams) {
    push_detail(lines, "Note id", params.id.as_deref());
    push_detail(lines, "Note title", params.title.as_deref());
    push_detail(lines, "Header", params.header.as_deref());
}

fn push_detail(lines: &mut Vec<String>, label: &str, value: Option<&str>) {
    if let Some(value) = value {
        lines.push(format!("{label}: {value}"));
    }
}

fn encode_query_component(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

async fn render_account(
    state: &AppState,
    session: &Session,
    status_code: StatusCode,
    status: Option<String>,
    error: Option<String>,
) -> AppResult<Response> {
    let has_bear_token = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM bear_credentials WHERE user_id = ?)",
    )
    .bind(&session.user_id)
    .fetch_one(&state.pool)
    .await?;
    render(
        status_code,
        AccountTemplate {
            email: session.email.clone(),
            csrf_token: session.csrf_token.clone(),
            has_bear_token,
            mcp_url: state.config.resource_url(),
            status,
            error,
        },
    )
}

fn render_register(
    status: StatusCode,
    next: &str,
    email: &str,
    error: Option<String>,
) -> AppResult<Response> {
    render(
        status,
        RegisterTemplate {
            next: next.to_owned(),
            email: email.to_owned(),
            error,
        },
    )
}

fn render_login(
    status: StatusCode,
    next: &str,
    email: &str,
    error: Option<String>,
) -> AppResult<Response> {
    render(
        status,
        LoginTemplate {
            next: next.to_owned(),
            email: email.to_owned(),
            error,
        },
    )
}

fn render_message(status: StatusCode, title: &str, message: &str) -> AppResult<Response> {
    render(
        status,
        MessageTemplate {
            title: title.to_owned(),
            message: message.to_owned(),
        },
    )
}

fn render(status: StatusCode, template: impl Template) -> AppResult<Response> {
    Ok((status, Html(template.render()?)).into_response())
}
