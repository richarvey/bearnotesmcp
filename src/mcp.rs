use std::convert::Infallible;

use axum::{
    body::Bytes,
    extract::State,
    http::{
        header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HOST},
        HeaderMap, HeaderValue, StatusCode,
    },
    response::{sse::Event, IntoResponse, Response, Sse},
    routing::post,
    Json, Router,
};
use futures_util::stream;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use sqlx::FromRow;
use url::Url;

use crate::{
    bear::{create_launch, BearAction, BearParams, Launch},
    error::{AppError, AppResult},
    security::{hash_token, unix_now, MCP_SCOPE},
    session::validate_origin,
    AppState,
};

pub const SUPPORTED_PROTOCOL_VERSION: &str = "2025-06-18";
const PREVIOUS_PROTOCOL_VERSION: &str = "2025-03-26";

pub fn routes() -> Router<AppState> {
    Router::new().route("/mcp", post(post_mcp).get(get_mcp).delete(delete_mcp))
}

#[derive(Debug, FromRow)]
struct AccessTokenRow {
    user_id: String,
    scope: String,
}

struct AuthenticatedUser {
    user_id: String,
}

#[derive(Debug, Deserialize)]
struct ToolCallParams {
    name: String,
    arguments: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyParams {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NoteSelectorParams {
    id: Option<String>,
    title: Option<String>,
    header: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateNoteParams {
    title: Option<String>,
    text: String,
    tags: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AddTextParams {
    id: Option<String>,
    title: Option<String>,
    header: Option<String>,
    text: String,
    tags: Option<String>,
    mode: Option<String>,
    new_line: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchParams {
    term: Option<String>,
    tag: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenTagParams {
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListParams {
    search: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DestructiveParams {
    id: Option<String>,
    search: Option<String>,
}

enum CallError {
    InvalidParams(String),
    Execution(AppError),
}

async fn post_mcp(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> AppResult<Response> {
    validate_transport(&state, &headers, true)?;
    let user = match authenticate(&state, &headers).await? {
        Ok(user) => user,
        Err(response) => return Ok(response),
    };
    if headers.contains_key("mcp-session-id") {
        return Ok(json_rpc_http_error(
            StatusCode::BAD_REQUEST,
            Value::Null,
            -32600,
            "This server does not use MCP session identifiers",
        ));
    }
    if let Some(version) = headers.get("mcp-protocol-version") {
        let Ok(version) = version.to_str() else {
            return Ok(json_rpc_http_error(
                StatusCode::BAD_REQUEST,
                Value::Null,
                -32600,
                "Invalid MCP-Protocol-Version header",
            ));
        };
        if !supported_protocol_version(version) {
            return Ok(json_rpc_http_error(
                StatusCode::BAD_REQUEST,
                Value::Null,
                -32600,
                "Unsupported MCP protocol version",
            ));
        }
    }

    let message: Value = match serde_json::from_slice(&body) {
        Ok(message) => message,
        Err(_) => {
            return Ok(json_rpc_http_error(
                StatusCode::BAD_REQUEST,
                Value::Null,
                -32700,
                "Parse error: body must be one JSON-RPC message",
            ))
        }
    };
    let Some(object) = message.as_object() else {
        return Ok(json_rpc_http_error(
            StatusCode::BAD_REQUEST,
            Value::Null,
            -32600,
            "A single JSON-RPC object is required",
        ));
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Ok(json_rpc_http_error(
            StatusCode::BAD_REQUEST,
            Value::Null,
            -32600,
            "jsonrpc must be 2.0",
        ));
    }

    let id = object.get("id").cloned();
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        if id.is_some() && (object.contains_key("result") || object.contains_key("error")) {
            return Ok(StatusCode::ACCEPTED.into_response());
        }
        return Ok(json_rpc_http_error(
            StatusCode::BAD_REQUEST,
            Value::Null,
            -32600,
            "method is required",
        ));
    };
    let Some(id) = id else {
        if method.starts_with("notifications/") {
            return Ok(StatusCode::ACCEPTED.into_response());
        }
        return Ok(json_rpc_http_error(
            StatusCode::BAD_REQUEST,
            Value::Null,
            -32600,
            "Notifications must use a notifications/ method",
        ));
    };
    if id.is_null() || !(id.is_string() || id.is_number()) {
        return Ok(json_rpc_http_error(
            StatusCode::BAD_REQUEST,
            Value::Null,
            -32600,
            "A request id must be a string or number",
        ));
    }
    if method == "tools/call"
        && !state
            .mcp_rate_limiter
            .check(&format!("tools:{}", user.user_id))
    {
        return Ok(json_rpc_http_error(
            StatusCode::TOO_MANY_REQUESTS,
            id,
            -32000,
            "Tool rate limit exceeded; try again later",
        ));
    }

    let params = object.get("params").cloned().unwrap_or_else(|| json!({}));
    let response = match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(SUPPORTED_PROTOCOL_VERSION);
            let version = if supported_protocol_version(requested) {
                requested
            } else {
                SUPPORTED_PROTOCOL_VERSION
            };
            json_rpc_result(
                id,
                json!({
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": false}},
                    "serverInfo": {
                        "name": "bearnotesmcp",
                        "title": "Bear Notes MCP",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": "Bear tools return short-lived, single-use launch URLs. The account owner must open each URL in their browser, review the action, and confirm it on the device running Bear. Other tenants cannot redeem the link. Note content and action results are not returned to the agent."
                }),
            )
        }
        "ping" => json_rpc_result(id, json!({})),
        "tools/list" => {
            if params.get("cursor").is_some_and(|value| !value.is_null()) {
                json_rpc_error(id, -32602, "Pagination cursors are not supported")
            } else {
                json_rpc_result(id, json!({"tools": tool_definitions()}))
            }
        }
        "tools/call" => match call_tool(&state, &user.user_id, params).await {
            Ok(result) => json_rpc_result(id, result),
            Err(CallError::InvalidParams(message)) => json_rpc_error(id, -32602, &message),
            Err(CallError::Execution(error)) => json_rpc_result(id, tool_error(&error.message)),
        },
        _ => json_rpc_error(id, -32601, "Method not found"),
    };
    Ok(sse_response(response))
}

async fn get_mcp(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Response> {
    validate_transport(&state, &headers, false)?;
    if let Err(response) = authenticate(&state, &headers).await? {
        return Ok(response);
    }
    Ok((
        StatusCode::METHOD_NOT_ALLOWED,
        [(axum::http::header::ALLOW, "POST")],
        "This server does not offer a standalone SSE stream; use POST /mcp",
    )
        .into_response())
}

async fn delete_mcp(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Response> {
    validate_transport(&state, &headers, false)?;
    if let Err(response) = authenticate(&state, &headers).await? {
        return Ok(response);
    }
    Ok((
        StatusCode::METHOD_NOT_ALLOWED,
        [(axum::http::header::ALLOW, "POST")],
        "This stateless server does not have MCP sessions to delete",
    )
        .into_response())
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    if headers.get_all(AUTHORIZATION).iter().count() != 1 {
        return None;
    }
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() || token.contains(' ') {
        return None;
    }
    Some(token)
}

async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
) -> AppResult<Result<AuthenticatedUser, Response>> {
    let Some(token) = bearer_token(headers) else {
        return Ok(Err(unauthorized(
            state,
            "A bearer access token is required",
        )));
    };
    let row = sqlx::query_as::<_, AccessTokenRow>(
        "SELECT user_id, scope FROM oauth_access_tokens \
         WHERE token_hash = ? AND resource = ? AND expires_at > ?",
    )
    .bind(hash_token(token))
    .bind(state.config.resource_url())
    .bind(unix_now())
    .fetch_optional(&state.pool)
    .await?;
    let Some(row) = row else {
        return Ok(Err(unauthorized(
            state,
            "The access token is invalid or expired",
        )));
    };
    if !row.scope.split(' ').any(|scope| scope == MCP_SCOPE) {
        return Ok(Err(
            (StatusCode::FORBIDDEN, "Insufficient OAuth scope").into_response()
        ));
    }
    Ok(Ok(AuthenticatedUser {
        user_id: row.user_id,
    }))
}

fn unauthorized(state: &AppState, description: &str) -> Response {
    let challenge = format!(
        "Bearer resource_metadata=\"{}\", error=\"invalid_token\", error_description=\"{}\"",
        state.config.protected_resource_metadata_url(),
        description
    );
    let mut response = (StatusCode::UNAUTHORIZED, description.to_owned()).into_response();
    if let Ok(value) = HeaderValue::from_str(&challenge) {
        response
            .headers_mut()
            .insert(axum::http::header::WWW_AUTHENTICATE, value);
    }
    response
}

fn validate_transport(state: &AppState, headers: &HeaderMap, post: bool) -> AppResult<()> {
    validate_origin(state, headers)?;
    if headers.get_all(HOST).iter().count() != 1 {
        return Err(AppError::bad_request("Exactly one Host header is required"));
    }
    let host = headers
        .get(HOST)
        .expect("one Host header was checked")
        .to_str()
        .map_err(|_| AppError::bad_request("Invalid Host header"))?;
    if !valid_host(state, host) {
        return Err(AppError::forbidden("Host header rejected"));
    }
    if post {
        let accept = headers
            .get_all(ACCEPT)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect::<Vec<_>>()
            .join(",");
        if !has_media_type(&accept, "application/json")
            || !has_media_type(&accept, "text/event-stream")
        {
            return Err(AppError::bad_request(
                "Accept must include application/json and text/event-stream",
            ));
        }
        let content_type = headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        if !media_type(content_type).eq_ignore_ascii_case("application/json") {
            return Err(AppError::bad_request(
                "Content-Type must be application/json",
            ));
        }
    }
    Ok(())
}

fn has_media_type(header: &str, expected: &str) -> bool {
    header
        .split(',')
        .any(|value| media_type(value).eq_ignore_ascii_case(expected))
}

fn media_type(value: &str) -> &str {
    value.split(';').next().unwrap_or("").trim()
}

fn valid_host(state: &AppState, host: &str) -> bool {
    let expected = &state.config.external_url;
    let Ok(actual) = Url::parse(&format!("{}://{}", expected.scheme(), host)) else {
        return false;
    };
    if !actual.username().is_empty()
        || actual.password().is_some()
        || actual.host_str().is_none()
        || actual.path() != "/"
        || actual.query().is_some()
        || actual.fragment().is_some()
    {
        return false;
    }
    if actual.port_or_known_default() != expected.port_or_known_default() {
        return false;
    }
    let expected_loopback = expected.scheme() == "http"
        && matches!(expected.host_str(), Some("localhost" | "127.0.0.1" | "::1"));
    if expected_loopback {
        actual.scheme() == "http"
            && matches!(actual.host_str(), Some("localhost" | "127.0.0.1" | "::1"))
    } else {
        actual.host_str() == expected.host_str()
    }
}

async fn call_tool(state: &AppState, user_id: &str, params: Value) -> Result<Value, CallError> {
    let call: ToolCallParams = serde_json::from_value(params)
        .map_err(|error| CallError::InvalidParams(format!("Invalid tools/call params: {error}")))?;
    let arguments = call.arguments.unwrap_or_else(|| json!({}));
    let (action, bear_params) = match call.name.as_str() {
        "bear_open_note" => {
            let params: NoteSelectorParams = parse_arguments(arguments)?;
            (
                BearAction::OpenNote,
                BearParams {
                    id: params.id,
                    title: params.title,
                    header: params.header,
                    ..BearParams::default()
                },
            )
        }
        "bear_create_note" => {
            let params: CreateNoteParams = parse_arguments(arguments)?;
            (
                BearAction::CreateNote,
                BearParams {
                    title: params.title,
                    text: Some(params.text),
                    tags: params.tags,
                    ..BearParams::default()
                },
            )
        }
        "bear_add_text" => {
            let params: AddTextParams = parse_arguments(arguments)?;
            (
                BearAction::AddText,
                BearParams {
                    id: params.id,
                    title: params.title,
                    header: params.header,
                    text: Some(params.text),
                    tags: params.tags,
                    mode: params.mode,
                    new_line: params.new_line,
                    ..BearParams::default()
                },
            )
        }
        "bear_search" => {
            let params: SearchParams = parse_arguments(arguments)?;
            (
                BearAction::Search,
                BearParams {
                    term: params.term,
                    tag: params.tag,
                    ..BearParams::default()
                },
            )
        }
        "bear_open_tag" => {
            let params: OpenTagParams = parse_arguments(arguments)?;
            (
                BearAction::OpenTag,
                BearParams {
                    name: Some(params.name),
                    ..BearParams::default()
                },
            )
        }
        "bear_list_tags" => {
            let _: EmptyParams = parse_arguments(arguments)?;
            (BearAction::Tags, BearParams::default())
        }
        "bear_today" => {
            let params: ListParams = parse_arguments(arguments)?;
            (
                BearAction::Today,
                BearParams {
                    search: params.search,
                    ..BearParams::default()
                },
            )
        }
        "bear_todo" => {
            let params: ListParams = parse_arguments(arguments)?;
            (
                BearAction::Todo,
                BearParams {
                    search: params.search,
                    ..BearParams::default()
                },
            )
        }
        "bear_untagged" => {
            let params: ListParams = parse_arguments(arguments)?;
            (
                BearAction::Untagged,
                BearParams {
                    search: params.search,
                    ..BearParams::default()
                },
            )
        }
        "bear_trash" => {
            let params: DestructiveParams = parse_arguments(arguments)?;
            (
                BearAction::Trash,
                BearParams {
                    id: params.id,
                    search: params.search,
                    ..BearParams::default()
                },
            )
        }
        "bear_archive" => {
            let params: DestructiveParams = parse_arguments(arguments)?;
            (
                BearAction::Archive,
                BearParams {
                    id: params.id,
                    search: params.search,
                    ..BearParams::default()
                },
            )
        }
        _ => {
            return Err(CallError::InvalidParams(format!(
                "Unknown tool: {}",
                call.name
            )))
        }
    };
    validate_params(&bear_params).map_err(CallError::InvalidParams)?;
    let launch = create_launch(state, user_id, action, bear_params)
        .await
        .map_err(|error| {
            if error.status == StatusCode::BAD_REQUEST {
                CallError::InvalidParams(error.message)
            } else {
                CallError::Execution(error)
            }
        })?;
    Ok(tool_success(action, launch))
}

fn parse_arguments<T: DeserializeOwned>(value: Value) -> Result<T, CallError> {
    serde_json::from_value(value)
        .map_err(|error| CallError::InvalidParams(format!("Invalid tool arguments: {error}")))
}

fn validate_params(params: &BearParams) -> Result<(), String> {
    validate_optional(&params.id, 256, false, "id")?;
    validate_optional(&params.title, 500, false, "title")?;
    validate_optional(&params.header, 1000, false, "header")?;
    validate_optional(&params.text, 12_000, true, "text")?;
    validate_optional(&params.tags, 2000, false, "tags")?;
    validate_optional(&params.term, 500, false, "term")?;
    validate_optional(&params.tag, 500, false, "tag")?;
    validate_optional(&params.name, 500, false, "name")?;
    validate_optional(&params.mode, 20, false, "mode")?;
    validate_optional(&params.search, 500, false, "search")?;
    Ok(())
}

fn validate_optional(
    value: &Option<String>,
    maximum: usize,
    multiline: bool,
    name: &str,
) -> Result<(), String> {
    if let Some(value) = value {
        if value.len() > maximum {
            return Err(format!("{name} exceeds its {maximum}-byte limit"));
        }
        if value.chars().any(|character| {
            character.is_control() && !(multiline && matches!(character, '\n' | '\r' | '\t'))
        }) {
            return Err(format!("{name} contains unsupported control characters"));
        }
    }
    Ok(())
}

fn tool_success(action: BearAction, launch: Launch) -> Value {
    let structured = json!({
        "action": action.as_str(),
        "launch_url": launch.url,
        "expires_in": launch.expires_in,
        "instructions": action.instructions(),
    });
    json!({
        "content": [{
            "type": "text",
            "text": serde_json::to_string(&structured).unwrap_or_else(|_| "Bear launch created".to_owned())
        }],
        "structuredContent": structured,
        "isError": false
    })
}

fn tool_error(message: &str) -> Value {
    json!({
        "content": [{"type": "text", "text": message}],
        "isError": true
    })
}

fn tool_definitions() -> Value {
    let output_schema = json!({
        "type": "object",
        "properties": {
            "action": {"type": "string"},
            "launch_url": {"type": "string", "format": "uri"},
            "expires_in": {"type": "integer", "minimum": 1},
            "instructions": {"type": "string"}
        },
        "required": ["action", "launch_url", "expires_in", "instructions"],
        "additionalProperties": false
    });
    json!([
        tool(
            "bear_open_note",
            "Launch Bear open-note",
            "Create a single-use URL that opens a note in Bear on the user's device. No note content is returned to the agent.",
            note_selector_schema(),
            output_schema.clone(),
            json!({"readOnlyHint": false, "destructiveHint": false, "openWorldHint": true})
        ),
        tool(
            "bear_create_note",
            "Launch Bear create-note",
            "Create a single-use URL that creates a note in Bear on the user's device. A human must review and open it; no result is returned to the agent.",
            json!({
                "type": "object",
                "properties": {
                    "title": {"type": "string", "maxLength": 500},
                    "text": {"type": "string", "minLength": 1, "maxLength": 12000},
                    "tags": {"type": "string", "description": "Comma-separated Bear tags", "maxLength": 2000}
                },
                "required": ["text"],
                "additionalProperties": false
            }),
            output_schema.clone(),
            json!({"readOnlyHint": false, "destructiveHint": false, "openWorldHint": true})
        ),
        tool(
            "bear_add_text",
            "Launch Bear add-text",
            "Create a single-use URL that appends, prepends, or replaces text in a Bear note. A human must review and open it.",
            json!({
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "title": {"type": "string"},
                    "header": {"type": "string"},
                    "text": {"type": "string", "minLength": 1},
                    "tags": {"type": "string"},
                    "mode": {"type": "string", "enum": ["append", "prepend", "replace", "replace_all"]},
                    "new_line": {"type": "boolean"}
                },
                "required": ["text"],
                "allOf": [{"oneOf": [
                    {"required": ["id"], "not": {"required": ["title"]}},
                    {"required": ["title"], "not": {"required": ["id"]}}
                ]}],
                "additionalProperties": false
            }),
            output_schema.clone(),
            json!({"readOnlyHint": false, "destructiveHint": true, "openWorldHint": true})
        ),
        tool(
            "bear_search",
            "Launch Bear search",
            "Create a single-use URL that opens a Bear search on the user's device. Search results are not returned to the agent.",
            json!({
                "type": "object",
                "properties": {"term": {"type": "string"}, "tag": {"type": "string"}},
                "additionalProperties": false
            }),
            output_schema.clone(),
            json!({"readOnlyHint": true, "destructiveHint": false, "openWorldHint": true})
        ),
        tool(
            "bear_open_tag",
            "Launch Bear open-tag",
            "Create a single-use URL that opens notes for a Bear tag. Note results are not returned to the agent.",
            json!({
                "type": "object",
                "properties": {"name": {"type": "string", "minLength": 1}},
                "required": ["name"],
                "additionalProperties": false
            }),
            output_schema.clone(),
            json!({"readOnlyHint": true, "destructiveHint": false, "openWorldHint": true})
        ),
        tool(
            "bear_list_tags",
            "Launch Bear tags",
            "Create a single-use URL that opens Bear's tag list. Tag results are not returned to the agent.",
            json!({"type": "object", "properties": {}, "additionalProperties": false}),
            output_schema.clone(),
            json!({"readOnlyHint": true, "destructiveHint": false, "openWorldHint": true})
        ),
        tool(
            "bear_today",
            "Launch Bear Today",
            "Create a single-use URL that opens Bear's Today list. Note results are not returned to the agent.",
            list_schema(),
            output_schema.clone(),
            json!({"readOnlyHint": true, "destructiveHint": false, "openWorldHint": true})
        ),
        tool(
            "bear_todo",
            "Launch Bear Todo",
            "Create a single-use URL that opens Bear's Todo list. Note results are not returned to the agent.",
            list_schema(),
            output_schema.clone(),
            json!({"readOnlyHint": true, "destructiveHint": false, "openWorldHint": true})
        ),
        tool(
            "bear_untagged",
            "Launch Bear Untagged",
            "Create a single-use URL that opens Bear's Untagged list. Note results are not returned to the agent.",
            list_schema(),
            output_schema.clone(),
            json!({"readOnlyHint": true, "destructiveHint": false, "openWorldHint": true})
        ),
        tool(
            "bear_trash",
            "Launch Bear trash",
            "Create a single-use URL that moves a note to Bear trash. This is destructive; a human must explicitly review and open the URL.",
            destructive_schema(),
            output_schema.clone(),
            json!({"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": true})
        ),
        tool(
            "bear_archive",
            "Launch Bear archive",
            "Create a single-use URL that archives a note. A human must explicitly review and open the URL.",
            destructive_schema(),
            output_schema,
            json!({"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": true})
        )
    ])
}

fn tool(
    name: &str,
    title: &str,
    description: &str,
    input_schema: Value,
    output_schema: Value,
    annotations: Value,
) -> Value {
    json!({
        "name": name,
        "title": title,
        "description": description,
        "inputSchema": input_schema,
        "outputSchema": output_schema,
        "annotations": annotations
    })
}

fn note_selector_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "id": {"type": "string"},
            "title": {"type": "string"},
            "header": {"type": "string"}
        },
        "oneOf": [
            {"required": ["id"], "not": {"required": ["title"]}},
            {"required": ["title"], "not": {"required": ["id"]}}
        ],
        "additionalProperties": false
    })
}

fn list_schema() -> Value {
    json!({
        "type": "object",
        "properties": {"search": {"type": "string", "maxLength": 500}},
        "additionalProperties": false
    })
}

fn destructive_schema() -> Value {
    json!({
        "type": "object",
        "properties": {"id": {"type": "string"}, "search": {"type": "string"}},
        "oneOf": [
            {"required": ["id"], "not": {"required": ["search"]}},
            {"required": ["search"], "not": {"required": ["id"]}}
        ],
        "additionalProperties": false
    })
}

fn supported_protocol_version(version: &str) -> bool {
    matches!(
        version,
        SUPPORTED_PROTOCOL_VERSION | PREVIOUS_PROTOCOL_VERSION
    )
}

fn json_rpc_result(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn json_rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message}
    })
}

fn json_rpc_http_error(status: StatusCode, id: Value, code: i64, message: &str) -> Response {
    (status, Json(json_rpc_error(id, code, message))).into_response()
}

fn sse_response(message: Value) -> Response {
    let data = message.to_string();
    let events = stream::once(async move {
        Ok::<Event, Infallible>(Event::default().event("message").data(data))
    });
    let mut response = Sse::new(events).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    response
}
