use std::fmt;

use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Sqlite};

use crate::{
    error::{AppError, AppResult},
    security::{hash_token, random_token, unix_now},
    AppState,
};

pub const LAUNCH_TTL_SECONDS: i64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BearAction {
    OpenNote,
    CreateNote,
    AddText,
    Search,
    OpenTag,
    Tags,
    Today,
    Todo,
    Untagged,
    Trash,
    Archive,
}

impl BearAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenNote => "open_note",
            Self::CreateNote => "create_note",
            Self::AddText => "add_text",
            Self::Search => "search",
            Self::OpenTag => "open_tag",
            Self::Tags => "tags",
            Self::Today => "today",
            Self::Todo => "todo",
            Self::Untagged => "untagged",
            Self::Trash => "trash",
            Self::Archive => "archive",
        }
    }

    pub fn path(self) -> &'static str {
        match self {
            Self::OpenNote => "open-note",
            Self::CreateNote => "create",
            Self::AddText => "add-text",
            Self::Search => "search",
            Self::OpenTag => "open-tag",
            Self::Tags => "tags",
            Self::Today => "today",
            Self::Todo => "todo",
            Self::Untagged => "untagged",
            Self::Trash => "trash",
            Self::Archive => "archive",
        }
    }

    pub fn requires_token(self) -> bool {
        matches!(
            self,
            Self::Search | Self::OpenTag | Self::Tags | Self::Today | Self::Todo | Self::Untagged
        )
    }

    pub fn instructions(self) -> &'static str {
        match self {
            Self::Trash | Self::Archive => {
                "Open the single-use launch URL in the account owner's browser, review the destructive action, and confirm it on the device running Bear. The action happens locally in Bear; no result is returned to the agent."
            }
            _ => {
                "Open the single-use launch URL in the account owner's browser and confirm the review page on the device running Bear. Note content and results are not returned to the agent."
            }
        }
    }
}

impl fmt::Display for BearAction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::str::FromStr for BearAction {
    type Err = AppError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "open_note" => Ok(Self::OpenNote),
            "create_note" => Ok(Self::CreateNote),
            "add_text" => Ok(Self::AddText),
            "search" => Ok(Self::Search),
            "open_tag" => Ok(Self::OpenTag),
            "tags" => Ok(Self::Tags),
            "today" => Ok(Self::Today),
            "todo" => Ok(Self::Todo),
            "untagged" => Ok(Self::Untagged),
            "trash" => Ok(Self::Trash),
            "archive" => Ok(Self::Archive),
            _ => Err(AppError::internal("Unknown stored Bear action")),
        }
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BearParams {
    pub id: Option<String>,
    pub title: Option<String>,
    pub header: Option<String>,
    pub text: Option<String>,
    pub tags: Option<String>,
    pub term: Option<String>,
    pub tag: Option<String>,
    pub name: Option<String>,
    pub mode: Option<String>,
    pub search: Option<String>,
    pub new_line: Option<bool>,
}

pub struct Launch {
    pub url: String,
    pub expires_in: i64,
}

pub struct LaunchPreview {
    pub action: BearAction,
    pub params: BearParams,
}

#[derive(FromRow)]
struct LaunchRow {
    user_id: String,
    action: String,
    parameters: String,
    include_token: bool,
}

pub async fn create_launch(
    state: &AppState,
    user_id: &str,
    action: BearAction,
    params: BearParams,
) -> AppResult<Launch> {
    let has_credential = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM bear_credentials WHERE user_id = ?)",
    )
    .bind(user_id)
    .fetch_one(&state.pool)
    .await?;
    if !has_credential {
        return Err(AppError::conflict(
            "Add a Bear API token to your account before using Bear tools.",
        ));
    }

    build_bear_url(
        action,
        &params,
        if action.requires_token() {
            Some("validation-only")
        } else {
            None
        },
    )?;

    let id = random_token(32);
    let now = unix_now();
    let parameters = serde_json::to_string(&params).map_err(AppError::internal)?;
    sqlx::query(
        "INSERT INTO launch_grants \
         (id_hash, user_id, action, parameters, include_token, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(hash_token(&id))
    .bind(user_id)
    .bind(action.as_str())
    .bind(parameters)
    .bind(action.requires_token())
    .bind(now)
    .bind(now + LAUNCH_TTL_SECONDS)
    .execute(&state.pool)
    .await?;
    sqlx::query("DELETE FROM launch_grants WHERE expires_at <= ?")
        .bind(now)
        .execute(&state.pool)
        .await?;

    Ok(Launch {
        url: format!("{}/bear/launch/{}", state.config.issuer(), id),
        expires_in: LAUNCH_TTL_SECONDS,
    })
}

pub async fn preview_launch(state: &AppState, id: &str, user_id: &str) -> AppResult<LaunchPreview> {
    let row = sqlx::query_as::<Sqlite, LaunchRow>(
        "SELECT user_id, action, parameters, include_token FROM launch_grants \
         WHERE id_hash = ? AND user_id = ? AND consumed_at IS NULL AND expires_at > ?",
    )
    .bind(hash_token(id))
    .bind(user_id)
    .bind(unix_now())
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| {
        AppError::not_found("This Bear launch link is invalid, expired, or already used.")
    })?;
    let (action, params) = parse_launch_row(&row)?;
    Ok(LaunchPreview { action, params })
}

pub async fn consume_launch(state: &AppState, id: &str, user_id: &str) -> AppResult<String> {
    let now = unix_now();
    let row = sqlx::query_as::<Sqlite, LaunchRow>(
        "UPDATE launch_grants SET consumed_at = ? \
         WHERE id_hash = ? AND user_id = ? AND consumed_at IS NULL AND expires_at > ? \
         RETURNING user_id, action, parameters, include_token",
    )
    .bind(now)
    .bind(hash_token(id))
    .bind(user_id)
    .bind(now)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| {
        AppError::not_found("This Bear launch link is invalid, expired, or already used.")
    })?;

    let ciphertext = sqlx::query_scalar::<_, String>(
        "SELECT ciphertext FROM bear_credentials WHERE user_id = ?",
    )
    .bind(&row.user_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::conflict("The Bear API token is no longer configured."))?;
    let token = if row.include_token {
        Some(state.crypto.decrypt(&ciphertext)?)
    } else {
        None
    };
    let (action, params) = parse_launch_row(&row)?;
    build_bear_url(action, &params, token.as_deref())
}

fn parse_launch_row(row: &LaunchRow) -> AppResult<(BearAction, BearParams)> {
    let action = row.action.parse()?;
    let params = serde_json::from_str(&row.parameters).map_err(AppError::internal)?;
    Ok((action, params))
}

pub fn build_bear_url(
    action: BearAction,
    params: &BearParams,
    token: Option<&str>,
) -> AppResult<String> {
    let mut query = Vec::new();
    match action {
        BearAction::OpenNote => {
            push_note_selector(&mut query, params)?;
            push_optional(&mut query, "header", params.header.as_deref());
        }
        BearAction::CreateNote => {
            push_optional(&mut query, "title", params.title.as_deref());
            push_required(&mut query, "text", params.text.as_deref())?;
            push_optional(&mut query, "tags", params.tags.as_deref());
        }
        BearAction::AddText => {
            push_note_selector(&mut query, params)?;
            push_required(&mut query, "text", params.text.as_deref())?;
            push_optional(&mut query, "header", params.header.as_deref());
            let mode = params.mode.as_deref().unwrap_or("append");
            if !matches!(mode, "prepend" | "append" | "replace_all" | "replace") {
                return Err(AppError::bad_request("Invalid Bear text replacement mode."));
            }
            push(&mut query, "mode", mode);
            if params.new_line.unwrap_or(false) {
                push(&mut query, "new_line", "yes");
            }
            push_optional(&mut query, "tags", params.tags.as_deref());
        }
        BearAction::Search => {
            push_optional(&mut query, "term", params.term.as_deref());
            push_optional(&mut query, "tag", params.tag.as_deref());
        }
        BearAction::OpenTag => {
            push_required(&mut query, "name", params.name.as_deref())?;
        }
        BearAction::Tags => {}
        BearAction::Today | BearAction::Todo | BearAction::Untagged => {
            push_optional(&mut query, "search", params.search.as_deref());
        }
        BearAction::Trash | BearAction::Archive => match (&params.id, &params.search) {
            (Some(id), None) if !id.trim().is_empty() => push(&mut query, "id", id),
            (None, Some(search)) if !search.trim().is_empty() => push(&mut query, "search", search),
            _ => {
                return Err(AppError::bad_request(
                    "Provide exactly one non-empty note id or search value.",
                ))
            }
        },
    }

    if action.requires_token() {
        let token = token.ok_or_else(|| AppError::conflict("Bear API token is required."))?;
        push(&mut query, "token", token);
    }

    let query = query.join("&");
    if query.is_empty() {
        Ok(format!("bear://x-callback-url/{}", action.path()))
    } else {
        Ok(format!("bear://x-callback-url/{}?{}", action.path(), query))
    }
}

fn push_note_selector(query: &mut Vec<String>, params: &BearParams) -> AppResult<()> {
    match (&params.id, &params.title) {
        (Some(id), None) if !id.trim().is_empty() => push(query, "id", id),
        (None, Some(title)) if !title.trim().is_empty() => push(query, "title", title),
        _ => {
            return Err(AppError::bad_request(
                "Provide exactly one non-empty note id or title.",
            ))
        }
    }
    Ok(())
}

fn push_required(query: &mut Vec<String>, key: &str, value: Option<&str>) -> AppResult<()> {
    let value = value
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| AppError::bad_request(format!("Missing required Bear parameter: {key}")))?;
    push(query, key, value);
    Ok(())
}

fn push_optional(query: &mut Vec<String>, key: &str, value: Option<&str>) {
    if let Some(value) = value {
        push(query, key, value);
    }
}

fn push(query: &mut Vec<String>, key: &str, value: &str) {
    query.push(format!("{}={}", encode(key), encode(value)));
}

fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_encoded_create_url_without_token() {
        let params = BearParams {
            title: Some("A title".to_owned()),
            text: Some("Line one\nLine two + three".to_owned()),
            ..BearParams::default()
        };
        let url = build_bear_url(BearAction::CreateNote, &params, None).unwrap();
        assert_eq!(
            url,
            "bear://x-callback-url/create?title=A%20title&text=Line%20one%0ALine%20two%20%2B%20three"
        );
        assert!(!url.contains("token="));
    }

    #[test]
    fn adds_token_only_when_required() {
        let url = build_bear_url(
            BearAction::Tags,
            &BearParams::default(),
            Some("secret-token"),
        )
        .unwrap();
        assert_eq!(url, "bear://x-callback-url/tags?token=secret-token");
    }

    #[test]
    fn destructive_actions_require_a_selector() {
        assert!(build_bear_url(BearAction::Trash, &BearParams::default(), None).is_err());
    }
}
