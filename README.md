# Bear Notes MCP

A multi-tenant Rust server for connecting Bear Notes to AI agents through OAuth 2.1 and the Model Context Protocol (MCP) over Streamable HTTP.

## Important Bear limitation

[Bear's official API](https://bear.app/faq/x-callback-url-scheme-documentation/) is a **device-local `bear://x-callback-url` interface**, not a hosted HTTPS notes API. An API token alone cannot let a remote server read or modify notes.

This project therefore uses a manual launch flow:

1. An MCP tool returns a short-lived, single-use launch URL. The Bear token is **not** included in the tool response.
2. The account owner opens that URL in their browser and signs in if necessary.
3. The owner reviews the action and selects **Open in Bear**.
4. Only that confirmation response redirects the owner's browser to the authenticated `bear://` URL.

Bear performs the action on the owner's device. **Note content, search results, and action results are not returned to the AI agent.** Launch links are tenant-bound, expire after two minutes, and can be confirmed once. Bear's own limitations also apply; for example, its API cannot access encrypted notes, and iOS and macOS tokens are not interchangeable.

## Features

- Email/password registration and sign-in with Argon2id password hashes
- Tenant-isolated SQLite storage and bearer-token authorization
- AES-256-GCM encryption for Bear API tokens, with a random nonce per token
- HttpOnly, SameSite session cookies and CSRF-protected account/consent/launch forms
- OAuth 2.1 authorization-code flow with mandatory S256 PKCE
- Exact redirect-URI matching and HTTPS/loopback redirect validation
- RFC 8707 resource indicators and MCP audience validation
- Short-lived access tokens and rotating refresh tokens with reuse detection
- OAuth authorization-server and protected-resource metadata
- Dynamic registration for public MCP clients
- MCP protocol `2025-06-18` (and basic `2025-03-26` compatibility) over Streamable HTTP
- JSON-RPC responses streamed as Server-Sent Events
- Origin/Host validation, request-size limits, and per-tenant tool rate limits
- Accessible, server-rendered account and consent pages with no third-party JavaScript

## Run locally

Install a recent stable Rust toolchain, then generate a persistent encryption key:

```sh
export BEAR_NOTES_MCP_ENCRYPTION_KEY="$(openssl rand -base64 32)"
export EXTERNAL_URL="http://127.0.0.1:8080"
cargo run
```

Open <http://127.0.0.1:8080/register>, create an account, and add a Bear API token on the account page. In Bear on macOS, the token is under **Help → Advanced → API Token**. On iOS, look under **Settings → Advanced → API Token**.

The MCP endpoint is:

```text
http://127.0.0.1:8080/mcp
```

Configure an MCP client to use Streamable HTTP and OAuth 2.1. The client can discover authorization metadata from the endpoint's `401` challenge or from:

- `GET /.well-known/oauth-protected-resource`
- `GET /.well-known/oauth-authorization-server`

The server supports dynamic client registration at `POST /oauth/register`, authorization at `GET/POST /oauth/authorize`, and token exchange/rotation at `POST /oauth/token`. Only public clients using `token_endpoint_auth_method=none` are supported.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `BIND_ADDR` | `127.0.0.1:8080` | Listening socket. Keep loopback-only behind a local reverse proxy. |
| `EXTERNAL_URL` | `http://127.0.0.1:8080` | Canonical origin used in cookies, OAuth metadata, resource indicators, and launch URLs. No path is allowed. |
| `DATABASE_URL` | `sqlite://bearnotesmcp.sqlite?mode=rwc` | SQLx SQLite connection URL. Migrations run at startup. |
| `BEAR_NOTES_MCP_ENCRYPTION_KEY` | **Required** | Base64-encoded 32-byte AES-256 key. Store it in a secret manager and back it up securely. |
| `RUST_LOG` | `info` | Tracing filter. Do not enable request/body logging in production. |

`EXTERNAL_URL` must use HTTPS outside loopback development. Losing the encryption key makes stored Bear tokens unrecoverable; users must enter their Bear tokens again.

For production, terminate TLS at a trusted reverse proxy, forward the canonical `Host` header, use a persistent database and encryption key, and monitor authentication and token-endpoint rate limits.

## MCP tools

All tools create a launch URL; they do not directly execute a remote Bear request.

- `bear_open_note`
- `bear_create_note`
- `bear_add_text`
- `bear_search`
- `bear_open_tag`
- `bear_list_tags`
- `bear_today`
- `bear_todo`
- `bear_untagged`
- `bear_trash`
- `bear_archive`

Tool arguments are allowlisted and validated. Callback parameters, arbitrary Bear URLs, and caller-supplied tokens are not accepted. Destructive actions require an explicit note selector and display a warning on the confirmation page.

## Verification

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The 56-test suite covers account validation and session lifecycle, CSRF/Origin protection, encrypted credential replacement and removal, OAuth client/authorization/token edge cases, PKCE and refresh-token reuse, MCP transport and JSON-RPC validation, every Bear tool mapping, launch expiry/replay/revocation, cross-tenant isolation, rate limits, security headers, accessible forms, and HTTP body/media-type limits. Shared fixtures live in `tests/common/`; all credentials in tests are dummy values.

The HTML targets WCAG 2.2 AA semantics, labels, keyboard focus, contrast, target size, and status announcements. Automated tests do not replace a manual NVDA/VoiceOver, zoom, and keyboard audit before a public release.

## License

MIT
