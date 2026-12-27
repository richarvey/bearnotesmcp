use std::{env, fmt, net::SocketAddr};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use thiserror::Error;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone)]
pub struct Config {
    pub bind_addr: SocketAddr,
    pub external_url: Url,
    pub database_url: String,
    pub encryption_key: [u8; 32],
    pub secure_cookies: bool,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("bind_addr", &self.bind_addr)
            .field("external_url", &self.external_url)
            .field("database_url", &self.database_url)
            .field("encryption_key", &"[REDACTED]")
            .field("secure_cookies", &self.secure_cookies)
            .finish()
    }
}

impl Drop for Config {
    fn drop(&mut self) {
        self.encryption_key.zeroize();
    }
}

#[derive(Debug, Error)]
#[error("{0}")]
pub struct ConfigError(pub String);

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let bind_addr = env::var("BIND_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:8080".to_owned())
            .parse()
            .map_err(|_| ConfigError("BIND_ADDR must be a valid socket address".to_owned()))?;
        let external_url = Url::parse(
            &env::var("EXTERNAL_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".to_owned()),
        )
        .map_err(|_| ConfigError("EXTERNAL_URL must be a valid absolute URL".to_owned()))?;
        validate_external_url(&external_url)?;

        let database_url = env::var("DATABASE_URL")
            .unwrap_or_else(|_| "sqlite://bearnotesmcp.sqlite?mode=rwc".to_owned());
        let encoded_key =
            Zeroizing::new(env::var("BEAR_NOTES_MCP_ENCRYPTION_KEY").map_err(|_| {
                ConfigError(
                    "BEAR_NOTES_MCP_ENCRYPTION_KEY must contain a base64-encoded 32-byte key"
                        .to_owned(),
                )
            })?);
        let key_bytes = BASE64.decode(encoded_key.as_bytes()).map_err(|_| {
            ConfigError("BEAR_NOTES_MCP_ENCRYPTION_KEY must be valid base64".to_owned())
        })?;
        let key_bytes = Zeroizing::new(key_bytes);
        let encryption_key: [u8; 32] = key_bytes.as_slice().try_into().map_err(|_| {
            ConfigError("BEAR_NOTES_MCP_ENCRYPTION_KEY must decode to exactly 32 bytes".to_owned())
        })?;
        let secure_cookies = external_url.scheme() == "https";

        Ok(Self {
            bind_addr,
            external_url,
            database_url,
            encryption_key,
            secure_cookies,
        })
    }

    pub fn issuer(&self) -> String {
        self.external_url.as_str().trim_end_matches('/').to_owned()
    }

    pub fn resource_url(&self) -> String {
        format!("{}/mcp", self.issuer())
    }

    pub fn protected_resource_metadata_url(&self) -> String {
        format!("{}/.well-known/oauth-protected-resource", self.issuer())
    }

    pub fn origin(&self) -> String {
        self.external_url.origin().ascii_serialization()
    }
}

fn validate_external_url(url: &Url) -> Result<(), ConfigError> {
    if url.username() != ""
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(ConfigError(
            "EXTERNAL_URL must contain only a scheme, host, optional port, and no path".to_owned(),
        ));
    }

    let loopback_http =
        url.scheme() == "http" && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "::1"));
    if url.scheme() != "https" && !loopback_http {
        return Err(ConfigError(
            "EXTERNAL_URL must use HTTPS except on loopback development addresses".to_owned(),
        ));
    }
    if url.host_str().is_none() {
        return Err(ConfigError("EXTERNAL_URL must include a host".to_owned()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_insecure_remote_url() {
        let url = Url::parse("http://example.com").unwrap();
        assert!(validate_external_url(&url).is_err());
    }

    #[test]
    fn accepts_loopback_development_url() {
        let url = Url::parse("http://localhost:8080").unwrap();
        assert!(validate_external_url(&url).is_ok());
    }

    #[test]
    fn validates_external_url_components() {
        assert!(validate_external_url(&Url::parse("https://mcp.example.com").unwrap()).is_ok());
        for value in [
            "https://mcp.example.com/path",
            "https://mcp.example.com/?query=value",
            "https://mcp.example.com/#fragment",
            "https://user@mcp.example.com",
            "ftp://mcp.example.com",
        ] {
            assert!(
                validate_external_url(&Url::parse(value).unwrap()).is_err(),
                "URL {value}"
            );
        }
    }
}
