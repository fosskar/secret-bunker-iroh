//! How endpoints of the bunker and its clients talk to each other.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use iroh::endpoint::{Builder, Endpoint, presets::Preset};
use iroh::{RelayConfig, RelayMap, RelayMode, RelayUrl};
use rustls::crypto::aws_lc_rs::{self, kx_group};

/// Comma-separated custom relay URLs. When unset or empty, n0's default
/// public relays are used.
pub const ENV_RELAY_URL: &str = "IROH_RELAY_URL";
/// Optional bearer token for private relays (`access.shared_token`).
pub const ENV_RELAY_ACCESS_TOKEN: &str = "IROH_RELAY_ACCESS_TOKEN";
/// Optional file containing the relay bearer token (trims trailing whitespace).
pub const ENV_RELAY_ACCESS_TOKEN_FILE: &str = "IROH_RELAY_ACCESS_TOKEN_FILE";

/// Build a custom [`RelayMode`] from explicit URLs and an optional auth token.
///
/// Returns `None` when `urls` is empty so the caller keeps the preset's
/// default relays (n0).
pub fn relay_mode(urls: &[RelayUrl], token: Option<&str>) -> Option<RelayMode> {
    if urls.is_empty() {
        return None;
    }
    let map = RelayMap::from_iter(urls.iter().cloned().map(|u| RelayConfig::new(u, None)));
    let map = match token.map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => map.with_auth_token(t),
        None => map,
    };
    Some(RelayMode::Custom(map))
}

/// Read a relay access token from a file, trimming leading/trailing whitespace.
pub fn load_relay_token(path: &Path) -> Result<String> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading relay token file {}", path.display()))?;
    let trimmed = raw.trim().to_string();
    ensure!(
        !trimmed.is_empty(),
        "relay token file {} is empty",
        path.display()
    );
    Ok(trimmed)
}

/// Parse [`ENV_RELAY_URL`] (and optional [`ENV_RELAY_ACCESS_TOKEN`] /
/// [`ENV_RELAY_ACCESS_TOKEN_FILE`]) into a [`RelayMode`].
///
/// Returns `Ok(None)` when [`ENV_RELAY_URL`] is unset or blank, preserving
/// n0's default public relays.
pub fn relay_mode_from_env() -> Result<Option<RelayMode>> {
    let raw = match std::env::var(ENV_RELAY_URL) {
        Ok(v) if !v.trim().is_empty() => v,
        _ => return Ok(None),
    };
    let urls: Vec<RelayUrl> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<RelayUrl>()
                .with_context(|| format!("invalid {ENV_RELAY_URL} entry {s:?}"))
        })
        .collect::<Result<_>>()?;
    let token = match std::env::var(ENV_RELAY_ACCESS_TOKEN) {
        Ok(t) if !t.trim().is_empty() => Some(t),
        _ => match std::env::var(ENV_RELAY_ACCESS_TOKEN_FILE) {
            Ok(p) if !p.trim().is_empty() => Some(load_relay_token(Path::new(p.trim()))?),
            _ => None,
        },
    };
    Ok(relay_mode(&urls, token.as_deref()))
}

/// Apply [`relay_mode_from_env`] to a builder when [`ENV_RELAY_URL`] is set.
pub fn apply_env_relay(builder: Builder) -> Result<Builder> {
    Ok(match relay_mode_from_env()? {
        Some(mode) => builder.relay_mode(mode),
        None => builder,
    })
}

/// A builder for an endpoint that prefers a post-quantum key exchange.
///
/// Every endpoint of this crate should start from here instead of
/// [`Endpoint::builder`].
pub fn endpoint_builder(preset: impl Preset) -> Builder {
    // The order is set here because the provider only puts the hybrid
    // group first when rustls is built with `prefer-post-quantum`. The
    // classical groups stay for peers and relays that lack the hybrid one.
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    Endpoint::builder(preset).crypto_provider(Arc::new(provider))
}

#[cfg(test)]
mod tests {
    use iroh::endpoint::{Connection, presets};
    use rustls::NamedGroup;

    use super::*;

    const ALPN: &[u8] = b"bunker-test/transport";

    fn key_exchange(conn: &Connection) -> NamedGroup {
        conn.handshake_data()
            .unwrap()
            .downcast::<noq::crypto::rustls::HandshakeData>()
            .unwrap()
            .negotiated_key_exchange_group
            .unwrap()
    }

    async fn connect(client: Builder) -> NamedGroup {
        let server = endpoint_builder(presets::Minimal)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let client = client.bind().await.unwrap();
        let accept = tokio::spawn({
            let server = server.clone();
            async move { server.accept().await.unwrap().await.unwrap() }
        });
        let conn = client.connect(server.addr(), ALPN).await.unwrap();
        let group = key_exchange(&conn);
        assert_eq!(key_exchange(&accept.await.unwrap()), group);
        group
    }

    #[tokio::test]
    async fn key_exchange_is_post_quantum() {
        let group = connect(endpoint_builder(presets::Minimal)).await;
        assert_eq!(group, NamedGroup::X25519MLKEM768);
    }

    #[tokio::test]
    async fn classical_client_still_connects() {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![kx_group::X25519];
        let client = Endpoint::builder(presets::Minimal).crypto_provider(provider.into());
        assert_eq!(connect(client).await, NamedGroup::X25519);
    }

    #[test]
    fn relay_mode_empty_keeps_default() {
        assert!(relay_mode(&[], None).is_none());
        assert!(relay_mode(&[], Some("ignored")).is_none());
    }

    #[test]
    fn relay_mode_public_and_private() {
        let url: RelayUrl = "https://relay.example.com".parse().unwrap();

        let RelayMode::Custom(public_map) = relay_mode(&[url.clone()], None).unwrap() else {
            panic!("expected Custom relay mode");
        };
        let cfg = public_map.get(&url).unwrap();
        assert_eq!(cfg.auth_token, None);

        let RelayMode::Custom(private_map) = relay_mode(&[url.clone()], Some("secret-tok\n")).unwrap() else {
            panic!("expected Custom relay mode");
        };
        let cfg = private_map.get(&url).unwrap();
        assert_eq!(cfg.auth_token.as_deref(), Some("secret-tok"));
    }
}
