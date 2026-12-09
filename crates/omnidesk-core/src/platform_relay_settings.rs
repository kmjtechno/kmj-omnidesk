//! Fail-closed KMJ Main Platform public relay-settings contract.
//!
//! This module parses the anonymous public configuration response; it does not
//! fetch a URL, connect a socket, authorize a peer, or turn on remote control.
//! The owner must enable the relay in Main Platform before fallback is offered.

use serde::Deserialize;

use crate::relay::{MAX_RELAY_FRAME_BYTES, RelaySelectionPolicy};

/// Only the existing, versioned public API response is accepted.
pub const MAX_PUBLIC_RELAY_SETTINGS_BYTES: usize = 4096;

/// Refusal reasons for untrusted or contradictory public settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformRelaySettingsError {
    EmptyResponse,
    OversizedResponse,
    MalformedResponse,
    UnsupportedVersion,
    InvalidRelayEndpoint,
    ContradictoryDisabledState,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishedRelaySettings {
    version: u64,
    relay_enabled: bool,
    relay_url: Option<String>,
    relay_lite_mode: bool,
}

/// A syntactically checked owner-published relay selection, never proof of a
/// healthy Cloudflare worker, trusted peer, signed lease, or encrypted channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformRelaySettings {
    relay_url: Option<String>,
    relay_lite_mode: bool,
}

impl PlatformRelaySettings {
    /// Parse the strict public API contract without an insecure URL fallback.
    ///
    /// # Errors
    ///
    /// Rejects oversized, malformed, unknown-version, inconsistent or
    /// non-KMJ-controlled endpoints before the relay can be selected.
    pub fn parse(bytes: &[u8]) -> Result<Self, PlatformRelaySettingsError> {
        if bytes.is_empty() {
            return Err(PlatformRelaySettingsError::EmptyResponse);
        }
        if bytes.len() > MAX_PUBLIC_RELAY_SETTINGS_BYTES {
            return Err(PlatformRelaySettingsError::OversizedResponse);
        }
        let published: PublishedRelaySettings = serde_json::from_slice(bytes)
            .map_err(|_| PlatformRelaySettingsError::MalformedResponse)?;
        if published.version != 1 {
            return Err(PlatformRelaySettingsError::UnsupportedVersion);
        }
        if !published.relay_enabled {
            // Main Platform publishes null URL and false lite-mode for a
            // disabled relay. A conflicting envelope cannot opt us in.
            if published.relay_url.is_some() || published.relay_lite_mode {
                return Err(PlatformRelaySettingsError::ContradictoryDisabledState);
            }
            return Ok(Self {
                relay_url: None,
                relay_lite_mode: false,
            });
        }
        let url = published
            .relay_url
            .ok_or(PlatformRelaySettingsError::InvalidRelayEndpoint)?;
        if !is_approved_relay_url(&url) {
            return Err(PlatformRelaySettingsError::InvalidRelayEndpoint);
        }
        Ok(Self {
            relay_url: Some(url),
            relay_lite_mode: published.relay_lite_mode,
        })
    }

    /// The only approved WSS destination, or None when owner relay is disabled.
    #[must_use]
    pub fn relay_url(&self) -> Option<&str> {
        self.relay_url.as_deref()
    }

    /// Owner-requested low-bandwidth view policy; never a remote-control grant.
    #[must_use]
    pub const fn relay_lite_mode(&self) -> bool {
        self.relay_lite_mode
    }

    /// Fallback remains disabled unless the published endpoint was validated.
    #[must_use]
    pub const fn selection_policy(&self) -> RelaySelectionPolicy {
        RelaySelectionPolicy {
            allow_fallback: self.relay_url.is_some(),
            max_frame_bytes: MAX_RELAY_FRAME_BYTES,
        }
    }
}

fn is_approved_relay_url(url: &str) -> bool {
    if url.is_empty() || url.len() > 255 {
        return false;
    }
    let Some(host) = url
        .strip_prefix("wss://")
        .and_then(|value| value.strip_suffix("/relay"))
    else {
        return false;
    };
    if host.is_empty()
        || host.len() > 253
        || !(host.ends_with(".kmjtechno.com")
            || host.ends_with(".kmjtechno-net.workers.dev"))
    {
        return false;
    }
    host.split('.').all(is_approved_dns_label)
}

/// Validate the exact DNS-label characters without accepting ports, queries,
/// credentials, Unicode hostnames or protocol downgrades.
fn is_approved_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    const DISABLED: &[u8] =
        br#"{"version":1,"relay_enabled":false,"relay_url":null,"relay_lite_mode":false}"#;

    fn response(url: &str) -> Vec<u8> {
        format!(
            r#"{{"version":1,"relay_enabled":true,"relay_url":"{url}","relay_lite_mode":true}}"#
        )
        .into_bytes()
    }

    #[test]
    fn public_default_keeps_relay_fallback_disabled() {
        let settings = PlatformRelaySettings::parse(DISABLED).unwrap();
        assert_eq!(settings.relay_url(), None);
        assert!(!settings.relay_lite_mode());
        assert!(!settings.selection_policy().allow_fallback);
    }

    #[test]
    fn owner_enabled_kmj_worker_endpoint_permits_relay_fallback_only() {
        let url = "wss://omnidesk-relay-wss-pilot.kmjtechno-net.workers.dev/relay";
        let settings = PlatformRelaySettings::parse(&response(url)).unwrap();
        assert!(PlatformRelaySettings::parse(&response(
            "wss://2node.kmjtechno.com/relay"
        ))
        .is_ok());
        assert_eq!(settings.relay_url(), Some(url));
        assert!(settings.relay_lite_mode());
        assert!(settings.selection_policy().allow_fallback);
        assert_eq!(
            settings.selection_policy().max_frame_bytes,
            MAX_RELAY_FRAME_BYTES
        );
    }

    #[test]
    fn malformed_and_untrusted_configurations_fail_closed() {
        assert_eq!(
            PlatformRelaySettings::parse(b""),
            Err(PlatformRelaySettingsError::EmptyResponse)
        );
        assert_eq!(
            PlatformRelaySettings::parse(&vec![b'x'; MAX_PUBLIC_RELAY_SETTINGS_BYTES + 1]),
            Err(PlatformRelaySettingsError::OversizedResponse)
        );
        assert_eq!(
            PlatformRelaySettings::parse(b"not-json"),
            Err(PlatformRelaySettingsError::MalformedResponse)
        );
        assert_eq!(
            PlatformRelaySettings::parse(
                br#"{"version":2,"relay_enabled":false,"relay_url":null,"relay_lite_mode":false}"#
            ),
            Err(PlatformRelaySettingsError::UnsupportedVersion)
        );
        assert_eq!(
            PlatformRelaySettings::parse(
                br#"{"version":1,"relay_enabled":false,"relay_url":"wss://bad.example/relay","relay_lite_mode":false}"#
            ),
            Err(PlatformRelaySettingsError::ContradictoryDisabledState)
        );
        assert_eq!(
            PlatformRelaySettings::parse(
                br#"{"version":1,"relay_enabled":false,"relay_url":null,"relay_lite_mode":true}"#
            ),
            Err(PlatformRelaySettingsError::ContradictoryDisabledState)
        );
    }

    #[test]
    fn only_exact_kmj_wss_domains_without_userinfo_or_ports_are_allowed() {
        let invalid = [
            "ws://relay.kmjtechno.com/relay",
            "wss://relay.example.com/relay",
            "wss://relay.kmjtechno.com.attacker.invalid/relay",
            "wss://kmjtechno.com/relay",
            "wss://127.0.0.1/relay",
            "wss://user@relay.kmjtechno.com/relay",
            "wss://relay.kmjtechno.com:443/relay",
            "wss://relay.kmjtechno.com/relay?token=1",
            "wss://relay.kmjtechno.com/relay#token",
            "wss://relay.kmjtechno.com/relay/extra",
            "wss://Relay.kmjtechno.com/relay",
            "wss://bad..kmjtechno.com/relay",
            "wss://-bad.kmjtechno.com/relay",
            "wss://bad-.kmjtechno.com/relay",
        ];
        for url in invalid {
            assert_eq!(
                PlatformRelaySettings::parse(&response(url)),
                Err(PlatformRelaySettingsError::InvalidRelayEndpoint),
                "{url}"
            );
        }
    }
}
