//! Performance-critical KMJ `OmniDesk` core.
//!
//! The core is intentionally UI-agnostic. Capture, transport, media, session,
//! input, and policy boundaries will evolve behind measured interfaces.

#![forbid(unsafe_code)]

pub mod activation_proof;
pub mod adaptive_session;
pub mod attended_proof_wire;
pub mod authentication;
pub mod collaboration;
pub mod commercial_gate;
pub mod connectivity;
pub mod device_enrollment;
pub mod device_identity;
pub mod direct_connect;
pub mod direct_udp;
pub mod enterprise;
pub mod frame_queue;
pub mod host_approval;
pub mod input;
pub mod licensing;
pub mod licensing_key_discovery;
pub mod licensing_lifecycle;
pub mod log_scrubber;
#[cfg(windows)]
pub mod managed_relay;
pub mod managed_relay_join;
pub mod media;
pub mod metrics;
pub mod mutual_identity;
pub mod nat_traversal;
pub mod noise_encrypted_transport;
pub mod password_auth;
pub mod pipeline;
pub mod product_shell;
pub mod reconnect;
pub mod relay;
pub mod relay_pilot_client;
pub mod renewal_proof;
pub mod session;
pub mod stun;
pub mod transport;
pub mod transport_adapter;
pub mod trusted_device_store;
pub mod uninstall;
pub mod update_path;
pub mod weak_network;
pub mod weak_network_reconnect;

pub use omnidesk_protocol::{PRODUCT_ID, PRODUCT_SLUG, PROTOCOL_VERSION};

/// Product maturity exposed by the pre-alpha foundation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Maturity {
    PreAlpha,
}

/// Current repository maturity.
#[must_use]
pub const fn maturity() -> Maturity {
    Maturity::PreAlpha
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_identity_is_stable() {
        assert_eq!(PRODUCT_ID, "KMJ_OMNIDESK");
        assert_eq!(PRODUCT_SLUG, "kmj-omnidesk");
        assert_eq!(PROTOCOL_VERSION, 1);
        assert_eq!(maturity(), Maturity::PreAlpha);
    }
}

#[cfg(windows)]
pub mod windows_capture;
