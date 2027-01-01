//! Protocol version negotiation
//!
//! Version `2` is the KEM handshake (CPace + hybrid KEM) and remains the
//! minimum supported version. Version `3` adds scoped transfer keys
//! (per-transfer subkeys + domain-separated chunk nonces); version `4` marks
//! canonical-kex implementations (CPace + hybrid KEM) and is ACKed via the
//! `CANONICAL_KEX_FLAG` bit in the handshake response; version `5` adds
//! transcript-signed handshakes (`HandshakeSigned` + `PQ_AUTH_FLAG`), where
//! both sides prove possession of their hybrid identity before any data.
//! Version `6` adds wire flow credits (`FLOW_CREDIT_FLAG`); version `7` binds
//! the declared version + a mode byte into the handshake transcript on both
//! sides, so a wire rewrite of `protocol_version` fails the key confirmations
//! instead of silently downgrading (security review 2026-09-23).
//! Versions are negotiated by
//! the handshake itself — the initiator declares its version and the receiver
//! confirms via flag bits in its response. The helpers in this module cover
//! the standalone request/response negotiation path used by older transports.

use super::Message;
use crate::{ProtocolError, Result};

/// Current protocol version
///
/// v6 = wire flow credits (A9); v7 = version+mode transcript binding
/// (security review 2026-09-23 — downgrade rewrites fail loudly); v8 = the
/// declared suite code joins that binding (checklist 5.2), so a peer running an
/// unknown suite is refused rather than defaulted onto ours.
pub const PROTOCOL_VERSION: u32 = 9;

/// Minimum supported protocol version
///
/// v1 predates the KEM handshake and has no implementation; offering or
/// selecting it is a dead end, so it is no longer advertised or accepted.
///
/// **Raised 2 → 4 (2026-10-07, V2-U10 ruling (a)).** The floor used to
/// disagree with the handshake gate: `kex::MIN_ACCEPTED_INIT_VERSION` refuses
/// anything below 4, so a v2/v3 peer negotiated successfully here and then died
/// mid-handshake — the worst failure mode available, since both sides had
/// already committed to a session. The two floors are now the same constant
/// value and a test asserts they agree (`floor_matches_handshake_gate`).
/// keeping 2 was the alternative, but that means actually implementing the v2
/// and v3 handshakes; nothing in the fleet speaks them.
///
/// This module is compiled unconditionally while `kex` is feature-gated, so the
/// constant lives **here** and `kex::MIN_ACCEPTED_INIT_VERSION` is derived from
/// it — one source of truth, and drift between the two floors is no longer
/// expressible.
pub const MIN_PROTOCOL_VERSION: u32 = 4;

/// Negotiate protocol version with peer
///
/// Selects the highest version both sides support, clamped to what this
/// build implements, or returns an error if no compatible version exists.
///
/// Both arguments are maxima, so this is only correct when each side supports
/// every version from the floor up to its maximum, as this build does. For a
/// peer that sent a list, use [`process_version_request`].
pub fn negotiate_version(local: u32, remote: u32) -> Result<u32> {
    // Never claim to speak a version this build does not implement.
    let local = local.min(PROTOCOL_VERSION);

    if local < MIN_PROTOCOL_VERSION || remote < MIN_PROTOCOL_VERSION {
        return Err(ProtocolError::VersionMismatch { local, remote });
    }

    Ok(local.min(remote))
}

/// Every version a build with maximum `max` supports, ascending.
fn supported_versions(max: u32) -> Vec<u32> {
    (MIN_PROTOCOL_VERSION..=max).collect()
}

/// Highest offered version that a build with maximum `local_max` supports.
fn select_version(offered: &[u32], local_max: u32) -> Option<u32> {
    offered
        .iter()
        .copied()
        .filter(|v| (MIN_PROTOCOL_VERSION..=local_max).contains(v))
        .max()
}

/// Create a version request message for the current protocol
///
/// The list names every supported version, not the two ends of the range: a
/// responder reads it as discrete offers, so a version left out is a version
/// it cannot select.
pub fn version_request() -> Message {
    Message::VersionRequest {
        supported_versions: supported_versions(PROTOCOL_VERSION),
    }
}

/// Process a version request and produce a response
///
/// Returns `Ok(VersionResponse)` with the selected version,
/// or `Ok(VersionReject)` if no compatible version exists.
pub fn process_version_request(their_versions: &[u32]) -> Result<Message> {
    match select_version(their_versions, PROTOCOL_VERSION) {
        Some(version) => Ok(Message::VersionResponse {
            selected_version: version,
        }),
        None => Ok(Message::VersionReject {
            reason: format!(
                "no compatible version: we support {}-{}, peer offers {:?}",
                MIN_PROTOCOL_VERSION, PROTOCOL_VERSION, their_versions
            ),
        }),
    }
}

/// Process the peer's answer to a version request
///
/// `offered` is the list this side sent. Returns the selected version, or an
/// error if the peer rejected the offer, answered with another message, or
/// selected a version that was not offered or that this build does not
/// implement. The initiator must stop on an error: there is no fallback.
///
/// Neither message is authenticated. Declare the result with
/// `SenderHandshake::init_with_version`, whose transcript binds the declared
/// version from v7 on.
pub fn process_version_response(offered: &[u32], response: &Message) -> Result<u32> {
    match response {
        Message::VersionResponse { selected_version } => {
            let selected = *selected_version;
            if offered.contains(&selected)
                && select_version(&[selected], PROTOCOL_VERSION).is_some()
            {
                Ok(selected)
            } else {
                Err(ProtocolError::VersionMismatch {
                    local: PROTOCOL_VERSION,
                    remote: selected,
                })
            }
        }
        // The reason is the peer's own text, so it is not repeated here.
        Message::VersionReject { .. } => Err(ProtocolError::HandshakeFailed(
            "peer rejected every offered protocol version".to_string(),
        )),
        _ => Err(ProtocolError::InvalidMessage(
            "expected a version response".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_negotiate_same_version() {
        assert_eq!(negotiate_version(4, 4).unwrap(), 4);
        assert_eq!(negotiate_version(7, 7).unwrap(), 7);
    }

    #[test]
    fn test_negotiate_lower_remote() {
        assert_eq!(negotiate_version(7, 5).unwrap(), 5);
    }

    #[test]
    fn test_negotiate_lower_local() {
        assert_eq!(negotiate_version(5, 7).unwrap(), 5);
    }

    #[test]
    fn test_negotiate_below_minimum_is_rejected() {
        // Everything below the floor (4) is refused on either side. The v2/v3
        // cases are V2-U10: this build used to negotiate them and then fail the
        // handshake gate.
        for v in [1, 2, 3] {
            assert!(
                negotiate_version(v, PROTOCOL_VERSION).is_err(),
                "local v{v} accepted"
            );
            assert!(
                negotiate_version(PROTOCOL_VERSION, v).is_err(),
                "remote v{v} accepted"
            );
        }
    }

    /// The two floors were allowed to drift (negotiator 2, handshake gate 4),
    /// which produced a peer that negotiated successfully and then failed the
    /// handshake. One of them is now derived from the other; this pins it so a
    /// future edit cannot reintroduce the split.
    #[cfg(any(feature = "full", feature = "wasm"))]
    #[test]
    fn floor_matches_handshake_gate() {
        assert_eq!(MIN_PROTOCOL_VERSION, crate::kex::MIN_ACCEPTED_INIT_VERSION);
        assert_eq!(MIN_PROTOCOL_VERSION, 4);
    }

    #[test]
    fn test_negotiate_future_remote_is_clamped() {
        // A peer claiming v99 must not cause us to claim more than we implement.
        assert_eq!(negotiate_version(5, 99).unwrap(), 5);
        assert_eq!(negotiate_version(99, 5).unwrap(), 5);
    }

    #[test]
    fn test_version_request_message() {
        let msg = version_request();
        match msg {
            Message::VersionRequest { supported_versions } => {
                // Every supported version and nothing else. In particular not
                // the dead v1, nor v2/v3 — advertising those was exactly the
                // V2-U10 lie: we would negotiate and then refuse the handshake.
                assert_eq!(supported_versions, vec![4, 5, 6, 7, 8, 9]);
            }
            _ => panic!("expected VersionRequest"),
        }
    }

    #[test]
    fn test_process_compatible_request() {
        // [1, 2] is now below the floor: the pre-U10 build answered v2 here and
        // the handshake gate then refused it. An honest reject is the fix.
        let response = process_version_request(&[1, 2]).unwrap();
        match response {
            Message::VersionReject { .. } => {}
            _ => panic!("expected VersionReject for a below-floor peer"),
        }
    }

    #[test]
    fn test_process_v3_request() {
        // v3 is below the floor too (see above) — same reasoning.
        let response = process_version_request(&[2, 3]).unwrap();
        match response {
            Message::VersionReject { .. } => {}
            _ => panic!("expected VersionReject for a v3 peer"),
        }
    }

    #[test]
    fn test_process_floor_request_is_accepted() {
        // The floor itself must still be selectable, or raising it would have
        // broken exactly the peers it is meant to allow.
        //
        // Derived from the constants rather than a hardcoded ladder list: this
        // test previously enumerated `[4, 5, 6, 7, 8]`, so a version bump failed
        // here for a reason that had nothing to do with the floor — the peer's
        // offer simply no longer reached our version. Keeping it derived means a
        // bump cannot break the floor assertion again.
        let offered: Vec<u32> = (MIN_PROTOCOL_VERSION..=PROTOCOL_VERSION).collect();
        let response = process_version_request(&offered).unwrap();
        match response {
            Message::VersionResponse { selected_version } => {
                assert_eq!(selected_version, PROTOCOL_VERSION);
            }
            _ => panic!("expected VersionResponse"),
        }
    }

    #[test]
    fn test_process_incompatible_request() {
        let response = process_version_request(&[99, 100]).unwrap();
        match response {
            Message::VersionReject { .. } => {}
            _ => panic!("expected VersionReject"),
        }
    }

    /// Every pair of peer maxima, each side as initiator, settles on the lower
    /// maximum: the highest version both implement.
    #[test]
    fn test_every_pair_of_maxima_settles_on_the_highest_common_version() {
        let mut cases = 0;
        for initiator_max in MIN_PROTOCOL_VERSION..=PROTOCOL_VERSION {
            for responder_max in MIN_PROTOCOL_VERSION..=PROTOCOL_VERSION {
                let offered = supported_versions(initiator_max);
                let selected_version = select_version(&offered, responder_max)
                    .unwrap_or_else(|| panic!("v{initiator_max} -> v{responder_max} rejected"));
                let agreed = process_version_response(
                    &offered,
                    &Message::VersionResponse { selected_version },
                )
                .unwrap();
                assert_eq!(
                    agreed,
                    initiator_max.min(responder_max),
                    "initiator v{initiator_max}, responder v{responder_max}"
                );
                assert_eq!(
                    agreed,
                    negotiate_version(initiator_max, responder_max).unwrap()
                );
                cases += 1;
            }
        }
        assert_eq!(cases, 36);
    }

    #[test]
    fn test_response_accepts_each_offered_version() {
        let offered = supported_versions(PROTOCOL_VERSION);
        for &selected_version in &offered {
            let response = Message::VersionResponse { selected_version };
            assert_eq!(
                process_version_response(&offered, &response).unwrap(),
                selected_version
            );
        }
    }

    #[test]
    fn test_response_refuses_a_version_that_was_not_offered() {
        // A subset, so that supported versions can be missing from the offer.
        for selected_version in [0, 3, 5, 7, 9, 10, u32::MAX] {
            let response = Message::VersionResponse { selected_version };
            match process_version_response(&[4, 6, 8], &response) {
                Err(ProtocolError::VersionMismatch { remote, .. }) => {
                    assert_eq!(remote, selected_version);
                }
                other => panic!("v{selected_version}: expected VersionMismatch, got {other:?}"),
            }
        }
        let response = Message::VersionResponse {
            selected_version: PROTOCOL_VERSION,
        };
        assert!(process_version_response(&[], &response).is_err());
    }

    #[test]
    fn test_response_refuses_an_unsupported_version_even_if_offered() {
        for selected_version in [MIN_PROTOCOL_VERSION - 1, PROTOCOL_VERSION + 1] {
            let response = Message::VersionResponse { selected_version };
            assert!(process_version_response(&[selected_version], &response).is_err());
        }
    }

    #[test]
    fn test_response_refuses_reject_and_other_messages() {
        let offered = supported_versions(PROTOCOL_VERSION);
        let reject = Message::VersionReject {
            reason: "peer text".to_string(),
        };
        match process_version_response(&offered, &reject) {
            Err(ProtocolError::HandshakeFailed(msg)) => assert!(!msg.contains("peer text")),
            other => panic!("expected HandshakeFailed, got {other:?}"),
        }
        assert!(matches!(
            process_version_response(&offered, &version_request()),
            Err(ProtocolError::InvalidMessage(_))
        ));
    }
}
