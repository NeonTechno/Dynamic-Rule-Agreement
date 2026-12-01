//! Policy-driven, authenticated rule selection.
//!
//! Selection is a three-way intersection: local registry, local security
//! policy, and the peer's advertised capabilities. Candidate ordering is
//! canonical (sorted by identifier, then version) so the only remaining degree
//! of freedom is a CSPRNG index choice that is later bound into the signed
//! handshake transcript. Unknown identifiers from the peer are tolerated in the
//! advertisement (heterogeneous peers are normal) but can never be selected,
//! and a peer selecting a rule it did not advertise is rejected as a
//! substitution attempt by the protocol layer.

use rand_core::RngCore;
use std::collections::BTreeSet;

use crate::error::DraError;
use crate::rules::registry::{RuleCapability, RuleRegistry};

/// Signature algorithms a peer may offer or accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SigAlgorithm {
    Ed25519 = 1,
}

impl SigAlgorithm {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(value: u8) -> Result<Self, DraError> {
        match value {
            1 => Ok(SigAlgorithm::Ed25519),
            _ => Err(DraError::UnsupportedAlgorithm),
        }
    }
}

/// Local security policy constraining negotiation.
#[derive(Debug, Clone)]
pub struct SelectionPolicy {
    /// Rule identifiers this peer is willing to negotiate.
    pub allowed_rules: BTreeSet<u16>,
    /// Signature algorithms this peer accepts, in preference order.
    pub sig_algorithms: Vec<SigAlgorithm>,
    /// Whether deprecated families may be selected.
    pub allow_deprecated: bool,
    /// Protocol versions this peer supports, in preference order.
    pub protocol_versions: Vec<u16>,
    /// Lifetime granted to challenges this peer issues.
    pub challenge_ttl_seconds: u64,
}

impl SelectionPolicy {
    /// Policy permitting every standard family at the given protocol version.
    pub fn permissive(protocol_versions: &[u16]) -> Self {
        Self {
            allowed_rules: BTreeSet::from([1, 2, 3, 4, 5, 6]),
            sig_algorithms: vec![SigAlgorithm::Ed25519],
            allow_deprecated: false,
            protocol_versions: protocol_versions.to_vec(),
            challenge_ttl_seconds: 60,
        }
    }
}

/// Peer capabilities extracted from a ClientHello or ServerHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCapabilities {
    pub protocol_versions: Vec<u16>,
    pub rules: Vec<RuleCapability>,
    pub sig_algorithms: Vec<SigAlgorithm>,
}

/// The outcome of negotiation, bound into every later handshake signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agreement {
    pub protocol_version: u16,
    pub rule: RuleCapability,
    pub sig_algorithm: SigAlgorithm,
}

/// Negotiate a rule, protocol version, and signature algorithm.
///
/// Candidates are ordered canonically before the CSPRNG picks one, so the
/// selection is unauthenticated randomness bound later by transcript
/// signatures — never a covert channel for rule substitution.
pub fn negotiate(
    registry: &RuleRegistry,
    policy: &SelectionPolicy,
    peer: &PeerCapabilities,
    rng: &mut impl RngCore,
) -> Result<Agreement, DraError> {
    let protocol_version = pick_protocol_version(policy, peer)?;
    let sig_algorithm = pick_sig_algorithm(policy, peer)?;
    let rule = pick_rule(registry, policy, peer, rng)?;
    Ok(Agreement {
        protocol_version,
        rule,
        sig_algorithm,
    })
}

fn pick_protocol_version(
    policy: &SelectionPolicy,
    peer: &PeerCapabilities,
) -> Result<u16, DraError> {
    let peer_versions: BTreeSet<u16> = peer.protocol_versions.iter().copied().collect();
    policy
        .protocol_versions
        .iter()
        .copied()
        .find(|v| peer_versions.contains(v))
        .ok_or(DraError::IncompatiblePeer)
}

fn pick_sig_algorithm(
    policy: &SelectionPolicy,
    peer: &PeerCapabilities,
) -> Result<SigAlgorithm, DraError> {
    let peer_algs: BTreeSet<SigAlgorithm> = peer.sig_algorithms.iter().copied().collect();
    policy
        .sig_algorithms
        .iter()
        .copied()
        .find(|a| peer_algs.contains(a))
        .ok_or(DraError::IncompatiblePeer)
}

fn pick_rule(
    registry: &RuleRegistry,
    policy: &SelectionPolicy,
    peer: &PeerCapabilities,
    rng: &mut impl RngCore,
) -> Result<RuleCapability, DraError> {
    let mut candidates: Vec<RuleCapability> = peer
        .rules
        .iter()
        .filter(|cap| {
            registry.supports(cap.id, cap.version)
                && policy.allowed_rules.contains(&cap.id)
                && (policy.allow_deprecated || !registry.descriptor(cap.id).unwrap().deprecated)
        })
        .copied()
        .collect();
    candidates.sort();
    candidates.dedup();
    if candidates.is_empty() {
        return Err(DraError::IncompatiblePeer);
    }
    let index = random_index(rng, candidates.len());
    Ok(candidates[index])
}

/// Uniform index selection via rejection sampling over the CSPRNG output.
pub fn random_index(rng: &mut impl RngCore, len: usize) -> usize {
    debug_assert!(len > 0);
    let n = len as u64;
    let limit = u64::MAX - (u64::MAX % n);
    loop {
        let value = rng.next_u64();
        if value < limit {
            return (value % n) as usize;
        }
    }
}
