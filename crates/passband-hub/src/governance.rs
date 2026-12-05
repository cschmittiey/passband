// SPDX-License-Identifier: AGPL-3.0-only

//! Governance-head fencing (RFC 003 §1.3, `REQ-SYN-09`).
//!
//! Every write acknowledgement a Hub sends names the governance head it
//! believed current, so a client can reject an ack from a Hub that has been
//! deposed. The other half of the rule is here: a Hub that *sees* a newer
//! governance head which does not name it must stop accepting writes for that
//! Space.
//!
//! Two things are deliberately separate:
//!
//! * the **head** (a `NodeId`, opaque to this module),
//! * the **set of Hub URLs the head names** (RFC 001 §4 `active_hubs`), and
//! * **this Hub's own URL**, which is configuration, not protocol.
//!
//! Fencing is inert when a Hub does not know its own URL (a local single-space
//! deployment, or a test): it still reports the head on every ack, it just has
//! no basis for deciding that the head excludes it. That is why
//! [`WriteFence::check`] takes `Option<&str>` rather than assuming one.

use passband_proto::NodeId;

/// A governance head as this Hub understands it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernanceHead {
    /// Content address of the newest verified governance node.
    pub node_id: NodeId,
    /// `GovernancePayload::active_hubs`, verbatim (URLs).
    pub active_hubs: Vec<String>,
}

impl GovernanceHead {
    /// Builds a head from a verified governance node's payload.
    #[must_use]
    pub fn new(node_id: NodeId, active_hubs: Vec<String>) -> Self {
        Self {
            node_id,
            active_hubs,
        }
    }

    /// Whether this head names `hub_url` as an Active Hub for the Space.
    ///
    /// Compared after trimming a single trailing `/`, because operators write
    /// both `https://hub.example` and `https://hub.example/` and a failover is
    /// not an excuse to match on string luck. The comparison stays exact
    /// otherwise: no scheme, case, port, or path normalization.
    #[must_use]
    pub fn names(&self, hub_url: &str) -> bool {
        let want = hub_url.strip_suffix('/').unwrap_or(hub_url);
        self.active_hubs
            .iter()
            .any(|candidate| candidate.strip_suffix('/').unwrap_or(candidate) == want)
    }
}

/// Why a write was refused by the fence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FenceDenial {
    /// A newer governance head exists and does not name this Hub, so this Hub
    /// is deposed for the Space (RFC 003 §1.3).
    Deposed { head: NodeId },
}

impl FenceDenial {
    /// The head the refusing Hub believes current, for the refusal message.
    #[must_use]
    pub const fn head(&self) -> NodeId {
        match self {
            Self::Deposed { head } => *head,
        }
    }
}

/// A decision point that runs under the Space write lock.
///
/// Called with the head the store has *at write time* (not the one read when
/// the session opened), because the whole point of fencing is that the head
/// can change while a client is connected.
pub fn check(
    head: Option<&GovernanceHead>,
    self_url: Option<&str>,
) -> Result<Option<NodeId>, FenceDenial> {
    let Some(head) = head else {
        return Ok(None);
    };
    let Some(self_url) = self_url else {
        // No configured identity: report the head, never claim to be deposed.
        return Ok(Some(head.node_id));
    };
    if head.names(self_url) {
        Ok(Some(head.node_id))
    } else {
        Err(FenceDenial::Deposed { head: head.node_id })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(hubs: &[&str]) -> GovernanceHead {
        GovernanceHead::new(
            NodeId([9; 32]),
            hubs.iter().map(|hub| (*hub).to_owned()).collect(),
        )
    }

    #[test]
    fn a_head_naming_this_hub_allows_writes() {
        let h = head(&["https://other.example", "https://hub.example"]);
        assert_eq!(
            check(Some(&h), Some("https://hub.example")),
            Ok(Some(NodeId([9; 32])))
        );
    }

    #[test]
    fn a_trailing_slash_is_not_a_failover() {
        let h = head(&["https://hub.example/"]);
        assert_eq!(
            check(Some(&h), Some("https://hub.example")),
            Ok(Some(NodeId([9; 32])))
        );
    }

    #[test]
    fn a_newer_head_that_omits_this_hub_deposes_it() {
        let h = head(&["https://successor.example"]);
        assert_eq!(
            check(Some(&h), Some("https://hub.example")),
            Err(FenceDenial::Deposed {
                head: NodeId([9; 32])
            })
        );
    }

    #[test]
    fn an_unconfigured_hub_reports_but_never_claims_deposal() {
        let h = head(&["https://successor.example"]);
        assert_eq!(check(Some(&h), None), Ok(Some(NodeId([9; 32]))));
        assert_eq!(check(None, Some("https://hub.example")), Ok(None));
    }

    #[test]
    fn matching_is_exact_beyond_the_trailing_slash() {
        let h = head(&[
            "https://HUB.example",
            "http://hub.example",
            "https://hub.example:8443",
        ]);
        assert!(!h.names("https://hub.example"));
    }
}
