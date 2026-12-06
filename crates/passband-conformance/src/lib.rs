//! The project oracle (RFC 007 §4).
//!
//! Every invariant the RFCs demand is checked here against the real crates, so
//! a green `cargo test -p passband-conformance` is a claim about behaviour, not
//! about intent. Today it verifies the single-home partition (REQ-DAG-01) and
//! connectivity (REQ-DAG-02) over a claimed ownership map, plus the 1 Mbps
//! framing budget, and it runs the exhaustive op-sequence sweep
//! ([`dag_sweep`], REQ-DAG-05) that re-checks REQ-DAG-01..04/06/07/08/11 after
//! every step. CBOR golden vectors and the crypto suite land with M1-03.

use std::collections::{BTreeMap, BTreeSet};

use passband_dag::Dag;
use passband_proto::NodeId;

pub mod dag_sweep;

pub use dag_sweep::{
    Op, OpCoverage, RawPost, Resolver, SweepReport, Violation, stale_ledger_rows, sweep, sweep_with,
};

/// A *claimed* ownership partition over the DAG (RFC 001 §3).
///
/// Hubs and clients hold such a claim in storage; this type exists so the
/// conformance harness can check that claim against graph shape. Origins are
/// tracked explicitly because `Name` legitimately seats a carved run root in a
/// new topic while its parent stays behind (RFC 001 §3.3, §3.4).
#[derive(Debug, Clone, Default)]
pub struct Partition {
    homes: BTreeMap<NodeId, String>,
    origins: BTreeSet<NodeId>,
}

impl Partition {
    /// Creates an empty claim.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that `node` is owned by `topic`.
    pub fn set_home(&mut self, node: NodeId, topic: impl Into<String>) {
        self.homes.insert(node, topic.into());
    }

    /// Marks `node` as an origin (carve root) of its home topic.
    pub fn mark_origin(&mut self, node: NodeId) {
        self.origins.insert(node);
    }

    /// Home topic of `node`, if the claim covers it.
    #[must_use]
    pub fn home(&self, node: &NodeId) -> Option<&str> {
        self.homes.get(node).map(String::as_str)
    }

    /// Returns `true` when `node` is an origin of its home topic.
    #[must_use]
    pub fn is_origin(&self, node: &NodeId) -> bool {
        self.origins.contains(node)
    }

    /// Nodes that no topic claims (REQ-DAG-01 gaps).
    #[must_use]
    pub fn unowned(&self, dag: &Dag) -> Vec<NodeId> {
        dag.topological_order()
            .into_iter()
            .filter(|node| !self.homes.contains_key(node))
            .collect()
    }

    /// Non-origin nodes with no parent in their own topic (REQ-DAG-02).
    ///
    /// Origin nodes are exempt: a carve root's parent belongs to the topic the
    /// run was carved out of, by design.
    #[must_use]
    pub fn disconnected(&self, dag: &Dag) -> Vec<NodeId> {
        dag.topological_order()
            .into_iter()
            .filter(|node| {
                if self.is_origin(node) {
                    return false;
                }
                let (Some(home), Some(parents)) = (self.home(node), dag.parents_of(node)) else {
                    return false;
                };
                if parents.is_empty() {
                    return false;
                }
                !parents.iter().any(|parent| self.home(parent) == Some(home))
            })
            .collect()
    }

    /// REQ-DAG-01: every reachable node is claimed by exactly one topic.
    ///
    /// One map entry per node makes "at most one" structural, so the check
    /// reduces to "at least one".
    ///
    /// # Errors
    ///
    /// Returns a message naming every unclaimed node.
    // r[impl req-dag-01]
    pub fn check_single_home(&self, dag: &Dag) -> Result<(), String> {
        let unowned = self.unowned(dag);
        if unowned.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "REQ-DAG-01: {} node(s) have no home: {unowned:?}",
                unowned.len()
            ))
        }
    }

    /// REQ-DAG-02: every non-origin node shares a topic with at least one parent.
    ///
    /// # Errors
    ///
    /// Returns a message naming every stranded node.
    // r[impl req-dag-02]
    pub fn check_connectivity(&self, dag: &Dag) -> Result<(), String> {
        let disconnected = self.disconnected(dag);
        if disconnected.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "REQ-DAG-02: {} node(s) are stranded outside their topic: {disconnected:?}",
                disconnected.len()
            ))
        }
    }
}

/// Bytes a frame header costs before payload (length prefix + version/kind tag).
pub const FRAME_HEADER_BYTES: usize = 8;

/// Largest payload that fits a frame inside `budget_bytes`.
// r[related req-syn-03]
#[must_use]
pub const fn payload_budget(budget_bytes: usize) -> usize {
    budget_bytes.saturating_sub(FRAME_HEADER_BYTES)
}

/// The 1 Mbps cell-link budget used by the link simulator (RFC 007 §4).
///
/// This module is the *model*: the profile constants plus [`LinkModel`], which
/// `passband-core`'s `REQ-SYN-03` tests drive against a real engine. It is a
/// transfer-time model (one RTT per request/response plus bytes at the
/// controller's goodput), not a packet simulator, and it records which
/// congestion controller it assumed because the budget only holds for one of
/// them (RFC 003 §6 budget note).
// r[related req-syn-03] The model, not the measurement: `impl`/`verify` live in
// passband-core, which runs a real hydrate against it.
pub mod link_budget {
    /// Simulated link capacity in bits per second.
    pub const LINK_BPS: u64 = 1_000_000;
    /// Simulated round-trip time in milliseconds.
    pub const RTT_MS: u64 = 150;
    /// Simulated packet loss, in percent.
    pub const LOSS_PERCENT: u8 = 2;

    /// Typical real-time frame budget: one 100 ms tick at [`LINK_BPS`].
    pub const TICK_BUDGET_BYTES: usize = (LINK_BPS / 8 / 10) as usize;
    /// Simulated uplink capacity in bits per second (`REQ-SYN-03`).
    pub const UPLINK_BPS: u64 = 512_000;
    /// TCP maximum segment size the loss-based model assumes.
    pub const MSS_BYTES: u64 = 1_460;

    /// The congestion controller a timed run assumed. `REQ-SYN-03` requires
    /// the harness to record it, because the budget only holds for one of
    /// them (RFC 003 §6, budget note).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum CongestionController {
        /// A rate-based controller (BBR-style) that keeps the pipe full and
        /// loses only the dropped packets' share of capacity.
        RateBased,
        /// A loss-based controller (Reno/CUBIC), capped by the Mathis et al.
        /// steady-state bound `MSS / RTT / sqrt(p)` (constant `C = 1`, the
        /// conservative figure the RFC 003 budget note uses).
        LossBased,
    }

    /// A byte-level model of the `REQ-SYN-03` cell link.
    ///
    /// This is a transfer-time model, not a packet simulator: each exchange
    /// costs one RTT plus its bytes at the controller's goodput in each
    /// direction. It is enough to time a sync loop against the budget without
    /// sleeping, and it is explicit about which controller it assumed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct LinkModel {
        /// Downlink capacity in bits per second.
        pub down_bps: u64,
        /// Uplink capacity in bits per second.
        pub up_bps: u64,
        /// Round-trip time in milliseconds.
        pub rtt_ms: u64,
        /// Random packet loss, in percent.
        pub loss_percent: u8,
        /// Controller assumed for goodput.
        pub controller: CongestionController,
    }

    impl LinkModel {
        /// The `REQ-SYN-03` profile: 1 Mbps / 512 kbps / 150 ms / 2 %.
        #[must_use]
        pub const fn cell(controller: CongestionController) -> Self {
            Self {
                down_bps: LINK_BPS,
                up_bps: UPLINK_BPS,
                rtt_ms: RTT_MS,
                loss_percent: LOSS_PERCENT,
                controller,
            }
        }

        /// Sustained goodput in bytes per second over a link of `bps`.
        #[must_use]
        pub fn goodput_bytes_per_s(&self, bps: u64) -> f64 {
            let line = bps as f64 / 8.0;
            let loss = f64::from(self.loss_percent) / 100.0;
            match self.controller {
                CongestionController::RateBased => line * (1.0 - loss),
                CongestionController::LossBased => {
                    let rtt_s = self.rtt_ms as f64 / 1_000.0;
                    let mathis = MSS_BYTES as f64 / rtt_s / loss.sqrt();
                    line.min(mathis)
                },
            }
        }

        /// Milliseconds one request/response exchange takes: one RTT plus
        /// serialization in each direction.
        #[must_use]
        pub fn exchange_ms(&self, up_bytes: usize, down_bytes: usize) -> f64 {
            self.rtt_ms as f64
                + up_bytes as f64 * 1_000.0 / self.goodput_bytes_per_s(self.up_bps)
                + down_bytes as f64 * 1_000.0 / self.goodput_bytes_per_s(self.down_bps)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> NodeId {
        NodeId::from_bytes([byte; 32])
    }

    fn three_node_dag() -> Dag {
        let mut dag = Dag::new();
        dag.insert(id(1), vec![]).expect("root");
        dag.insert(id(2), vec![id(1)]).expect("reply");
        dag.insert(id(3), vec![id(2)]).expect("nested reply");
        dag
    }

    // r[verify req-dag-01]
    #[test]
    fn single_home_partition_holds_for_correct_ownership() {
        let dag = three_node_dag();
        let mut partition = Partition::new();
        for node in [id(1), id(2), id(3)] {
            partition.set_home(node, "general");
        }

        assert!(partition.check_single_home(&dag).is_ok());
        assert!(partition.check_connectivity(&dag).is_ok());
        assert_eq!(partition.home(&id(2)), Some("general"));
        assert!(!partition.is_origin(&id(2)));
    }

    // r[verify req-dag-01]
    #[test]
    fn unclaimed_nodes_break_req_dag_01() {
        let dag = three_node_dag();
        let mut partition = Partition::new();
        partition.set_home(id(1), "general");
        partition.set_home(id(2), "general");

        assert_eq!(partition.unowned(&dag), vec![id(3)]);
        let error = partition
            .check_single_home(&dag)
            .expect_err("node 3 is unowned");
        assert!(error.starts_with("REQ-DAG-01"), "{error}");
    }

    // r[verify req-dag-02]
    #[test]
    fn stranded_non_origin_node_breaks_req_dag_02() {
        let dag = three_node_dag();
        let mut partition = Partition::new();
        partition.set_home(id(1), "general");
        partition.set_home(id(2), "general");
        partition.set_home(id(3), "side-thread");

        assert!(
            partition.check_single_home(&dag).is_ok(),
            "one home per node"
        );
        assert_eq!(partition.disconnected(&dag), vec![id(3)]);
        assert!(partition.check_connectivity(&dag).is_err());
    }

    // r[verify req-dag-02]
    #[test]
    fn a_carved_origin_may_leave_its_parent_behind() {
        let dag = three_node_dag();
        let mut partition = Partition::new();
        partition.set_home(id(1), "general");
        partition.set_home(id(2), "general");
        partition.set_home(id(3), "side-thread");
        partition.mark_origin(id(3));

        assert!(
            partition.check_connectivity(&dag).is_ok(),
            "carve roots are exempt from REQ-DAG-02"
        );
    }

    // r[verify req-dag-02]
    #[test]
    fn merge_node_joins_through_any_shared_parent() {
        let mut dag = Dag::new();
        dag.insert(id(1), vec![]).expect("root");
        dag.insert(id(2), vec![id(1)]).expect("left");
        dag.insert(id(3), vec![id(1)]).expect("carved right branch");
        dag.insert(id(4), vec![id(2), id(3)]).expect("merge");

        let mut partition = Partition::new();
        partition.set_home(id(1), "general");
        partition.set_home(id(2), "general");
        partition.set_home(id(3), "side");
        partition.mark_origin(id(3));
        partition.set_home(id(4), "side");

        assert!(partition.check_single_home(&dag).is_ok());
        assert!(
            partition.check_connectivity(&dag).is_ok(),
            "a merge inherits home from whichever parent it continues (RFC 001 §3.2)"
        );
    }

    #[test]
    fn frame_budget_reserves_header_space() {
        assert_eq!(payload_budget(64), 64 - FRAME_HEADER_BYTES);
        assert_eq!(payload_budget(4), 0, "saturating, not wrapping");

        let tick = link_budget::TICK_BUDGET_BYTES;
        assert_eq!(tick, 12_500);
        assert!(
            payload_budget(tick) > 12_000,
            "a 1 Mbps link must fit kilobyte frames per tick"
        );
    }
}
