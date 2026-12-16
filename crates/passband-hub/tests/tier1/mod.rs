// SPDX-License-Identifier: AGPL-3.0-only
#![allow(dead_code)]

//! The sealed Tier 1 reader fixture (RFC 008 §4.1.1, `REQ-RDR-10`).
//!
//! Two halves, deliberately unequal:
//!
//! * [`fixture`] **reads** `crates/passband-hub/testdata/tier1/`. It is what the
//!   acceptance suite and any timing harness use, and it never generates or
//!   re-signs anything.
//! * [`generator`] **produces** that tree. It is the one place a fixture byte can
//!   change, and the tests never call it — only
//!   `cargo run -p passband-hub --example seal_tier1_fixture`.

pub mod fixture;
pub mod generator;
pub mod hub;
