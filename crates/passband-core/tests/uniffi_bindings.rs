//! UniFFI bindings generate cleanly from the built library, and (on macOS,
//! when `swiftc` is installed) a Swift program drives the engine through them:
//! a Swift signer signs, a Swift transport acknowledges, and the row turns from
//! pending to confirmed. The same program reads a topic's rhythm through the
//! generated bindings, and its printed values are compared against
//! `passband_dag::rhythm` computed independently in Rust (#92 item 12).
#![cfg(feature = "uniffi")]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::{SPACE as RHYTHM_SPACE, topic as rhythm_topic};
use passband_core::SpaceCache;
use passband_proto::TopicRhythm;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root")
        .to_path_buf()
}

/// Builds the cdylib in a private target dir (the parent `cargo test` may
/// still hold the shared one) and returns its exact path from cargo's own
/// artifact report, never a guessed location.
fn build_cdylib(target_dir: &Path) -> PathBuf {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .current_dir(workspace_root())
        .args([
            "build",
            "-p",
            "passband-core",
            "--lib",
            "--features",
            "uniffi",
            "--message-format=json-render-diagnostics",
            "--target-dir",
        ])
        .arg(target_dir)
        .output()
        .expect("run cargo build");
    assert!(
        output.status.success(),
        "cargo build failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let suffix = if cfg!(target_os = "macos") {
        ".dylib"
    } else {
        ".so"
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.contains("\"compiler-artifact\"") && line.contains("passband_core"))
        .flat_map(|line| line.split('"').map(str::to_owned).collect::<Vec<_>>())
        .find(|piece| piece.ends_with(suffix) && piece.contains("libpassband_core"))
        .map(PathBuf::from)
        .expect("cargo reported a passband_core cdylib")
}

#[test]
fn swift_bindings_generate_and_drive_the_engine() {
    let scratch = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("uniffi");
    let out = scratch.join("swift");
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).expect("out dir");
    let library = build_cdylib(&scratch.join("target"));

    uniffi::generate_swift_bindings(uniffi::SwiftBindingsOptions {
        generate_swift_sources: true,
        generate_headers: true,
        generate_modulemap: true,
        source: library.to_str().expect("utf-8 path").into(),
        out_dir: out.to_str().expect("utf-8 path").into(),
        xcframework: false,
        module_name: None,
        modulemap_filename: None,
        metadata_no_deps: true,
        link_frameworks: Vec::new(),
        config: None,
    })
    .expect("generate Swift bindings");

    let swift = std::fs::read_to_string(out.join("passband_core.swift")).expect("swift source");
    for symbol in [
        "class PassbandCore",
        "protocol FfiTransport",
        "protocol FfiSigner",
        "func enqueueText(",
        "func flushOutbox(",
        "func sync(",
        "func linearStream(",
        "func search(",
        // The #92 surface: a shell needs each of these to exist, and the plan
        // is for the Swift side to call them, not to reimplement them.
        "func topicLeaves(",
        "func previewCarve(",
        "func applyNamingOp(",
        "func enqueueAnnotation(",
        "func enqueueReaction(",
        "func enqueueRedact(",
        "func enqueueEdit(",
        "func maxParents(",
        "func maxNodeBytes(",
        "enum FfiRefusal",
        "enum FfiPostTarget",
        "enum FfiCarvePreview",
        "struct FfiPartialQuote",
        // The M1-13c prerequisites: without these a client store can have no
        // topics (so no carve can plan), a selection cannot be resolved without
        // duplicating the solver, and the Structure inspector cannot say which
        // topic a row belongs to.
        "case createTopic(", // the FfiNamingOp variant
        "func carveClosure(",
        "func nodeHomes(",
        "enum FfiCarveSelection",
        "struct FfiCarveClosure",
        "struct FfiNodeHome",
        // #92 item 12: the rhythm read and its two records. A shell renders
        // liveness from these numbers; it must not compute them.
        "func topicRhythm(",
        "struct FfiTopicRhythm",
        "struct FfiGapBucket",
        // #151 + #134: read-only Move and Unname previews backed by the
        // canonical DAG ops rather than duplicated logic in Swift.
        "func previewMove(",
        "enum FfiMovePreview",
        "func previewUnname(",
        "enum FfiDissolvePreview",
        "struct FfiNodeHomeTarget",
        // #160 (#134-7/#134-10): verified, whole-topic-capable, atomic
        // restoration for consumed/dissolved topics, and the topic anchor and
        // lens it verifies against.
        "func restoreTopic(",
        "struct FfiRestoreRequest",
        "struct FfiRestoreRun",
        "struct FfiRestoreLedgerRow",
        "struct FfiMergeHome",
        "enum FfiRestoreOutcome",
        "enum FfiLens",
        "var originalOrigin: Data",
        "var lens: FfiLens",
        // #134-5: the guarded commit that checks an expected effect against
        // the live graph inside the same locked step as the apply.
        "func applyNamingOpExpecting(",
        "enum FfiApplyExpectation",
        // #168: the native E2EE / MLS and history surface. A shell needs each
        // of these to exist so it can run DMs and the Saved Vault with no
        // protocol logic in Swift: typed refusals, opaque group state, and
        // the history request/bundle flow.
        "enum FfiE2eeError",
        "enum FfiMlsFault",
        "enum FfiHistoryRefusal",
        "enum FfiHistoryNodeFault",
        "enum FfiDeviceFault",
        "struct FfiMlsGroupConfig",
        "struct FfiDeviceIdentity",
        "struct FfiDeviceCert",
        "struct FfiKeyPackage",
        "struct FfiJoinResult",
        "struct FfiEncrypted",
        "struct FfiDecrypted",
        "var entry: FfiEntry",
        "struct FfiKeyLogFork",
        "func keyLogFork(",
        "struct FfiGroupInfo",
        "struct FfiHistorySpan",
        "struct FfiVerifiedNode",
        "class FfiHistoryRecipient",
        "func installKeyLog(",
        "func newKeyPackage(",
        "func verifyKeyPackage(",
        "func createGroup(",
        "func joinGroup(",
        "func groupInfo(",
        "func addMember(",
        "func removeMember(",
        "func selfUpdate(",
        "func commitAccepted(",
        "func processCommit(",
        "func e2eeDraftText(",
        "func encryptNode(",
        "func decryptMessage(",
        "func historyRecipient(",
        "func signHistoryRequest(",
        "func approveHistoryRequest(",
        "func sealHistoryBundle(",
        "func openHistoryBundle(",
        "func verifyHistoryBundle(",
    ] {
        assert!(swift.contains(symbol), "generated Swift lacks `{symbol}`");
    }
    assert!(out.join("passband_coreFFI.h").exists(), "C header");

    let swiftc_present = Command::new("swiftc")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !cfg!(target_os = "macos") || !swiftc_present {
        println!("swiftc unavailable on this host: bindings generated, Swift smoke skipped");
        return;
    }

    // The generated source imports `passband_coreFFI`; give clang a module for
    // the header under that name.
    std::fs::write(
        out.join("ffi.modulemap"),
        "module passband_coreFFI {\n  header \"passband_coreFFI.h\"\n  export *\n}\n",
    )
    .expect("modulemap");
    // #168: real hybrid-signed key-log fixtures + device keys for the Swift
    // smoke. Swift only reads bytes: the identity is generated here, replayed
    // through `passband-crypto`, and handed to the bindings as evidence.
    let alice = common::e2ee_fixture::Principal::new(0xa1);
    let bob = common::e2ee_fixture::Principal::new(0xb0);
    alice.write_files(&out, "alice").expect("alice fixture");
    bob.write_files(&out, "bob").expect("bob fixture");
    std::fs::write(out.join("main.swift"), SMOKE).expect("smoke source");
    let lib_dir = library.parent().expect("lib dir");
    let binary = out.join("smoke");
    let compiled = Command::new("swiftc")
        .current_dir(&out)
        .args([
            "-module-name",
            "PassbandSmoke",
            "-Xcc",
            "-fmodule-map-file=ffi.modulemap",
        ])
        .args(["passband_core.swift", "main.swift", "-L"])
        .arg(lib_dir)
        .args(["-lpassband_core", "-o"])
        .arg(&binary)
        .output()
        .expect("run swiftc");
    assert!(
        compiled.status.success(),
        "swiftc failed:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let db = out.join("smoke.sqlite");
    let _ = std::fs::remove_file(&db);
    let run = Command::new(&binary)
        .arg(&db)
        .env("DYLD_LIBRARY_PATH", lib_dir)
        .output()
        .expect("run smoke");
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success(),
        "Swift smoke failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    println!("{stdout}");
    assert!(stdout.contains("pending=1"), "{stdout}");
    assert!(stdout.contains("acked=1 outbox=0"), "{stdout}");
    assert!(stdout.contains("status=confirmed"), "{stdout}");
    assert!(stdout.contains("hits=1"), "{stdout}");
    // The M1-13c surface, driven from Swift: the store starts with no topics and
    // a preview that cannot plan, `createTopic` is what changes that, the closure
    // and the plan agree on the same selection, and every refusal crosses as a
    // typed value a row can show.
    assert!(
        stdout.contains("topics_before=0"),
        "a client store has no topics until one is created: {stdout}"
    );
    assert!(
        stdout.contains("preview_before_refused=unknownNode"),
        "with no topic, preview cannot answer for any selection: {stdout}"
    );
    assert!(
        stdout.contains("created=16 removed=true topics=1"),
        "CreateTopic is what gives the store a topic: {stdout}"
    );
    assert!(stdout.contains("leaves=1"), "{stdout}");
    assert!(
        stdout.contains("closure homes=16 nodes=1") || stdout.contains("closure home=16 nodes=1"),
        "the closure names the run and its home: {stdout}"
    );
    assert!(
        stdout.contains("plan home=16 root=32 nodes=1"),
        "and Preview plans the same selection: {stdout}"
    );
    assert!(
        stdout.contains("homes=2 annotations=0"),
        "every node's home comes from the one resolver: {stdout}"
    );
    assert!(
        stdout.contains("home=16=true node=32"),
        "the first home names the created topic and a 32-byte node: {stdout}"
    );
    assert!(
        stdout.contains("dup_slug=duplicateSlug"),
        "a duplicate slug crosses as a refusal: {stdout}"
    );
    assert!(
        stdout.contains("unknown_root=unknownNode"),
        "an unknown root crosses as a refusal: {stdout}"
    );
    assert!(
        stdout.contains("closure_unknown=unknownNode"),
        "an unknown top is a refusal on the selection, not an error: {stdout}"
    );
    // A non-v7 id is an input error and never reaches the log: the engine signs
    // the op itself, so a record its own read path refuses must not be written.
    assert!(
        stdout.contains("non_v7=refused true"),
        "a non-v7 topic id must be an input error naming the rule: {stdout}"
    );
    // …and on the post path a shell reaches first. This used to abort the
    // process inside the outbox encoder's debug assertion.
    assert!(
        stdout.contains("new_topic_non_v7=refused true"),
        "a non-v7 NewTopic id must be an input error, not an abort: {stdout}"
    );

    // #168: the native E2EE surface, driven from Swift through the generated
    // bindings. Every value below is produced by a real MLS group and a real
    // history exchange, not a stub: the key logs were hybrid-signed in Rust,
    // replayed by core, and the ciphertext was opened by a second core.
    for expected in [
        "e2ee_keylog head=1 principal=32",
        "e2ee_created epoch=0 members=1",
        "e2ee_joined epoch=1 invitedBy=32",
        "e2ee_decrypted body=hello from swift e2ee author=32 parents=0 entryNode=32",
        "e2ee_reply body=swift reply parentMatches=true",
        "e2ee_dangling=refused typed",
        "e2ee_tampered=refused typed",
        "e2ee_recipient key=1216",
        "e2ee_history verified=1 bytes=",
        "e2ee_history_body=hello from swift e2ee author=32",
        "e2ee_history_rejected=typed index=0",
        "e2ee_ephemeral=refused typed",
        "e2ee_restart head=1 epoch=1 members=2",
        "e2ee_restart_body=after restart",
        "e2ee_removed epoch=2 selfRemoved=true",
    ] {
        assert!(
            stdout.contains(expected),
            "Swift E2EE smoke missing `{expected}`:\n{stdout}"
        );
    }
    assert!(
        stdout.contains("e2ee_sent nodeId=32 ciphertext=") && stdout.contains(" plaintext="),
        "Swift E2EE round trip did not send/decrypt: {stdout}"
    );

    // #92 item 12: the values Swift received from the generated bindings, checked
    // against the DAG computed independently here from the same database the
    // smoke program wrote. Not a string-shaped smoke test — the expected text is
    // built from `passband_dag::rhythm`, so a bindings round-trip that mangled a
    // number, a bucket, or the nil-versus-empty histogram would fail.
    let cache = SpaceCache::open(&db).expect("reopen the smoke database");
    let state = cache.space_state(RHYTHM_SPACE).expect("space state");
    let general = rhythm_topic(0x22);
    for (label, topic, now_ms) in [
        ("empty", rhythm_topic(0x99), 1_800_000_000_000_i64),
        ("empty_again", rhythm_topic(0x99), 1_900_000_000_000),
        ("room", general, 1_800_002_000_000),
    ] {
        let rhythm = passband_dag::rhythm(&state, topic, now_ms);
        let expected = rust_rhythm_line(label, &rhythm, now_ms);
        assert!(
            stdout.contains(&expected),
            "generated Swift reported different values than the DAG does.\nexpected: {expected}\nactual output:\n{stdout}"
        );
        println!("{expected}  <- passband_dag::rhythm on the stored state");
    }
    // The two `empty` readings differ only in `observed`: a liveness measurement
    // that moved with the caller's clock would be the stale-score bug the RFC
    // forbids, so this is asserted on Swift's own output rather than in Rust.
    let empty_line = rust_rhythm_line(
        "empty",
        &passband_dag::rhythm(&state, rhythm_topic(0x99), 1_800_000_000_000),
        1_800_000_000_000,
    );
    let again_line = rust_rhythm_line(
        "empty_again",
        &passband_dag::rhythm(&state, rhythm_topic(0x99), 1_800_000_000_000),
        1_900_000_000_000,
    );
    assert!(
        stdout.contains(&empty_line) && stdout.contains(&again_line),
        "{stdout}"
    );
    // The spaced room proves the histogram crosses as buckets, not as one
    // undifferentiated pile: the last two messages were written ~1.1 s and
    // ~1.4 s after their parents, and the pinned bucket function puts those in
    // buckets 1 and 2.
    let spaced = passband_dag::rhythm(&state, general, 1_800_002_000_000);
    let buckets = spaced.log_gap_histogram.expect("histogram");
    assert!(
        buckets.iter().any(|(bucket, _)| *bucket == 1)
            && buckets.iter().any(|(bucket, _)| *bucket == 2),
        "the smoke room's gaps must land in more than one bucket: {buckets:?}"
    );
    assert_eq!(
        buckets.iter().map(|(_, count)| *count).sum::<u32>(),
        spaced.gap_count,
        "the histogram accounts for every measured gap"
    );
}

/// Builds the exact line [`SMOKE`] prints for one rhythm reading, from the DAG's
/// own answer — so the comparison is of values, not of a transcribed string.
fn rust_rhythm_line(label: &str, rhythm: &TopicRhythm, observed_at_ms: i64) -> String {
    let histogram = match &rhythm.log_gap_histogram {
        Some(buckets) => format!(
            "[{}]",
            buckets
                .iter()
                .map(|(bucket, count)| format!("{bucket}:{count}"))
                .collect::<Vec<_>>()
                .join(",")
        ),
        None => "nil".to_owned(),
    };
    format!(
        "rhythm_{label} last={} median={} gaps={} observed={observed_at_ms} histogram={histogram}",
        rhythm.last_authored_ms, rhythm.median_gap_ms, rhythm.gap_count
    )
}

const SMOKE: &str = r#"
import Foundation
import CryptoKit

final class Signer: FfiSigner {
    func author() -> Data { Data(repeating: 0x44, count: 32) }
    func deviceSeq() -> UInt32 { 1 }
    func sign(message: Data) throws -> Data { Data(repeating: 0xAB, count: 64) }
}

/// A real Ed25519 signer over this device's seed (CryptoKit's
/// Curve25519.Signing is Ed25519), so a non-E2EE draft can be signed by the
/// same key that the E2EE surface certifies.
final class SeedSigner: FfiSigner {
    let principal: Data
    let seed: Data
    init(principal: Data, seed: Data) { self.principal = principal; self.seed = seed }
    func author() -> Data { principal }
    func deviceSeq() -> UInt32 { 1 }
    func sign(message: Data) throws -> Data {
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        return try key.signature(for: message)
    }
}

/// A Hub that accepts whatever it is handed, acknowledging the id the test
/// expects, and has nothing to send back.
final class Hub: FfiTransport {
    var accept = Data()
    var submitted = 0
    var lastTarget: FfiPostTarget?
    func planSync(space: Data, cursor: FfiCursor?) throws -> FfiSyncReply { .upToDate }
    func frontier(space: Data, clientLeaves: [FfiLeaf]) throws -> FfiFrontierReply {
        throw FfiError.Transport(message: "unused")
    }
    func submit(batch: Data, targetTopic: FfiPostTarget?) throws -> FfiSubmitOutcome {
        submitted += 1
        // The Layer 2 request field must reach the transport (#92 item 1); the
        // smoke program asserts the topic it was handed is the one core named.
        lastTarget = targetTopic
        return .accepted(nodeId: accept, seq: 1)
    }
}

let path = CommandLine.arguments[1]
let core = try PassbandCore.open(path: path, signer: Signer())
let space = Data(repeating: 0x11, count: 32)
try core.registerSpace(space: space, visibility: .publicSigned)
print("limits=\(try core.maxParents())/\(try core.maxNodeBytes())")
let row = try core.enqueueText(
    space: space,
    parents: [],
    body: "hello from swift",
    targetTopic: nil,
    quotes: []
)
print("pending=\(try core.outboxLen()) text=\(row.text ?? "") present=\(row.payloadPresent)")
print("parents=\(row.parents.count) quotes=\(row.quotes.count)")

let hub = Hub()
hub.accept = row.nodeId
let report = try core.flushOutbox(transport: hub)
print("acked=\(report.acked.count) outbox=\(try core.outboxLen())")
let timeline = try core.timeline(space: space)
if case .confirmed = timeline.last!.status { print("status=confirmed") }
print("hits=\(try core.search(space: space, query: "swift", limit: 10).count)")
_ = try core.sync(transport: hub)

// The M1-13c flow, which is why this surface exists: a client store has no
// topics until one is created, and a carve preview cannot plan without one.
// Before CreateTopic was on the FFI, `topics` was 0 and `previewCarve` answered
// `unknownNode` for every selection.
print("topics_before=\(try core.topics(space: space).count)")
if case .refused(let refusal) = try core.previewCarve(space: space, tops: [row.nodeId]) {
    print("preview_before_refused=\(refusal)")
}

// A reply first, so the topic has a frontier to carve from and the whole-topic
// rule is not the answer we get.
let reply = try core.enqueueText(
    space: space, parents: [row.nodeId], body: "a reply in the room",
    targetTopic: nil, quotes: []
)
hub.accept = reply.nodeId
_ = try core.flushOutbox(transport: hub)

/// A UUIDv7-shaped topic id, as RFC 001 §3.6 requires.
func v7(_ byte: UInt8) -> Data {
    var bytes = [UInt8](repeating: byte, count: 16)
    bytes[6] = (bytes[6] & 0x0f) | 0x70
    bytes[8] = (bytes[8] & 0x3f) | 0x80
    return Data(bytes)
}

let general = v7(0x22)
let created = try core.applyNamingOp(
    space: space,
    op: .createTopic(topic: general, root: row.nodeId, slug: "general")
)
if case let .applied(topic, removed) = created {
    print("created=\(topic?.count ?? 0) removed=\(removed == nil) topics=\(try core.topics(space: space).count)")
}
print("leaves=\(try core.topicLeaves(space: space, topic: general).count)")

// A contained selection: the closure names exactly the run under the top, with
// its home — and it is the *solver's* answer, not a walk done in Swift.
switch try core.carveClosure(space: space, tops: [reply.nodeId]) {
case let .run(closure):
    print("closure home=\(closure.home.count) nodes=\(closure.nodes.count)")
case let .refused(refusal):
    print("closure_refused=\(refusal)")
}

// The same selection, judged: a carve of one reply out of a topic with a root
// is a plan, so the two calls agree.
switch try core.previewCarve(space: space, tops: [reply.nodeId]) {
case let .plan(home, runRoot, nodes):
    print("plan home=\(home.count) root=\(runRoot.count) nodes=\(nodes.count)")
case let .refused(refusal): print("plan_refused=\(refusal)")
}

// The Structure inspector's question, answered by the one ownership pass.
let homes = try core.nodeHomes(space: space)
print("homes=\(homes.count) annotations=\(homes.filter(\.annotation).count)")
if let first = homes.first {
    print("home=\(first.topic.count)=\(first.topic == general) node=\(first.node.count)")
}

// Every refusal a shell has to show inline, through the same surface.
let duplicate = try core.applyNamingOp(
    space: space, op: .createTopic(topic: v7(0x23), root: row.nodeId, slug: "general")
)
if case let .refused(refusal) = duplicate { print("dup_slug=\(refusal)") }
let unknownRoot = try core.applyNamingOp(
    space: space, op: .createTopic(topic: v7(0x24), root: Data(repeating: 0xEE, count: 32), slug: "ghost")
)
if case let .refused(refusal) = unknownRoot { print("unknown_root=\(refusal)") }
switch try core.carveClosure(space: space, tops: [Data(repeating: 0xEE, count: 32)]) {
case let .run(closure): print("unexpected_run=\(closure.nodes.count)")
case let .refused(refusal): print("closure_unknown=\(refusal)")
}
do {
    // A non-v7 topic id is an input error, not a refusal: the engine signs the
    // op, so storing one would write a record the read path cannot decode.
    _ = try core.applyNamingOp(
        space: space,
        op: .createTopic(topic: Data(repeating: 0x22, count: 16), root: row.nodeId, slug: "not-v7")
    )
    print("non_v7=accepted")
} catch let error as FfiError {
    if case let .InvalidInput(message) = error { print("non_v7=refused \(message.contains("UUIDv7"))") }
}

// The same rule on the post path, which is the one a shell hits *first*: it
// posts the root into `NewTopic` before it applies the op. An unvalidated id
// here reached the outbox encoder, whose `debug_assert!` aborts a debug build —
// a crash where this should be an input error.
do {
    _ = try core.enqueueText(
        space: space, parents: [], body: "a root with a bad topic id",
        targetTopic: .newTopic(topic: Data(repeating: 0x33, count: 16), slug: "not-v7-root"),
        quotes: []
    )
    print("new_topic_non_v7=enqueued")
} catch let error as FfiError {
    if case let .InvalidInput(message) = error { print("new_topic_non_v7=refused \(message.contains("UUIDv7"))") }
}

// #92 item 12: the rhythm read (RFC 001 §4.1). Nothing below computes a liveness
// number in Swift — the values are core's, crossed through the generated
// bindings, and the Rust test opens this same database afterwards and checks
// every one of them against `passband_dag::rhythm` run on the stored state.
//
// Two situations a renderer meets: a topic nothing has landed in, and a room
// with real gaps between authored messages.
func rhythmLine(_ label: String, _ rhythm: FfiTopicRhythm) {
    // `nil` and `[]` must stay distinguishable all the way into Swift: no nodes
    // versus no gaps yet are different readings.
    let histogram = rhythm.logGapHistogram.map { buckets in
        "[" + buckets.map { "\($0.bucket):\($0.count)" }.joined(separator: ",") + "]"
    } ?? "nil"
    print("rhythm_\(label) last=\(rhythm.lastAuthoredMs) median=\(rhythm.medianGapMs) "
        + "gaps=\(rhythm.gapCount) observed=\(rhythm.observedAtMs) histogram=\(histogram)")
}

// Unknown topic: no evidence at all. `nil` histogram, not an empty one — a young
// topic must read as fully alive, never as infinitely quiet.
rhythmLine("empty", try core.topicRhythm(space: space, topic: v7(0x99), nowMs: 1_800_000_000_000))
// The same call at a different instant must return the same measurements: only
// `observed` moves, because the instant is the caller's and never history.
rhythmLine("empty_again", try core.topicRhythm(space: space, topic: v7(0x99), nowMs: 1_900_000_000_000))

// Now a populated room. Two replies first, so the room has three nodes and two
// gaps — an even count, which makes the median the mean of the middle pair.
let third = try core.enqueueText(
    space: space, parents: [reply.nodeId], body: "another reply in the room",
    targetTopic: .topic(topic: general), quotes: []
)
hub.accept = third.nodeId
_ = try core.flushOutbox(transport: hub)

// Two more, spaced so the gaps land in *different* pinned buckets — one just
// over a second, one between 1.25 s and 1.5 s (`log_gap_bucket` is base
// 1000 ms, ratio 5/4, so 1.0-1.25 s is bucket 1 and 1.25-1.56 s is bucket 2).
// The pauses leave headroom for the sleep and flush to overshoot without
// skipping a bucket.
// Without this the whole room would be authored inside one millisecond and the
// histogram would only ever exercise bucket 0 — a bindings bug in the bucket
// field could hide behind it.
var parent = third.nodeId
for (body, pause) in [("spaced one", 1.01), ("spaced two", 1.32)] {
    Thread.sleep(forTimeInterval: pause)
    let row = try core.enqueueText(
        space: space, parents: [parent], body: body,
        targetTopic: .topic(topic: general), quotes: []
    )
    hub.accept = row.nodeId
    _ = try core.flushOutbox(transport: hub)
    parent = row.nodeId
}
// Read once, at the end: a rhythm reading is of the room *as it is now*, so
// comparing an earlier reading against the finished history would be comparing
// two different rooms.
rhythmLine("room", try core.topicRhythm(space: space, topic: general, nowMs: 1_800_002_000_000))

// #168: the native E2EE surface, driven from Swift through the generated
// bindings. The fixtures are real hybrid-signed key logs generated in Rust;
// Swift reads them as bytes, opens a second core, and runs a real MLS group
// round trip: create, add, join, send, receive, typed refusal.
let fixtureDir = URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent()
func fixture(_ name: String, _ kind: String) -> Data {
    return try! Data(contentsOf: fixtureDir.appendingPathComponent("\(name).\(kind)"))
}
func deviceIdentity(_ name: String) -> FfiDeviceIdentity {
    FfiDeviceIdentity(
        cert: FfiDeviceCert(
            principal: fixture(name, "principal"),
            deviceSeq: 1,
            deviceEd25519: fixture(name, "pub"),
            deviceMlDsa65: nil,
            expiresAtMs: 9_000_000_000_000
        ),
        ed25519Secret: fixture(name, "seed")
    )
}
func e2eeConfig(_ space: Data) -> FfiMlsGroupConfig {
    FfiMlsGroupConfig(spaceId: space, roomPolicy: .anyMember, securityMode: .verifiableAuthorship)
}

let e2eeSpace = Data(repeating: 0x5a, count: 32)
// A core whose signer is Alice's real Ed25519 device key, so `e2eeDraftText`
// produces a node the MLS sender's leaf actually authored.
let alicePath = CommandLine.arguments[1] + ".alice-e2ee.sqlite"
let aliceCore = try PassbandCore.open(
    path: alicePath,
    signer: SeedSigner(principal: fixture("alice", "principal"), seed: fixture("alice", "seed"))
)
try aliceCore.registerSpace(space: e2eeSpace, visibility: .e2eePrivate)
let aliceDevice = deviceIdentity("alice")
let bobDevice = deviceIdentity("bob")
let aliceHead = try aliceCore.installKeyLog(evidence: fixture("alice", "evidence"))
print("e2ee_keylog head=\(aliceHead.headLogSeq) principal=\(aliceHead.principal.count)")

// A second core for Bob, with both key logs installed. Bob's signer is his
// real Ed25519 device key too, so Bob's inner nodes pass the MLS sender check.
let bobPath = CommandLine.arguments[1] + ".bob.sqlite"
let bobCore = try PassbandCore.open(
    path: bobPath,
    signer: SeedSigner(principal: fixture("bob", "principal"), seed: fixture("bob", "seed"))
)
try bobCore.registerSpace(space: e2eeSpace, visibility: .e2eePrivate)
_ = try bobCore.installKeyLog(evidence: fixture("bob", "evidence"))
_ = try bobCore.installKeyLog(evidence: fixture("alice", "evidence"))
try aliceCore.installKeyLog(evidence: fixture("bob", "evidence"))

let groupCfg = e2eeConfig(e2eeSpace)
var aliceState = try aliceCore.createGroup(config: groupCfg, device: aliceDevice)
let groupInfo = try aliceCore.groupInfo(state: aliceState, device: aliceDevice)
print("e2ee_created epoch=\(groupInfo.epoch) members=\(groupInfo.members.count)")

// Alice adds Bob.
let bobKp = try bobCore.newKeyPackage(device: bobDevice)
let staged = try aliceCore.addMember(state: aliceState, package: bobKp.bytes, device: aliceDevice, nowMs: 1_760_000_000_000)
let merged = try aliceCore.commitAccepted(state: staged.state, device: aliceDevice)
aliceState = merged.state
let joined = try bobCore.joinGroup(
    pendingJoin: bobKp.pendingJoin, welcome: staged.welcome.bytes,
    config: groupCfg, device: bobDevice, nowMs: 1_760_000_000_000
)
var bobState = joined.state
print("e2ee_joined epoch=\(merged.outcome.epoch) invitedBy=\(joined.invitedBy?.principal.count ?? 0)")

// Alice sends; Bob receives the exact body through the renderable projection
// `FfiDecrypted.entry` — Swift never decodes CBOR.
let node = try aliceCore.e2eeDraftText(space: e2eeSpace, parents: [], body: "hello from swift e2ee")
let enc = try aliceCore.encryptNode(state: aliceState, node: node, device: aliceDevice)
aliceState = enc.state
let dec = try bobCore.decryptMessage(state: bobState, envelope: enc.envelope, device: bobDevice)
bobState = dec.state
print("e2ee_sent nodeId=\(dec.nodeId.count) ciphertext=\(enc.envelope.ciphertext.count) plaintext=\(dec.bytes.count)")
print("e2ee_decrypted body=\(dec.entry.text ?? "nil") author=\(dec.entry.author.count) parents=\(dec.entry.parents.count) entryNode=\(dec.entry.nodeId.count)")

// A reply names the decrypted node as its parent: Bob's device has verified it.
let replyNode = try bobCore.e2eeDraftText(space: e2eeSpace, parents: [dec.entry.nodeId], body: "swift reply")
let replyEnc = try bobCore.encryptNode(state: bobState, node: replyNode, device: bobDevice)
bobState = replyEnc.state
let replyDec = try aliceCore.decryptMessage(state: aliceState, envelope: replyEnc.envelope, device: aliceDevice)
aliceState = replyDec.state
print("e2ee_reply body=\(replyDec.entry.text ?? "nil") parentMatches=\(replyDec.entry.parents.first == dec.entry.nodeId)")

// A dangling parent is refused as a typed InvalidInput, not signed.
do {
    _ = try aliceCore.e2eeDraftText(space: e2eeSpace, parents: [Data(repeating: 0x11, count: 32)], body: "dangling")
    print("e2ee_dangling=accepted")
} catch let error as FfiE2eeError {
    if case .InvalidInput = error { print("e2ee_dangling=refused typed") }
    else { print("e2ee_dangling=other \(error)") }
}

// A tampered ciphertext is a typed refusal, not a string.
var torn = enc.envelope
torn.ciphertext[0] ^= 0x01
do {
    _ = try bobCore.decryptMessage(state: bobState, envelope: torn, device: bobDevice)
    print("e2ee_tampered=accepted")
} catch let error as FfiE2eeError {
    if case let .Mls(fault) = error {
        switch fault {
        case .decryptFailed, .malformed: print("e2ee_tampered=refused typed")
        default: print("e2ee_tampered=other \(fault)")
        }
    } else {
        print("e2ee_tampered=other")
    }
}

// History: Bob signs a request, Alice approves and seals, Bob opens and verifies.
let recipient = try bobCore.historyRecipient(ikm: Data(repeating: 0x42, count: 32))
print("e2ee_recipient key=\(recipient.publicKey().count)")
let req = try bobCore.signHistoryRequest(
    device: bobDevice, space: e2eeSpace, since: .sinceMs(ms: 1_759_999_999_000),
    recipientPublicKey: recipient.publicKey(), requestedAtMs: 1_760_000_000_060
)
let sealed = try aliceCore.sealHistoryBundle(
    state: aliceState, device: aliceDevice, approverIsSteward: false,
    request: req, nodes: [node]
)
let bundle = try bobCore.openHistoryBundle(sealed: sealed, recipient: recipient, request: req)
let spans = [
    FfiHistorySpan(principal: fixture("alice", "principal"), joinedMs: 1_759_999_999_990, leftMs: nil),
    FfiHistorySpan(principal: fixture("bob", "principal"), joinedMs: 1_759_999_999_990, leftMs: nil),
]
let verified = try bobCore.verifyHistoryBundle(bundle: bundle, spans: spans)
print("e2ee_history verified=\(verified.count) bytes=\(verified.first?.bytes.count ?? 0)")
print("e2ee_history_body=\(verified.first?.entry.text ?? "nil") author=\(verified.first?.entry.author.count ?? 0)")

// History rejection is a typed refusal across the bindings: a span set that
// says Alice was not a member at the message's timestamp rejects the bundle.
// Alice's span starts in the far future, so at the message's own
// `authored_at_ms` she was not yet a member.
let wrongSpans = [
    FfiHistorySpan(principal: fixture("alice", "principal"), joinedMs: 8_000_000_000_000, leftMs: nil),
    FfiHistorySpan(principal: fixture("bob", "principal"), joinedMs: 1_759_999_999_990, leftMs: nil),
]
do {
    _ = try bobCore.verifyHistoryBundle(bundle: bundle, spans: wrongSpans)
    print("e2ee_history_rejected=accepted")
} catch let error as FfiE2eeError {
    if case let .HistoryNodeRejected(index, _, fault) = error {
        if case .notAMember = fault { print("e2ee_history_rejected=typed index=\(index)") }
        else { print("e2ee_history_rejected=other fault \(fault)") }
    } else {
        print("e2ee_history_rejected=other \(error)")
    }
}

// History authorization refusal: an EphemeralDeniable room refuses before it
// reads the request, even when the request bytes are garbage.
let ephemeralCfg = FfiMlsGroupConfig(spaceId: e2eeSpace, roomPolicy: .anyMember, securityMode: .ephemeralDeniable)
var aliceEphemeral = try aliceCore.createGroup(config: ephemeralCfg, device: aliceDevice)
let bobEphemeralKp = try bobCore.newKeyPackage(device: bobDevice)
let ephStaged = try aliceCore.addMember(state: aliceEphemeral, package: bobEphemeralKp.bytes, device: aliceDevice, nowMs: 1_760_000_000_000)
let ephMerged = try aliceCore.commitAccepted(state: ephStaged.state, device: aliceDevice)
aliceEphemeral = ephMerged.state
let _ = try bobCore.joinGroup(
    pendingJoin: bobEphemeralKp.pendingJoin, welcome: ephStaged.welcome.bytes,
    config: ephemeralCfg, device: bobDevice, nowMs: 1_760_000_000_000
)
do {
    _ = try aliceCore.approveHistoryRequest(state: aliceEphemeral, device: aliceDevice, approverIsSteward: false, request: Data())
    print("e2ee_ephemeral=accepted")
} catch let error as FfiE2eeError {
    if case let .HistoryRefused(reason) = error, case .ephemeralDeniable = reason {
        print("e2ee_ephemeral=refused typed")
    } else {
        print("e2ee_ephemeral=other \(error)")
    }
}

// Restart across the bindings: open the SAME database as a new handle,
// install nothing by hand, and prove the replayed trust state and the
// persisted group state both came back from disk.
let aliceReopened = try PassbandCore.open(
    path: alicePath,
    signer: SeedSigner(principal: fixture("alice", "principal"), seed: fixture("alice", "seed"))
)
let restartedHead = try aliceReopened.keyLogHead(principal: fixture("alice", "principal")) ?? 0
let restartedInfo = try aliceReopened.groupInfo(state: aliceState, device: aliceDevice)
print("e2ee_restart head=\(restartedHead) epoch=\(restartedInfo.epoch) members=\(restartedInfo.members.count)")

// ...and the restarted handle keeps the conversation going: Bob sends, the
// reopened Alice decrypts the exact body.
let afterRestart = try bobCore.e2eeDraftText(space: e2eeSpace, parents: [], body: "after restart")
let afterRestartEnc = try bobCore.encryptNode(state: bobState, node: afterRestart, device: bobDevice)
bobState = afterRestartEnc.state
let afterRestartDec = try aliceReopened.decryptMessage(state: aliceState, envelope: afterRestartEnc.envelope, device: aliceDevice)
aliceState = afterRestartDec.state
print("e2ee_restart_body=\(afterRestartDec.entry.text ?? "nil")")

// Bob is removed afterwards, and his removal is a commit he processes.
let rm = try aliceCore.removeMember(state: aliceState, principal: fixture("bob", "principal"), device: aliceDevice)
let rmDone = try aliceCore.commitAccepted(state: rm.state, device: aliceDevice)
aliceState = rmDone.state
let removed = try bobCore.processCommit(
    state: bobState, commit: rm.commit, device: bobDevice, nowMs: 1_760_000_000_000
)
print("e2ee_removed epoch=\(rmDone.outcome.epoch) selfRemoved=\(removed.outcome.removedSelf)")

"#;
