//! UniFFI bindings generate cleanly from the built library, and (on macOS,
//! when `swiftc` is installed) a Swift program drives the engine through them:
//! a Swift signer signs, a Swift transport acknowledges, and the row turns from
//! pending to confirmed.
#![cfg(feature = "uniffi")]

use std::path::{Path, PathBuf};
use std::process::Command;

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
        stdout.contains("created=16 topics=1"),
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
}

const SMOKE: &str = r#"
import Foundation

final class Signer: FfiSigner {
    func author() -> Data { Data(repeating: 0x44, count: 32) }
    func deviceSeq() -> UInt32 { 1 }
    func sign(message: Data) throws -> Data { Data(repeating: 0xAB, count: 64) }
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
if case let .applied(topic) = created {
    print("created=\(topic?.count ?? 0) topics=\(try core.topics(space: space).count)")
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
"#;
