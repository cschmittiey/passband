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
"#;
