# Apps

Native client shells for Passband. Every directory here is **AGPL-3.0-only**
(`../LICENSE-AGPL-3.0`), matching `rfcs/000-overview.md` §5 and `AGENTS.md` §7:
an app is a network-facing client, so anyone who ships a modified build must
make that build's source available.

The license boundary is why none of these shells may copy core logic. They hold
UI, platform integration, and nothing else; all protocol, DAG, crypto, and
storage behaviour lives in the dual-licensed `crates/*` crates, reached through
the UniFFI (native) or `wasm-bindgen` (web) bindings that `passband-core`
exports. That keeps the protocol library fork-friendly for third-party clients
while keeping official apps copyleft.

## Shells

| Directory | Stack | Status | Binds to `passband-core` via |
| --- | --- | --- | --- |
| `macos/` | SwiftUI + AppKit | Milestone 1 (M1-13) | UniFFI static library, XCFramework |
| `ios/` | SwiftUI + UIKit | Milestone 2 | UniFFI static library, XCFramework |
| `android/` | Kotlin + Jetpack Compose | Milestone 2 | UniFFI `cdylib` via JNI |
| `web/` | WASM + thin TypeScript host | Milestone 1 (M1-14), viewer only | `wasm-bindgen` |

## Rules that apply to every shell

- **No protocol logic in Swift, Kotlin, or TypeScript.** If a shell needs new
  behaviour, add it to a `crates/*` crate and expose it through the binding
  layer. Duplicating DAG ownership or signature checks in a shell is the exact
  failure mode RFC 000 §2 and `AGENTS.md` §2 forbid.
- **License headers.** Source files in these directories carry
  `SPDX-License-Identifier: AGPL-3.0-only`. The crates they link are
  `Apache-2.0 OR MIT`; a combined official binary is AGPL-3.0-only, which the
  upstream dual license permits without relicensing the crates themselves.
- **Lenses and handlers stay sandboxed.** Shells render `passband_sdk_lens`
  `LensNode` trees with first-party controls and run `passband_sdk_handler`
  extractors in the sandbox; neither may be given ambient network or filesystem
  access (RFC 004 §2).
- **Generated bindings are not committed.** UniFFI and `wasm-bindgen` output is
  built by the shell's own build step and ignored via `.gitignore`.

## Status

These directories intentionally contain only this README. Each shell arrives
with its Milestone 1 or Milestone 2 issue (see `docs/MILESTONE-1-ISSUES.md`);
nothing here is a stub that pretends to build.
