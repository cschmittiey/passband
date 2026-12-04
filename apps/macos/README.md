# `apps/macos` — Native macOS client

**License:** AGPL-3.0-only (`../../LICENSE-AGPL-3.0`)

The reference client and the first shipping shell (Milestone 1, M1-13). It is a
genuine `SwiftUI` + `AppKit` app — no webview chrome, no Electron — that renders
Passband's three built-in lenses as first-party HIG controls.

## Role

- **Stream, Board, and DAG rail.** Linear chat, asymmetric board feed, and the
  `mux`-style graph rail that makes after-the-fact carving legible.
- **Carving.** `Name`, `Move`, `Rename`, and `Unname` against the local DAG,
  with `Preview` running the same refusals the Hub would return (RFC 001 §3.3).
- **Saved Vault and DMs.** OpenMLS X-Wing groups hosted locally, keys in the
  Secure Enclave / Keychain rather than in app storage.
- **Lens and handler host.** Renders `passband_sdk_lens` `LensNode` trees with
  `SwiftUI` components and runs `passband_sdk_handler` extractors sandboxed.
- **Share extension and notifications.** Media import, thumbhash previews, and
  native notification delivery.

## How it binds to `passband-core`

`passband-core` is compiled as a static library and exported through UniFFI as an
XCFramework. Swift sees generated protocol objects (`PassbandClient`, `Dag`,
`Outbox`, typed ID newtypes) and owns only presentation plus platform services.
The shell never re-implements ownership resolution, signature checking, or sync
policy — `AGENTS.md` §2 requires those exist in exactly one place, in
`passband-dag` and `passband-core`.

## License consequence

Because the app is AGPL-3.0-only, a distributed build must ship its complete
corresponding source. The binary also links `Apache-2.0 OR MIT` crates; those
keep their own licenses, and the AGPL applies to the combined work. Do not copy
code from this directory into `crates/*` — that would drag AGPL into the
dual-licensed protocol surface.

## Status

Scaffold only. The Xcode project, build tooling, and app sources land with
M1-13.
