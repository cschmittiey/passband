# `apps/ios` — Native iOS / iPadOS client

**License:** AGPL-3.0-only (`../../LICENSE-AGPL-3.0`)

Milestone 2 shell. `SwiftUI` + `UIKit` where UIKit is genuinely required
(CallKit, document pickers, share sheet), sharing `passband-core` with macOS so
protocol behaviour cannot drift between platforms.

## Role

- **Same lenses, phone ergonomics.** `Stream`, `TopicStream`, and `Board`, tuned
  for Dynamic Type, VoiceOver, and one-handed use.
- **Voice and video.** LiveKit SFU integration with CallKit call UI and
  `SFrame` E2EE (RFC 006); the shell never touches SRTP directly.
- **E2EE DMs and private groups.** OpenMLS X-Wing groups with device keys in the
  Secure Enclave, plus verifiable history catch-up on join (RFC 002 §3.2).
- **Background sync.** Opportunistic delta sync via `BGTaskScheduler`, with the
  local SQLite + FTS5 cache making the app usable on a 1 Mbps link.
- **Lens renderer.** Identical `LensNode` mapping to the macOS shell, expressed
  in the platform's own controls.

## How it binds to `passband-core`

The same UniFFI-generated surface as macOS, packaged as a static XCFramework
with an iOS slice. Sharing the binding layer — not just the source — is what
keeps a fork/merge of a thread resolving identically on both platforms.

## License consequence

AGPL-3.0-only, including the App Store distribution path: shipping a modified
build requires offering the corresponding source to users. Treat
`crates/passband-core` as a dependency, never as a place to paste app code.

## Status

Scaffold only. Sources and the Xcode project land with the Milestone 2 iOS issue.
