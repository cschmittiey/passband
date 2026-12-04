# `apps/android` — Native Android client

**License:** AGPL-3.0-only (`../../LICENSE-AGPL-3.0`)

Milestone 2 shell: Kotlin with Jetpack Compose, binding the same
`passband-core` Rust engine as the Apple shells through UniFFI.

## Role

- **Compose-native lenses.** `Stream`, `TopicStream`, and `Board` rendered with
  first-party Compose components so typography, TalkBack, and system dark mode
  come from the platform rather than a webview.
- **E2EE DMs and groups.** Device keys in the Android Keystore, OpenMLS X-Wing
  groups from `passband-crypto`, verifiable history catch-up (RFC 002 §3.2).
- **Voice and video.** LiveKit SFU with `SFrame` E2EE and `ConnectionService`
  integration for system-level call UI (RFC 006).
- **Offline-first sync.** Local SQLite + FTS5 cache, optimistic outbox drained
  by `WorkManager` when connectivity returns (RFC 003 §2.3).
- **Lens and handler host.** Runs `passband_sdk_lens` trees and
  `passband_sdk_handler` extractors inside the client sandbox.

## How it binds to `passband-core`

`passband-core` builds as a `cdylib` for each supported ABI and is consumed
through UniFFI's Kotlin bindings; the generated JNI layer is the only place FFI
appears. Gradle assembles the `.so` files per ABI — none are committed. The
shell contains UI, DI wiring, and platform services only.

## License consequence

AGPL-3.0-only. A distributed APK/AAB must make its corresponding source
available, including any local modifications. Keep AGPL app code out of
`crates/*` so the protocol crates stay `Apache-2.0 OR MIT` for third-party
clients and SDK consumers.

## Status

Scaffold only. Gradle modules and sources land with the Milestone 2 Android issue.
