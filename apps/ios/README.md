# `apps/ios` — native iOS and iPadOS client

**License:** AGPL-3.0-only (`../../LICENSE-AGPL-3.0`)

This is the first bootable iPhone and iPad slice of Passband. It's a native SwiftUI app with UIKit where text selection needs it. It uses the same generated `passband-core` UniFFI bindings and token export as the macOS app.

It is an **offline demo**, labeled on each main tab. The app opens a pre-built `passband-core` SQLite cache and never connects to a Hub. A draft you write is signed by Core and stays in the local outbox as `In outbox · Not sent`; nothing is acknowledged or delivered.

## What works in this slice

| Area | What you can do |
| --- | --- |
| Resonance (home tab) | See direct replies, a sample Proposal, and the history request state above ambient room rhythm. A direct reply opens the exact message in its room. |
| Rooms | Open two sample rooms. Swipe or use the message menu to reply to messages and to the replyable `SystemEvent` join notice. Quote either a selection or a whole message; the selection uses a UIKit text view and is sent to Core as an exact UTF-8 byte span. |
| Carve selection | Tap the checklist beside the composer, choose starting messages, then tap **Preview**. The plan or refusal comes from Core's `preview_carve` solver. Nothing is named, moved, or changed. |
| Proposals | The sample proposal sheet shows **Preview** first. After the solver result appears, **Approve** is shown disabled with the reason. |
| Attention | Unread counts are on by default. Choose Counts, Dots, Rhythm, or Off globally and per room. Rhythm shows a placeholder until Core exposes topic rhythm. **Mark read** stores exact message IDs on this device. |
| Labels | `Public · unencrypted`, `Private · hub-hosted`, and `Encrypted` with the purple lock. Purple is used only for the encryption label. |
| Agents | The Agent badge is always on the sample agent's profile. Inline message badges are an opt-in setting, off by default. The profile states that no operator attestation was supplied. |
| Reader / Discover | Guest mode can read the public sample board and save a bookmark on the device. Replying asks for a passkey and explains that passkey setup isn't connected. |
| Private | DMs and the Saved Vault are shown with encryption labels and an honest unavailable state. No private contents are stored or shown. |
| Accessibility | Dynamic Type through text styles and scaled metrics, VoiceOver labels and headers, 44 pt icon controls, and Reduce Motion for scrolling. |

## What is not in this slice

These need work below the shell first, and the app does not pretend otherwise:

- a live Hub transport (the outbox is never flushed);
- signed `ProposalDecision`s, capability checks, and operator attestations (#78, #80);
- passkey-first account creation and anonymous `Hello::Guest` sync (RFC 008 §4.1);
- MLS DMs, history requests and bundles, and the Saved Vault on the FFI (#92 item 11).

Tracking: [offline preview #99](https://github.com/cschmittiey/passband/issues/99) and [live iOS integration #102](https://github.com/cschmittiey/passband/issues/102).

## Build and test

You need Xcode 27.2, the iOS 27.2 simulator runtime, and rustup with the iOS targets:

```bash
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
```

The **Build passband-core** phase runs `scripts/build-ios-core.sh`. That calls the shared `apps/macos/scripts/build-core.sh` for the current `PLATFORM_NAME`, writes the Swift bindings into `apps/ios/Generated/PassbandCore/`, keeps each SDK's static library in its own subfolder, and generates the sample cache with `cargo run -p passband-core --example native_demo`. `Generated/` is ignored by Git.

```bash
xcodebuild -project apps/ios/Passband.xcodeproj -scheme Passband \
  -destination 'platform=iOS Simulator,name=iPhone 17,OS=27.2' \
  CODE_SIGNING_ALLOWED=NO build test

xcodebuild -project apps/ios/Passband.xcodeproj -scheme Passband \
  -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO build
```

Open `apps/ios/Passband.xcodeproj` in Xcode to run it yourself. Pick any iOS 27.2 iPhone or iPad simulator, including iPhone Duo. To sign for a device, set `PASSBAND_TEAM_ID` in `Config/Shared.xcconfig`.

The demo database lives in the app's Application Support folder (`Passband/OfflineDemo-v1`). Delete the app to reset it. UI tests pass `-ui-testing`, which uses a fresh temporary database and in-memory preferences for each launch.

## Layout and foldables

The app uses native adaptive tabs and lays out by available width, not device model or orientation. Content stays in a readable column up to 680 pt wide. The carve control lives beside the composer so it stays reachable when iPhone Duo's side toolbar disappears with the software keyboard open.

In Xcode's Device Hub, select the iPhone Duo simulator and switch between **Closed**, **Partially Open**, and **Open** below the display. `simctl` can capture the active display but doesn't set the hinge: use `screenshot --display=1` for the cover or `screenshot --display=3` for the inner display. Verification here uses simulators, not physical foldables.

## Files

- `Passband/AppleDemoCore.swift` — the actor that owns `PassbandCore` and the offline sample data, plus row and quote models.
- `Passband/PhoneModel.swift` — main-actor app state, unread rules and device-local attention settings.
- `Passband/Pages.swift`, `RoomPage.swift`, `QuoteSheet.swift`, `Components.swift` — the UI.
- `Passband/EncryptionLabel.swift` — the only file allowed to use the purple tokens (`apps/macos/scripts/check-theme.sh`).
- `../macos/Passband/Theme/Theme.swift` — generated tokens, compiled into both apps.
- `../../crates/passband-core/examples/native_demo.rs` — generates the signed, public test fixture. Its keys are public; never import its data into a live client.
