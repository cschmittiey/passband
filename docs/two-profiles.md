# Two profiles on a self-hosted Hub

This is the internal dogfood path for [issue #230](https://github.com/cschmittiey/passband/issues/230): two **fresh macOS profiles** — each with its own identity, device key and local cache — actually talking on a self-hosted Hub. It is not a community alpha. The demo in `apps/macos` (`DemoHub`) stays a separate, clearly labelled mode; a window with a `profile.json` never falls back to it.

## What you need

- A Hub from [Host a public Space](first-space.md): migrated database, TLS certificate, `passband-hub serve` running, one registered Space.
- `passband-founder` and `passband-hub` built (`cargo build --release --locked -p passband-hub -p passband-founder`).
- The macOS app built (`xcodebuild -project apps/macos/Passband.xcodeproj -scheme Passband -destination 'platform=macOS' build`).

## 1. A second identity and a scoped invitation

On the founder's machine:

```bash
passband-founder init club https://hub.example        # already done in first-space.md
passband-hub space register club/genesis.cbor         # operator, while the Hub runs
passband-founder start club general "hello from the founder"
```

The second person makes their own identity offline and sends the founder only
`identity.cbor` (it holds no secrets):

```bash
mkdir -p ~/profiles/bob && cd ~/profiles/bob
passband-founder identity bob
```

Back on the founder's machine:

```bash
passband-founder invite club ~/profiles/bob/identity.cbor invite-bob.cbor \
  --capability post --capability name-topic --expires-in-days 7
```

The operator enrolls it while the Hub is serving:

```bash
passband-hub space enroll ~/profiles/bob/identity.cbor invite-bob.cbor \
  --hub-url https://hub.example
```

`space enroll` replays the whole key log, requires the invitation to name that
identity, checks its window and requires a `PublicSigned` Space, then verifies
the founder's `CapabilityGrant` through the same authority check the live
`Frame::Record` path uses. Key log and grant commit together under the Space
lock. The Hub does not restart; the new identity can connect immediately.

## 2. Two macOS profiles

Each profile is a data directory. Put `profile.json` in each, with the
identity files inside (or referenced by relative path). The app never sees a
private key over its own logic: Rust opens the age file and keeps the key.

`~/profiles/ana/profile.json` (the founder's profile):

```json
{
  "hub": "https://hub.example",
  "space": "<SPACE_ID hex>",
  "room": "general",
  "me": "Ana",
  "identity": "club/identity.cbor",
  "deviceKey": "club/keys/device.age",
  "passphraseFile": "passphrase",
  "ca": "ca.pem",
  "peers": [{"principal": "<Bob's principal hex>", "name": "Bob"}]
}
```

`~/profiles/bob/profile.json` (the invited profile):

```json
{
  "hub": "https://hub.example",
  "space": "<SPACE_ID hex>",
  "room": "general",
  "me": "Bob",
  "identity": "bob/identity.cbor",
  "deviceKey": "bob/keys/device.age",
  "passphraseFile": "passphrase",
  "ca": "ca.pem",
  "peers": [{"principal": "<Ana's principal hex>", "name": "Ana"}]
}
```

- `identity` / `deviceKey` / `passphraseFile` are relative to the profile
  directory. `passphraseFile` should be readable only by you (`chmod 600`);
  `identity.cbor` and `deviceKey` are the same founder-style files the CLI uses.
- `ca` is optional, for a Hub whose certificate comes from a private authority.
- `peers` only labels other principals in the UI; a principal with no entry is
  shown as `Unknown <short hex>`. The Context inspector always shows the full
  32-byte author and node ID.
- Without `profile.json` the directory opens the demo (`Demo hub · on this
  device`). With it the window is a **Live Hub** window: the Context inspector
  shows the origin and a **Sync now** button, and the offline banner says new
  messages wait in the signed outbox.

Launch one window per profile:

```bash
PASSBAND_DATA_DIR=~/profiles/ana open -na Passband.app
PASSBAND_DATA_DIR=~/profiles/bob open -na Passband.app
```

(`open -na` starts a new app instance; pass the variable through with
`--env PASSBAND_DATA_DIR=...` on macOS if `open` does not forward it.) What you
can do in each window on a live Space:

- **Read** the Hub's verified history. Each row's author, node ID and parent
  links come from verified intake; the Context inspector shows the full IDs.
- **Post and reply** through the shared Rust session (`HubConnection`). Replies
  name their parents; roots opening a new topic have their `CreateTopic`
  sequenced by the Hub.
- **Carve / Rename / Move / Dissolve** (`NameTopic`, `MoveRun`, `RenameTopic`,
  `UnnameTopic`). The signed op goes to the Hub before this device applies it,
  so a refusal (for example a profile invited with only `Post` trying to rename)
  leaves the local partition untouched and shows inline.
- **Catch up after a disconnect.** The background watcher wakes on the Hub's
  change signal and syncs deltas or a frontier diff. Press Command-K and paste
  an old message ID: the result shows the topic it currently lives in, once.
- **Survive a Hub restart.** A message sent while the Hub is down stays in the
  signed outbox; the next successful flush sends the same bytes and the Hub
  stores it once.

Restore undo (a planned sequence of ops that puts back a dissolved or consumed
topic) is local-only in this build and reports that honestly on a live Hub; use
Rename or Move to put messages back.

## 3. Evidence on one revision

Run the automated checks on the revision you built:

```bash
# Two profiles over a real loopback Hub (real binaries, real TLS, real Postgres):
DATABASE_URL=... cargo test -p passband-hub --test two_profiles -- --nocapture

# The macOS app: build, existing unit tests, then the opt-in live test:
xcodebuild -project apps/macos/Passband.xcodeproj -scheme Passband -destination 'platform=macOS' test
bash apps/macos/scripts/live-two-profiles.sh     # needs DATABASE_URL; starts its own loopback Hub
```

`crates/passband-hub/tests/two_profiles.rs` drives `passband-hub` +
`passband-founder` and two `passband-core` profiles (the same engine and
`HubSession` the app links through UniFFI):

| #230 criterion | Where it is exercised |
| --- | --- |
| Scoped invites while `serve` stays up | `space enroll` after `serve`; capability set `Post, NameTopic`; another identity cannot redeem the subject-bound invitation |
| Post and reply both ways, check ids/authors/parents | both profiles post and reply; assertions on remote `id`, `author`, `parents` |
| Permission refusals | invitee with `Post` + `NameTopic` attempts `Rename` → `PermissionDenied{RenameTopic}` and no local change; uninvited identity cannot sync |
| Disconnect a reader, carve a tangent, reconnect, follow the old ID once | Ana's connection is dropped; Bob carves through the Hub; Ana reconnects and the old ID appears once in `tangent` |
| Restart the Hub and reply again; no duplicate outbox sends | Hub process killed and restarted; a queued reply flushes once and adds exactly one stream position |
| #227 replay correctness | a fresh cold profile replays the finished stream to the same topics, messages and homes |

`apps/macos/PassbandTests/LiveHubTests.swift` (skipped unless
`PASSBAND_LIVE_PROFILES` is set) runs the same two-profile flow through
`AppBootstrap` → `AppModel` → `CoreClient` → FFI `HubConnection`: both windows
load the founder's history from the Hub, profile A posts, profile B syncs and
checks the remote id/author/parent, replies, and profile A verifies the reply.
`apps/macos/scripts/live-two-profiles.sh` prepares those two profile
directories and a loopback Hub on one revision.

Record the outputs you get beside your PR. Nothing in either run touches a real
Hub, real users or system configuration.
