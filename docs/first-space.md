# Host a public Space

This takes you from an empty PostgreSQL database to a Space with its first message in it. Two people can do it, or one person in two roles:

- The **operator** runs the Hub: a server with a database, a domain name and a TLS certificate.
- The **founder** owns the Space. Their keys are made on their own computer and stay there.

The only file that passes between them is `genesis.cbor`, which holds no secrets.

## Know who can read it

Everything in a Space made this way is public. The Hub stores each message as plain text and indexes it for search. Anyone who can reach the Hub can read it without an account. Nothing here is end-to-end encrypted.

The Hub also stores the founder's public keys, their signed certificate for this device, and the signed records that made the Space. It never receives a private key.

## What you need

The operator needs:

- PostgreSQL 19 (18 also works) with an empty database, and a role that may create tables in it
- a domain name, and a TLS certificate and key for it in PEM files
- one open TCP port

Clients prove who they are over the TLS connection itself, so the Hub has to end TLS. A proxy that forwards TCP is fine. One that terminates HTTPS is not.

Build both programs from a checkout, then put each one on its owner's machine:

```bash
cargo build --release --locked -p passband-hub -p passband-founder
```

## 1. Prepare the database (operator)

```bash
export DATABASE_URL=postgres://passband:PASSWORD@localhost/passband
passband-hub migrate
```

You can run `migrate` again at any time. It creates no Spaces.

## 2. Make the Space (founder)

Use the exact address people will connect to. Leave out the port if it is 443, and don't add a trailing slash.

```bash
passband-founder init my-space https://hub.example
```

Choose a strong passphrase. It encrypts three keys in `my-space/keys/`:

| File | What it does | Where to keep it |
| --- | --- | --- |
| `device.age` | Signs your messages. Valid for 365 days. | On this computer |
| `root.age` | Controls your identity, including which devices are yours. | Offline |
| `standby.age` | Replaces a stolen or lost `root.age`. | Offline, somewhere other than `root.age` |

Move the last two now. Someone who has both `root.age` and `standby.age`, and the passphrase, can take over your identity for good. If you lose the passphrase, nobody can recover it. These are ordinary [age](https://age-encryption.org) files, so `age -d` can open them too.

Send `my-space/genesis.cbor` to the operator, and read them the Space ID that `init` printed.

## 3. Register it (operator)

```bash
passband-hub space register genesis.cbor
```

Check that the Space ID matches the founder's. The Hub works it out from the signed file, so a changed file gives a different ID or is refused. You can register while the Hub is running.

## 4. Start the Hub (operator)

```bash
passband-hub serve --listen 0.0.0.0:443 \
  --tls-cert chain.pem --tls-key key.pem \
  --hub-url https://hub.example
```

`--hub-url` has to be the address the founder used in step 2. The founder signed that address, and a Hub with any other one refuses to take posts for the Space.

If you give other people access to a Hub you have modified, the AGPL requires you to offer them its source. `--source-mirror` does that.

## 5. Start the conversation (founder)

```bash
passband-founder start my-space general "Hello! What are you all working on?"
```

This allows you to post, opens a topic called `general`, and posts the first message. It then reads the message back as an anonymous visitor would. The first line it prints is the message ID, which you need to reply:

```bash
passband-founder reply my-space MESSAGE_ID "I'll go first."
```

If your Hub's certificate comes from a private authority, add `--ca roots.pem`.

## 6. Invite a second person (founder + operator)

A second person joins with their **own** identity: their keys are made on their
own computer, and nothing secret passes between them and the founder or the
operator.

1. The invited person makes a bare identity and sends its public
   `identity.cbor` to the founder (`identity.cbor` holds no secrets):

   ```bash
   passband-founder identity alice
   # prints alice's principal id and where identity.cbor is
   ```

2. The founder signs a **scoped invitation** for that principal: one Space (or a
   `--topic`), a named capability set, and an optional expiry. This is an
   ordinary signed `CapabilityGrant` (RFC 005 §2.1); the default is `Post` only.

   ```bash
   passband-founder invite my-space alice/identity.cbor alice-invite.cbor \
     --capability post --capability name-topic --expires-in-days 7
   ```

3. The operator enrolls the pair **while the Hub is running**:

   ```bash
   passband-hub space enroll alice/identity.cbor alice-invite.cbor \
     --hub-url https://hub.example
   ```

   The Hub replays Alice's whole key log, checks the invitation's subject is
   that identity, its window has not closed, its Space is `PublicSigned`, and
   its issuer is a steward or `ManageCapabilities` holder using the same
   authority check live `Frame::Record` writes use. Key log and grant commit
   together under the Space lock; any refusal leaves the database unchanged.
   Nothing restarts: the running Hub reads key logs and rebuilds authority from
   PostgreSQL per request, so Alice can connect straight away.

Alice now has a profile directory she can point the macOS app at (see
[Two profiles on a self-hosted Hub](two-profiles.md)), or a
`passband-mcp`/`agent-bridge` config. Her `--capability` list bounds what she can
do: with `post` only she can post and reply but `rename-topic`/`move-run` are
refused; `name-topic` lets her carve a tangent.

## If something is refused

| Message | What to check |
| --- | --- |
| `the Hub refused this identity` | Has the operator registered `genesis.cbor` on this Hub? Has the device certificate expired? |
| `permission_denied` | Does `serve --hub-url` match the address given to `init`? |
| `duplicate_slug` | The Space already has a topic with that name. If an earlier `start` lost its connection, it may have worked. |
| `clock_skew` | Your clock is more than five minutes ahead of the Hub's. |
| `invalid peer certificate` | The Hub's certificate isn't trusted on this computer. |

A refused message leaves nothing behind on the Hub, so you can fix the cause and try again.

## What this can't do yet

- Make a gated or private Space. Enrollment only admits to `PublicSigned` Spaces.
- Add a second device to one identity (each invite is for a fresh identity), or
  renew a device certificate after its 365 days.
- Show the conversation in the CLI. `passband-founder` only posts; the [macOS
  app](../apps/macos) opens the same Space on a real Hub, and the [web
  reader](../apps/web) can display a public Space read-only.
- Revoke an enrolled identity's grant from a CLI yet (the Hub's live record path
  accepts a newer grant that supersedes an earlier one for the same subject and
  scope; there is no helper command yet).

You can also read and post through an AI assistant, or run a helper bot. See [Agents on a real Hub](agents.md).

## Back up the Hub

Back up the PostgreSQL database. It holds the Space, its history, and who may post. A Hub that is stopped or crashes picks up where it left off when you start it again with the same database and `--hub-url`.
