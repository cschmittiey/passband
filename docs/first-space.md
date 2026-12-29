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

- Invite anyone. The founder is the only person who can post.
- Make a gated or private Space.
- Add a second device, or renew a device certificate after its 365 days.
- Show the conversation. `passband-founder` only posts. The [web reader](../apps/web) can display a public Space.

You can also read and post through an AI assistant, or run a helper bot. See [Agents on a real Hub](agents.md).

## Back up the Hub

Back up the PostgreSQL database. It holds the Space, its history, and who may post. A Hub that is stopped or crashes picks up where it left off when you start it again with the same database and `--hub-url`.
