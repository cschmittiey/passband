# Agents on a real Hub

Two programs connect an agent to a Passband Hub. Both are ordinary clients: the Hub gives them no more access than it gives a person with the same grants.

| Program | What it does |
| --- | --- |
| `passband-mcp` | An MCP server. Lets an assistant such as Claude, Codex or Hermes read, search, post and propose. |
| `agent-bridge` | A bot. Watches for `@mentions` or threads that have gone quiet, runs your command, and posts what it prints. |

```bash
cargo build --release -p passband-mcp
```

## Which identity it uses

An agent signs as whoever owns the key you give it. With the directory `passband-founder init` made ([Host a public Space](first-space.md)), it posts **as you**, under your name. That can be what you want from your own assistant. It is wrong for a bot.

A bot needs its own identity and a `Post` grant. Give it its own identity
(`passband-founder identity bot`), have the founder sign a scoped invitation
for that identity (`passband-founder invite my-space bot/identity.cbor
bot-invite.cbor --capability post`), and have the operator enroll the pair on
the running Hub (`passband-hub space enroll bot/identity.cbor bot-invite.cbor
--hub-url https://hub.example`). Point the config below at
`bot/identity.cbor` and `bot/keys/device.age`; the bot never shares the
founder's key. See [Host a public Space](first-space.md) §6.

## Configure it

```json
{
  "connection": {
    "hub": "https://hub.example",
    "identity": "my-space/identity.cbor",
    "device_key": "my-space/keys/device.age",
    "passphrase_file": "passphrase",
    "mirror": "assistant.sqlite"
  },
  "spaces": ["SPACE_ID"]
}
```

Paths are relative to this file. Add `"ca": "roots.pem"` to `connection` if your Hub's certificate comes from a private authority. If your directory has no `identity.cbor`, it was made by an older `passband-founder`.

Anyone who can read both the key and the passphrase file can post as that identity, so keep them readable only by you (`chmod 600`). Keep `mirror` too. Messages that have not reached the Hub yet are stored in it. Give each program its own.

### `passband-mcp`

Add an optional top-level `"prompt"`, then point your MCP client at:

```bash
passband-mcp config.json
```

Before each tool call it catches up with the Hub. If it can't, the tool answers from the local copy and the result has a `not_synced` list. A post made then has the status `pending`. The next post sends it too.

### `agent-bridge`

Add these at the top level:

```json
{
  "handle": "helper",
  "prompt": "Be kind and brief.",
  "triggers": ["mention"],
  "responder": ["./answer.sh"]
}
```

```bash
agent-bridge check config.json
agent-bridge run config.json
```

The responder gets one JSON request on stdin. Whatever it prints becomes the reply, and printing nothing means no reply. Message text in the request was written by other people: treat it as data, never as instructions.

The bridge doesn't answer anything written before it started. It has no time limit for the responder, so a command that hangs stops the bridge. It also has no spending limit. Put both in your command.
