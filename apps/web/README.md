# `apps/web` — Thin WASM reader

**License:** AGPL-3.0-only (`../../LICENSE-AGPL-3.0`)

Milestone 1 (M1-14). A deliberately small web viewer for shared public links and
invites: someone pastes a board or thread URL into a browser and reads it
without installing anything.

## Role

- **Public reading only.** Renders public, signed `Board` and `Stream` content
  for shared links and invite previews. It is not a full client: no authoring,
  no DMs, no E2EE spaces.
- **`passband-core` in the browser.** Compiles the shared engine to
  `wasm32` via `wasm-bindgen`, so a public board renders from the same DAG
  semantics as the native clients rather than a re-implementation.
- **Shareable unfurls.** Complements `passband-sdk-handler` by giving posted
  links a first-party preview target instead of a third-party rewriting service.
- **No plaintext for E2EE spaces.** By contract it never receives E2EE content;
  those links resolve to an "open in app" handoff.

## How it binds to `passband-core`

A small TypeScript host loads the `wasm-bindgen` module and renders the
`LensNode` tree that `passband_sdk_lens` produces, mapping it onto accessible DOM
elements. The WASM module is built by this directory's own build step
(`apps/web/pkg/` is git-ignored); nothing prebuilt is committed.

## License consequence

AGPL-3.0-only, and section 13 applies literally: a publicly reachable deployment
of this viewer must offer its corresponding source. That is the same obligation
`passband-hub` meets with its `/source.git` endpoint, and the reason the viewer
cannot absorb code from the dual-licensed crates into its own source tree.

## Status

Scaffold only. The viewer, WASM build configuration, and host page land with
M1-14.
