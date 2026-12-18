#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."

# Use the LLVM archiver for WASM C objects on macOS and Linux.
host="$(rustc -vV | awk '/^host:/ {print $2}')"
llvm="$(rustc --print sysroot)/lib/rustlib/$host/bin"
export PATH="$llvm:$PATH" AR=llvm-ar RANLIB=llvm-ranlib
command -v llvm-ar >/dev/null

# --config skip_children prevents rustfmt from traversing the shared native
# modules pulled in via #[path]. The root workspace checks those independently.
rustfmt --edition 2024 --config skip_children=true --check \
  apps/web/src/*.rs apps/web/verify/src/lib.rs apps/web/tests/fixture.rs
cargo clippy --locked --manifest-path apps/web/Cargo.toml --target wasm32-unknown-unknown \
  --lib -- -D warnings
wasm-pack build apps/web --target web --release --locked
node apps/web/tests/check-artifact.mjs
