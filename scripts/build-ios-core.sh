#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Xcode's device and simulator binaries must never share an archive path.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PLATFORM_NAME="${PLATFORM_NAME:-iphonesimulator}"
export PASSBAND_CORE_OUT="${PASSBAND_CORE_OUT:-$ROOT/apps/ios/Generated/PassbandCore}"
export PASSBAND_CORE_LIB_OUT="$PASSBAND_CORE_OUT/$PLATFORM_NAME"
export PASSBAND_DEMO_SEED_OUT="$PASSBAND_CORE_OUT/demo.sqlite"
exec bash "$ROOT/apps/macos/scripts/build-core.sh"
