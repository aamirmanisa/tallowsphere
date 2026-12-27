#!/usr/bin/env bash
# Read-only wrapper for the native R1–R6 claims-ledger gate. Prebuild once with
# cargo build --locked --manifest-path tools/forge/Cargo.toml or set FORGE_BIN.
# Exit 0=clean, 1=hard findings, 2=warnings only, 3=usage/load/setup failure.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FORGE_BIN="${FORGE_BIN:-$ROOT/tools/forge/target/debug/tallow-forge}"
if [[ ! -x "$FORGE_BIN" ]]; then
  echo "claims_ledger_check: missing native binary $FORGE_BIN; build it first or set FORGE_BIN" >&2
  exit 3
fi
exec "$FORGE_BIN" claims-ledger --root "$ROOT" "$@"
