#!/usr/bin/env bash
# Use the matching Mathlib checkout without making it part of the core Lean build.
set -euo pipefail
project=$(cd "$(dirname "$0")"/../.. && pwd)
mathlib=$(cd "${1:?pass a Mathlib v4.25.0 checkout}" && pwd)
(cd "$project/proofs/lean" && lake build MPRD_LocalDispatch)
cd "$mathlib"
lake env bash -c 'export LEAN_PATH="$1/proofs/lean/.lake/build/lib/lean:$LEAN_PATH"; lean -DautoImplicit=false "$1/proofs/mathlib/DispatchMinimum.lean"' _ "$project"
