#!/usr/bin/env bash
# Run in a clean checkout. Required proof tests are explicitly named and counted.
set -euo pipefail
cd "$(dirname "$0")/.."
export RISC0_HOME=${RISC0_HOME:-"${XDG_DATA_HOME:-$HOME/.local/share}/mprd/risc0-3.2.0"}
export RISC0_SERVER_PATH="${RISC0_SERVER_PATH:-$RISC0_HOME/bin/r0vm}"
export RISC0_FORCE_BUILD=1 RISC0_BUILD_LOCKED=1 RISC0_PROVER=ipc RISC0_EXECUTOR=ipc
unset RISC0_SKIP_BUILD RISC0_DEV_MODE RISC0_BUILD_DEBUG MPRD_EXECUTOR_API_KEY
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
[[ $("$RISC0_SERVER_PATH" --version) = 'risc0-r0vm 3.2.0' ]]
[[ $("$RISC0_HOME/toolchains/v1.97.0-rust-x86_64-unknown-linux-gnu/bin/rustc" --version) = 'rustc 1.97.0-dev (e638c6cfe 2026-07-15)' ]]
export MPRD_QUALIFICATION_DIR="${MPRD_QUALIFICATION_DIR:-$PWD/target/qualification}"
mkdir -p "$MPRD_QUALIFICATION_DIR"
cargo test --locked -p mprd-risc0-methods --lib
cargo run --locked -p mprd-risc0-methods --bin print_image_ids | tee "$MPRD_QUALIFICATION_DIR/image_ids.txt"
one_test() {
    local name=$1
    shift
    cargo test --locked "$@" "$name" -- --ignored --nocapture --test-threads=1 2>&1 | tee "$MPRD_QUALIFICATION_DIR/$name.log"
    grep -Fq 'test result: ok. 1 passed; 0 failed;' "$MPRD_QUALIFICATION_DIR/$name.log"
}
one_test check_guest_execution -p mprd-zk --test guest_qualification
one_test qualify_guest_receipts -p mprd-zk --test guest_qualification
one_test replay_guest_receipts -p mprd-zk --test guest_qualification
one_test live_signed_mpb_receipt_to_file -p mprd-cli
one_test live_signed_mpb_receipt_to_loopback -p mprd-cli
one_test live_signed_mpb_uncertain_acknowledgement -p mprd-cli
one_test live_signed_mpb_governed_delivery -p mprd-cli
millis=$(sed -n 's/.*RISC Zero proof generated elapsed_ms=\([0-9]*\).*/\1/p' "$MPRD_QUALIFICATION_DIR/live_signed_mpb_receipt_to_file.log")
[[ $millis =~ ^[0-9]+$ ]] && (( millis > 0 )) || { echo 'Expected one measured proof' >&2; exit 1; }
printf '%s\n' "$millis" >"$MPRD_QUALIFICATION_DIR/fresh_proof_ms.txt"
if [[ -n ${MPRD_MAX_FRESH_PROOF_MS:-} ]]; then
    [[ $MPRD_MAX_FRESH_PROOF_MS =~ ^[1-9][0-9]*$ ]] || exit 2
    if (( millis > MPRD_MAX_FRESH_PROOF_MS )); then
        echo "Fresh proof took ${millis}ms. Limit is ${MPRD_MAX_FRESH_PROOF_MS}ms." >&2
        exit 1
    fi
fi
(cd "$MPRD_QUALIFICATION_DIR" && sha256sum image_ids.txt Membership.receipt Mpb.receipt Tau.receipt > SHA256SUMS)
