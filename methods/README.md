# Qualifying the RISC Zero methods

The current profile pins zkVM 3.2.0, risc0-build 3.0.8, guest Rust r0.1.97.0 and host Rust 1.100.1. The Linux x86-64 installer uses the two official archives, checks the SHA-256 digests, and installs under the user's data directory. It leaves the default rustup compiler alone. The host needs rustup, build tools, curl, tar and sha256sum.

```bash
tools/install-risc0.sh
tools/qualify-risc0.sh
```

To use a custom directory, set RISC0_HOME to its absolute path and pass that path to the installer. For an offline install, put the pinned archives in MPRD_RISC0_ARCHIVES under the names release.tgz and r0.tar.gz. For a local latency gate set MPRD_MAX_FRESH_PROOF_MS to a positive integer. The gate measures a new signed four-offer MPB proof. It excludes compilation, local verification and delivery. A busy CPU can change this result substantially.

The test records three real CPU receipts and checks the fixture journals, all wrong-image pairings and altered journals. It also runs the signed server handler under temporary keys against a local file sink and a loopback receiver. The receiver checks the idempotency key, selected bytes and receipt against independent local records. It never authorizes a deployment. Artifacts go under target/qualification by default. Use a separate MPRD_QUALIFICATION_DIR for each run.

| Guest | Qualified statement | Limit |
|---|---|---|
| Membership | Chosen preimage belongs at the committed index and a supplied verdict is true | Host supplies the verdict. Exclude from trustless use. |
| MPB | In-guest bytecode evaluation and stable maximum over the ordered action preimages | Fuel, register conventions and canonical input rules are pinned. |
| Compiled Tau | In-guest evaluation of the supplied compiled policy | Source equivalence is a separate obligation. |

## Rebuild and replay

Use two independent checkout directories and separate target directories. Build with RISC0_FORCE_BUILD=1 and RISC0_BUILD_LOCKED=1. The three combined images are under target/riscv-guest/mprd-risc0-methods/*/riscv32im-risc0-zkvm-elf/release. Copy the second build's three .bin files to a single directory. Set MPRD_REBUILT_IMAGES to that directory and MPRD_QUALIFICATION_DIR to the first run's receipt directory. Use the RISC0_SERVER_PATH for the installed local r0vm.

```bash
export RISC0_FORCE_BUILD=1 RISC0_BUILD_LOCKED=1 RISC0_PROVER=ipc
unset RISC0_SKIP_BUILD RISC0_DEV_MODE
cargo test --locked -p mprd-zk --test guest_qualification replay_guest_receipts -- --ignored --nocapture
```

Both the full files and the computed image IDs must agree. The SDK image ID differs from the file SHA-256. See [qualified-images.json](qualified-images.json) and [expected_image_ids.rs](src/expected_image_ids.rs). The guest compiler omits panic source locations and strips the symbol table to avoid local paths and variable ELF headers in the image. A change in compiler, flags, dependencies, framing or code requires fresh qualification.

## Release

```bash
export RISC0_HOME="${XDG_DATA_HOME:-$HOME/.local/share}/mprd/risc0-3.2.0"
export RISC0_SERVER_PATH="$RISC0_HOME/bin/r0vm" RISC0_PROVER=ipc
export RISC0_FORCE_BUILD=1 RISC0_BUILD_LOCKED=1
unset RISC0_SKIP_BUILD RISC0_DEV_MODE
cargo build --release --locked -p mprd-cli
```

The host disables dev mode at compile time. Proof-free development commands can set RISC0_SKIP_BUILD=1. An all-zero image cannot pass the release tests or start signed serving. The Docker proof build requires the RISC0_BUILD=1 build argument. Its runtime includes r0vm.

Regenerate receipts from the previous SDK under 3.2.0. Review [the upstream advisory](https://rustsec.org/advisories/RUSTSEC-2026-0743.html) and update all verifying parties together. The membership and Tau input transport now takes a bounded word count followed by SDK-serialized words. MPB uses a bounded byte frame. The public V3 journal is byte-compatible. A registry operator must independently approve and sign new manifests and checkpoints. Preserve the existing effect journal and nonce store across upgrades. Never redo an effect solely to replace a receipt.
