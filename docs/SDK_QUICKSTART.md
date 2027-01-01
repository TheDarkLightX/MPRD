# Run a governed release locally

An operator has approved a review and a preview. A model ranks publishing first. The first decision sends the draft to review. A second operator snapshot records approval, raises the risk ceiling and pins the first decision. Only then can the example deliver the release notes to a local file.

## Install

From the repository root, run the installer with Bash. A source build needs rustup, the repository's Rust 1.100.1 toolchain, a C toolchain and the usual Cargo build dependencies. The installer displays the pinned [IDNI license](https://github.com/IDNI/tau-lang/blob/v0.8.6/LICENSE.md) and waits for explicit agreement before downloading the official Tau 0.8.6 package. It verifies the package SHA-256 before unpacking and checks the installed license before running Tau. Linux uses curl and dpkg-deb. macOS uses curl, unzip and shasum. Tau's own license and runtime requirements apply.

```bash
bash tools/install-local.sh
mprd="$HOME/.local/bin/mprd-local"
"$mprd" run --help
```

MPRD uses the [MIT license](../LICENSE). Running Tau is separately subject to IDNI AG’s terms. Review them for your intended use, including the restrictions on redistribution. The local install retains the package notices. Run `mprd-local --license` to view MPRD’s license and the Tau license link.

- For an existing licensed installation, set `TAU_BIN` to its executable. This path does not fetch or install Tau.
- For an offline install, set `MPRD_TAU_ARCHIVE` to the matching official package and `MPRD_TAU_LICENSE_FILE` to a local copy of its unmodified LICENSE.md.
- Unattended installation requires prior agreement by an authorized person. After reviewing and agreeing to the exact terms, set `MPRD_TAU_ACCEPTED_LICENSE_SHA256` to the SHA-256 of the reviewed file. For 0.8.6 the digest is `2b7f7abfabd69a5214781d4b1327f0c559d1d2dabfe579b84afde2a4132c4632`. Do not derive approval automatically from a download. A missing or different value stops an unattended install.

The installer uses a private build directory and runs a real preview before replacing its own launcher. It leaves the system PATH, existing mprd command and system Tau installation alone. A reinstall retains the earlier build. Use MPRD_PREFIX to install elsewhere. The launcher supports local runs and two offline policy checks. It builds without RISC Zero guest images.

## Check a policy

```bash
"$mprd" policy validate --file policies/execution/mprd_dispatch.tau
"$mprd" policy verify --file examples/dispatch/proposal.wff --cases examples/dispatch/cases.json
```

The first command asks Tau to generate a disposable artifact from a full specification. It neither compiles nor runs the artifact. The second asks Tau for the satisfiability of a single formula, alone and conjoined with each test condition. Use a formula without a final period or comments. A satisfiable formula may still admit unwanted behavior. Neither command grants authority to replace the embedded dispatch policy.

## Run the example

These commands use a fresh directory. The model controls only the proposal list. In an application, keep the CLI, approvals, outbox and destination under the operator's account. Pass the model a separate, unprivileged input channel.

```bash
set -eu
mprd="$HOME/.local/bin/mprd-local"
work=$(mktemp -d)
demo=examples/dispatch
step() {
    "$mprd" run --state "$demo/$1.json" --candidates "$demo/proposals.json" \
        --outbox "$work/queue" "${@:2}"
}
step state
step state --execute
step state --execute
step after-review --execute
step after-review --execute --materialize "$work/files"
cat "$work/files/release/1.txt"
```

| Call | Expected result |
|---|---|
| Preview | review at index 1 wins the 80-point tie with preview. No files enter the queue. |
| Execute | published creates queue/release/0.json. |
| Retry | replayed requires identical bytes and preserves the earlier file. |
| Approved step | publish wins at epoch 2 and creates queue/release/1.json. |
| Materialize | After a fresh policy evaluation and an exact receipt comparison, the executor writes files/release/1.txt. A second delivery returns already_materialized. |

For automation, add `--format json` and check the exit status. Standard error carries logs. A successful JSON result has status, item_hash and item. The two decision files are immutable by protocol. The operator still needs OS permissions and backups. Do not edit, reformat or remove these files. The example uses a prepared second snapshot to model an operator action. A real operator must make the approval decision.

## Supply your own data

- Use a new ASCII workflow identifier with letters, digits, hyphens and underscores. Start with step 0, previous null and positive epoch. For step n+1, supply the exact item_hash from step n and the same outbox. Changing a cap, action, payload, approval or policy requires a greater epoch. Numeric steps and caps are unsigned 64-bit values.
- Each operator action has a unique label and a nonempty UTF-8 payload up to 1,024 bytes. The operator supplies approved, risk and cost. The model may submit 1–64 proposals, each with a known label and signed 64-bit score. Each input file is limited to 1 MiB and the canonical state and action limits also apply. Unknown JSON fields fail validation.
- A candidate needs approval and must meet both inclusive caps. The highest score wins, then the earliest input index. An all-denied list fails before publication. Use denied.json to try it. No approval can come from model-supplied text.
- The default policy is dispatch-v1. For explicit pinning, pass the lowercase policy_hash in the preview as `--policy`. The legacy `--insecure-demo` flow is dry-run only. Its old risk predicate and ad hoc formula input cannot authorize an effect.
- Materialization only writes the exact authorized UTF-8 payload to a fixed relative path. It never reads a shell command, program, URL or path from a proposal. Keep a single stable destination per workflow. A different directory is a different effect namespace.

## Trust and recovery

The local operator controls both rule snapshots and all storage. The process verifies a fresh signed handoff and independently recomputes the winner. That signature is ephemeral. The JSON receipt supports local replay and cannot authenticate a remote operator. Treat an approved payload as data, including after writing it to disk.

The executor checks only the immediate predecessor. Preserve the full history in an operator-owned append-only location on a local filesystem supporting no-replace file creation and directory sync. A committed item remains deliverable under the supplied approval snapshot. Revocation requires the operator to withdraw the old snapshot or stop delivery. A malicious writer, a rolled-back directory, an additional outbox or a different destination invalidates the one-slot guarantee.

A crash between enqueue and delivery is recoverable. Retry the same command with the original inputs and roots. After an I/O error, inspect the destination and retry against the same path. A mismatch or partial record stops execution. Investigate it before further steps. Avoid inferring completion of any external action from a local item.

## Recheck the example

```bash
python3 tools/check_dispatch.py "$mprd"
TAU_BIN=$("$mprd" --tau-bin) python3 tools/policy/check_tau_contracts.py
```

For signed registry execution, see [the server migration guide](SIGNED_OFFERS.md). This is a separate build and trust model.
