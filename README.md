# MPRD: Model Proposes, Rules Decide

[![DOI](https://zenodo.org/badge/1113028896.svg)](https://zenodo.org/badge/latestdoi/1113028896)

An AI model can rank actions. An operator controls what those actions mean, which rules apply and where an allowed result can go. MPRD evaluates the proposals, selects the highest allowed score with first-in-order ties, and verifies the selected action before handing it to an executor.

## Try a release review

Run these commands from the repository root with Bash and rustup. The installer displays the [separate Tau 0.8.6 license](https://github.com/IDNI/tau-lang/blob/v0.8.6/LICENSE.md) for your agreement before fetching the official runtime. It checks the archive, builds the local command and tests a preview. You can supply an existing licensed executable with `TAU_BIN`. No administrator privileges or remote service are required.

```bash
bash tools/install-local.sh
"$HOME/.local/bin/mprd-local" run \
  --state examples/dispatch/state.json \
  --candidates examples/dispatch/proposals.json
```

The model gives publishing 100 points. The operator has approved review and preview, each worth 80. Review wins because it comes first. The [walkthrough](docs/SDK_QUICKSTART.md) shows how to enqueue that decision, change the approval in a linked second snapshot and write the approved release notes exactly once per local file path.

## Execution boundaries

| Path | Who supplies the facts | Observable effect |
|---|---|---|
| Local preview | Trusted operator JSON and model scores | Prints a proposed receipt |
| Local execute | Same inputs and a named workflow step | Publishes an immutable JSON queue item |
| Local materialize | Same inputs plus an exact committed item | Writes a UTF-8 file after fresh evaluation |
| Signed server | Verified registry, snapshot and model-proposed offer labels | Verifies a guest receipt before a configured file or HTTP executor |

The local path uses real Tau and an independent integer calculation. It trusts the machine and operator. The server needs separate guest images and signed trust anchors. See [signed offers and migration](docs/SIGNED_OFFERS.md) before using it. The demo allows all candidates and cannot execute through the local run command.

A model must have no write access to policy inputs, executable binaries, delivery paths or credentials. A remote receiver must enforce its idempotency contract. Loss of a response after a send requires reconciliation. [Production readiness](docs/PRODUCTION_READINESS.md) lists the remaining deployment conditions.

## Signed execution

For the signed server use [RISC Zero 3.2.0 and the three qualified image IDs](methods/README.md). The Linux x86-64 release check generates and verifies real receipts and exercises the signed file executor under temporary keys.

```bash
tools/install-risc0.sh
tools/qualify-risc0.sh
```

Regenerate older receipts before switching verifiers. Keep operator-signed manifests and effect history under independent control. See [release obligations](docs/RC1_BLOCKERS.md).

## Proofs and tests

- Lean covers the decision model, including vote thresholds, grouping under future limits and immutable publication. Mathlib checks minimum summary sizes for the declared observations.
- [Verus](proofs/verus/check_dispatch.py) checks the eligibility and winner functions. The [execution contracts](proofs/verus/check_execution.py) cover timestamp arithmetic, workflow order, the local publication guard and MPB selection predicates.
- [Kani](proofs/kani/README.md) checks all generated state machines, the VM instruction step and the two-load comparison optimization. System calls and external services remain integration obligations.
- [Policy certification](docs/POLICY_CERTIFICATION.md) describes the decision diagram checks. [Testing](docs/TESTING.md) includes the native Tau replay and end-to-end checks.

## Project Structure

```
MPRD/
├── crates/
│   ├── mprd-core/        # Core types, selector, orchestrator
│   ├── mprd-zk/          # ZK infrastructure, governance profiles
│   ├── mprd-adapters/    # External system adapters
│   ├── mprd-proof/       # Proof generation utilities
│   ├── mprd-cli/         # Command-line interface
│   └── mprd-risc0-shared/ # Shared Risc0 types
├── methods/              # Risc0 guest methods
├── policies/             # Tau governance specifications
│   └── governance/
│       └── canonical/    # Production-ready governance specs
├── proofs/               # Proof artifacts (Lean / verification scripts)
└── docs/                 # Documentation
```

## Key Features

### Governance Profiles
```rust
use mprd_zk::{GovernanceProfile, UpdateKind, GovernanceGateInput};

// Create hybrid governance (separate app/safety committees)
let profile = GovernanceProfile::hybrid(
    2, app_members,      // 2-of-N app committee
    3, safety_members,   // 3-of-N safety committee
    "chain_id", "app_id",
)?;

// Check authorization
let input = profile.check_authorization(
    UpdateKind::PolicyTweak,
    &app_signatures,
    &safety_signatures,
    link_ok,
);

// Validate (mirrors Tau spec logic)
let accepted = GovernanceProfile::would_accept(&input);
```

### Canonical Tau Specs
Executable governance examples in `policies/governance/canonical/`:

| Spec | Purpose |
|------|---------|
| `mprd_governance_gate.tau` | Main governance gate (sbf-only) |
| `mprd_committee_quorum.tau` | Three-voter quorum and unanimity |
| `mprd_timelock.tau` | Two-phase commit with delay |
| `mprd_escalation.tau` | Risk-tiered authorization |
| `mprd_conviction.tau` | Time-weighted voting |

## Building

```bash
# Host checks with the guest build disabled
RISC0_SKIP_BUILD=1 cargo test --locked --workspace --all-targets
# Real guest and signed-manifest checks are described in docs/SIGNED_OFFERS.md
```

## Documentation

| Topic | Description |
|-------|-------------|
| [**SDK Quickstart**](docs/SDK_QUICKSTART.md) | Run a two-step local workflow |
| [**Policy Algebra**](docs/POLICY_ALGEBRA.md) | How to write Tau governance specs |
| [**Production Readiness**](docs/PRODUCTION_READINESS.md) | Pre-deployment checklist |
| [**Security Hardening**](docs/SECURITY_HARDENING_CHECKLIST.md) | Security best practices |
| [**MPRD Security Whitepaper (PDF)**](docs/whitepapers/MPRD_Security_Whitepaper.pdf) | Community draft: intelligence–agency separation, executor boundary, and verification rails |
| [**Testing Guide**](docs/TESTING.md) | Testing strategies and commands |
| [**CEO Menu Modes**](docs/CEO_MENU_MODES.md) | Algorithmic tokenomics controller |
| [**CEO Simplex POR (Whitepaper PDF)**](public/whitepapers/CEO_Simplex_POR_Whitepaper.pdf) | Guarded simplex transfers, constant-time independence oracle, and certified commutation + trace swap + canonicalization invariance results |
| [**ZK Production**](docs/PRODUCTION_ZK.md) | ZK proof deployment guide |

## Testing

```bash
# Run host tests
RISC0_SKIP_BUILD=1 cargo test --locked

# Run governance tests
RISC0_SKIP_BUILD=1 cargo test -p mprd-zk -- governance

# Run Tau interpreter tests
TAU_BIN=$("$HOME/.local/bin/mprd-local" --tau-bin) RISC0_SKIP_BUILD=1 cargo test -p mprd-zk --test tau_interpreter_output_tests
```

## Operator Console Retention

The operator console keeps a local decision history on disk. Retention can be controlled at runtime:

- `MPRD_OPERATOR_DECISION_RETENTION_DAYS` (default `30`, `0` disables time-based pruning)
- `MPRD_OPERATOR_DECISION_MAX` (default `10000`, `0` disables size cap)

Settings are persisted in the operator store (`settings.json`) and can be updated live via `POST /api/settings`.
You can trigger an immediate prune via `POST /api/settings/prune`.

## License

MPRD is available under the [MIT License](LICENSE). Keep the copyright and permission notice with copies or substantial portions.

The local policy examples execute an external Tau Language Framework. IDNI AG [licenses Tau separately](https://github.com/IDNI/tau-lang/blob/v0.8.6/LICENSE.md). Its terms cover specified Tau Net uses, education, research, noncommercial use and a 30-day internal evaluation. Review the restrictions on commercial use and redistribution. Contact IDNI AG for uses outside the grant. The repository contains no Tau runtime. Keep it out of redistributed MPRD packages.

See the [installation and automation instructions](docs/SDK_QUICKSTART.md#install) for license review, existing installations and offline use.
