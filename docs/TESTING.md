# Testing (Unit, Property, Fuzz, and “Fail-Closed” Safety)

This repo treats “safe to change” as a primary objective. Tests are written to:

- validate **observable behavior** (not internal steps),
- prevent catastrophic failures on critical paths,
- keep correctness checks **deterministic**, **fast**, and **high-signal**.

Related docs:
- `docs/FUZZING.md` (coverage-guided fuzzing + stateful PBT pointers)
- `docs/SECURITY_FUZZING.md` (internal fuzzing workflow)
- `docs/TIER0_BOUNDARY_MATRIX.md` (explicit RC1 boundary-value inventory for critical surfaces)

## Local integration and proof checks

`python3 tools/check_installer.py` runs offline. It checks cancellation, notices and launcher behavior without fetching a runtime. Native Tau tests require a [separately licensed installation](SDK_QUICKSTART.md#install). After reviewing and accepting the terms for the intended CI use, an authorized operator can configure the GitHub Actions repository variable `MPRD_TAU_ACCEPTED_LICENSE_SHA256` with the reviewed digest. Never prefill it in a workflow or copy agreement from another organization. Remove it if authorization ends.

The CI summary reports a missing agreement and the native job is marked skipped. A skipped native job leaves qualification open. Require a successful **Native Tau contracts and local execution** job on the exact release revision before publishing a release. The standard workspace and receipt checks alone do not establish that result.

```bash
export RISC0_SKIP_BUILD=1
bash tools/install-local.sh
mprd="$HOME/.local/bin/mprd-local"
export TAU_BIN=$("$mprd" --tau-bin)
python3 tools/check_dispatch.py "$mprd"
python3 tools/policy/check_tau_contracts.py
cargo test --locked -p mprd-zk --test tau_interpreter_output_tests
cargo test --locked -p mprd-krr composition::tests -- --ignored
PROPTEST_CASES=2048 cargo test --locked -p mprd-core --lib policy_algebra
cargo test --locked --workspace --all-targets
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all --check
(cd proofs/lean && lake build)
bash proofs/mathlib/check.sh /path/to/mathlib4-v4.25.0
VERUS=/path/to/verus python3 proofs/verus/check_dispatch.py
```

The independent Tau checker requires all ten shipped contracts. The Rust harness runs generated gates when TAU_BIN is set. The genesis interface test uses external/tau-testnet/genesis.tau when present and exercises a two-input fixture otherwise. The CLI checker uses temporary directories and independent processes for concurrent and restart cases. The Verus harness checks the production function bodies and rejects a change that gives the latest tied candidate priority. Run the [real guest test](SIGNED_OFFERS.md) separately.

## Unit tests (Rust): practical rules

1) Test behavior, not implementation  
Assert outputs/state changes/events. If refactors break tests without behavior changes, tests are too coupled.

2) Keep tests deterministic + isolated  
No real network/filesystem/clock/randomness/env. Inject dependencies via traits (e.g., `Clock`, `Rng`, `Store`).

3) One reason to fail per test  
Split tests or use table-driven cases so failures are obvious.

4) Arrange–Act–Assert  
Make the “what” unmistakable.

5) Stable error assertions  
Prefer `matches!(...)`, error enums, and typed error kinds over string matching.

6) Mock boundaries, not internals  
Mock DB/HTTP clients at the edge; avoid deep call-chain mocks (create a seam instead).

7) Edge cases, systematically  
Empty/missing, min/max, off-by-one, invalid formats, duplicates, ordering, and “large but fast” inputs.

8) Keep tests fast  
Unit tests should be milliseconds. Put slow/IO-heavy checks in integration tests (`tests/`) or longer-running jobs.

9) Coverage is a map, not a goal  
Use coverage to find blind spots. Use mutation testing when you suspect assertions are too weak.

## Property-based tests (proptest): high-signal patterns

Property tests are most valuable when you can express an invariant or compare against an independent model.

### Strong property shapes
- **Round-trip**: `decode(encode(x)) == x`
- **Idempotence**: `normalize(normalize(x)) == normalize(x)`
- **Metamorphic**: transforming input in a known way transforms output predictably
- **Refinement**: optimized implementation == simple reference model
- **Conservation**: totals preserved, balances never negative, invariants hold

### Generator rules of thumb
- Prefer **valid-by-construction** strategies over `prop_assume!` filtering.
- Force edge cases with `prop_oneof!` (empty/0/1/MAX/duplicates/very long inputs).
- Optimize shrinking: generate from naturally-shrinking structures, or map from a simpler representation.

### Stateful systems: use model-based/state-machine testing
Generate sequences of operations, maintain a simple model state, and check equivalence after every step.

### Reproducibility
When a `proptest` fails, keep the minimized counterexample or the seed as a permanent regression.
This repo uses `proptest-regressions/` files (when generated) as regression artifacts; keep them in version control unless intentionally replaced with an explicit unit regression.

Useful env vars:
- `PROPTEST_CASES=256` (increase exploration)
- `PROPTEST_SEED=...` (reproduce a failing run)
- `PROPTEST_VERBOSE=1` (debugging)

## Mutation testing (optional, high ROI)

Mutation testing answers: “Would tests fail if the code were subtly wrong?”
Use it when:
- coverage is high but bugs still slip through,
- tests feel too “happy-path”,
- properties exist but don’t actually constrain behavior.

Suggested tool (external): `cargo-mutants` (run locally; not required for normal development).

## Miri + sanitizers (optional)

For `unsafe` code or very tricky logic, these runs catch classes of bugs unit tests miss.

Miri:
- `rustup +nightly component add miri`
- `cargo +nightly miri test -p <crate>`

Sanitizers (nightly):
- `RUSTFLAGS=\"-Zsanitizer=address\" cargo +nightly test -p <crate>`

## Quick commands

- Fast local loop: `tools/test.sh fast`
- Deeper exploration: `PROPTEST_CASES=512 tools/test.sh pbt-core`

## Invariant rail (Tokenomics v6)

Tokenomics v6 includes an **invariant checking rail** intended to catch “should be impossible” states and
produce **minimal counterexample traces**.

- CLI fuzzer: `mprd tokenomics fuzz-invariants-v6 --seed 1 --steps 300 --iters 50 --operators 4`
- Core API:
  - `tokenomics_v6::first_invariant_counterexample_v1(...)`
  - `tokenomics_v6::minimize_counterexample_v1(...)`
