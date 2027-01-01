# Rust model checking

Run from the repository root using Kani 0.69.0 with its matching Rust toolchain. Use one job per MPB check. Symbolic 64-bit arithmetic and dynamic stack indices can be memory intensive.

```sh
python3 proofs/kani/check_machines.py
python3 proofs/kani/check_signed.py
python3 proofs/kani/check_approvals.py
RUSTFLAGS=--edition=2021 kani --output-format terse --jobs 1 proofs/kani/mpb.rs
```

The checker imports the generated modules directly. It derives symbolic states and commands from the Rust declarations. For each machine, it checks the initial invariant, absence of panic on a step, rejection of invalid pre-states and preservation of the declared invariant on success. The generator requires a match between the declared modules and the directories it finds. It stops on unsupported declarations. Each possible enum variant has a symbolic input. No cash amount, index or time value is sampled.

These checks cannot establish that a particular invariant captures all application requirements. A transition that always rejects can preserve an invariant. Retain positive transition tests and the policy-specific contracts.

The MPB harness includes the actual VM source. It checks all stack depths, registers, fuel and instruction bytes for one instruction with input lengths zero through ten. The longest instruction reads nine bytes. Every continuation must consume its declared width within the slice and one unit of fuel. The six comparison proofs each check two loads, comparison and halt, including out-of-range registers and insufficient fuel, against the optimized path. A separate proof characterizes the accepted six-byte patterns. This is a local proof of the step and of one class of programs. The whole Rust process, arbitrary programs and host-to-RISC-V compilation are outside its scope.

## Signed delivery

The signed harness extracts the current Rust bodies for preclaim, replay witness construction and finalization, packet enrichment, and the boxed ready executor. The model supplies the token, validator interface, clock, capacity, file operations and sink. It adds a lifetime to the tracker to share the modeled directory between attempts. Diagnostic formatting is excluded. A grant must be durable before the sink sees a packet, all required checks must have passed, and replay clearance must be carried in that packet. Two attempts with fresh action values, independently arbitrary outcomes and a shared key must produce at most one invocation. A successful first claim followed by a failed send still spends the slot.

The model assumes serialized exclusive creation, a stable key, and a file that survives a successful sync. It cannot establish those properties for a deployment or prove what a receiver does. See the [storage contract](../../docs/SIGNED_OFFERS.md). The Lean [trace model](../lean/MPRD_ProofExecution.lean) covers arbitrary finite sequences under these assumptions. The Rust tests race twelve workers and exercise process exit before acknowledgement.

## Governed offers

The approval harness extracts the production Rust gate constructor, witness reconciliation and token comparison. It checks authorization in both directions for every role combination, rejection of unequal witnesses, preservation of admitted fields and exact equality of the selected policy, registry, state, action and replay slot. Diagnostic strings, paths and the gate stored outside the comparison are abstracted. These checks assume the inputs reflect authenticated documents. They exclude parsing, signature verification, I/O, proving and receiver behavior. The signed HTTP qualification test exercises those interfaces with temporary keys.
