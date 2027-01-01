# Migrating the signed MPB server

The production run handler accepts an ordered list of offer labels. Earlier builds selected a fixed noop with an allow-all host hint. Clients that send an empty request must migrate. Keep the old binary and checkpoint together until the new pair has been qualified. Do not reuse the local dispatch JSON as a server request.

## Sign the offer catalog

The operator prepares an ordinary SignedStateSnapshotV1. Set the following entries in its signed fields map before signing.

| Field | Value |
|---|---|
| mprd_policy_v1 | Value::Bytes containing the 32 raw bytes of the registry-authorized MPB policy hash |
| mprd_offer_v1_review | Value::Bytes containing candidate_hash_preimage for the review action |
| mprd_offer_v1_publish | Value::Bytes containing candidate_hash_preimage for the publish action |
| Policy observations | Numeric or Boolean values consumed by the MPB register bindings |

Use the canonical encoder in mprd_core::hash. It binds the action type, signed 64-bit score and typed parameters in canonical order. This path uses the existing v1 noop and http_call schemas. A local enqueue_v1 item has no authority here. Only include actions the snapshot signer authorizes for consideration under that policy. Each label is a short ASCII name. The key including its prefix must fit 64 bytes. The total canonical state is bounded at 64 KiB.

The authenticated client posts to `/api/v1/run` with JSON like this.

```json
{"proposals":["review","publish"]}
```

Use 1–64 distinct labels. The caller can choose a subset and break equal-score ties through ordering. If an application requires a complete or fixed candidate set, enforce that additional constraint before this endpoint. The caller cannot submit scores, actions, state, policy or a destination. The endpoint sends a verified decision envelope to the configured HTTP receiver. The receiver interprets the authorized action and must apply its own delivery policy.

## Verification and replay

1. Verify the registry checkpoint, guest manifest and snapshot signatures. Resolve the pinned MPB artifact through the registry provider, require source mapping and check the artifact hash. A source mapping by itself does not prove compiler equivalence.
2. Decode every signed offer. Require a byte-for-byte canonical round trip and validate the action schema. Use the candidate score for the reserved score register. Other numeric bindings prefer state to action parameters. Missing, nonnumeric or overflowing bindings and aliased registers stop the request.
3. Evaluate MPB with pinned fuel on the host. The guest independently replays the bytecode and selection. A receipt must verify against the operator-approved manifest and all bindings before execution.
4. Use a persistent nonce store. The nonce derives from the signed state hash and state epoch. Reordering an offer list gives no new nonce. Issue a fresh signed state for the next decision. Keep the nonce store, registry and effect journal together across restarts.

The file adapter writes an audit record for the selected action. The remote adapter sends an envelope to the operator's configured /execute endpoint with an Idempotency-Key. Inspect an unresolved pending marker against the receiver's record before promotion or clearance. Stop active writers during manual resolution. Never infer a remote commit from a timeout. A marker only contains the recovery identity, so retain the signed input and audit record separately.

## Operational limits

The CPU service admits one production proof at a time per process. A concurrent request receives a busy response. A disconnected client does not release a worker that is still proving. A used nonce can short-circuit proving. The signed server uses an exclusive, durable reservation before handing the verified action to the sink. The reservation key includes the policy and snapshot nonce. Changing the winning action, caller, token time or sink cannot open another slot.

Use a dedicated persistent local directory on one Linux filesystem with working advisory locks, atomic exclusive creation, file sync and directory sync. Pre-create it under a durable operator-owned parent. Every writer must run the same reservation protocol and use the same directory. Never share it with a cleanup job or a generic post-success nonce tracker. A directory lock serializes capacity checks. Counting costs one directory scan per admitted decision. The default limit is 100,000. An unreadable directory or a full store stops execution. Monitor occupancy and disk space. A token's expiry does not retire the signed snapshot. Do not prune reservations based on token age.

This is a one-attempt contract. A process exit after reservation may prevent delivery. Treat every spent slot without a known result as unresolved. Reconcile the signed snapshot, audit record, file or HTTP marker and receiver record. Only an authorized state issuer may start a new attempt under a new snapshot after reconciliation. For migration, stop older writers, retain all prior records and retire any snapshot whose history is incomplete. Restoring an older nonce directory separately from a live receiver invalidates the guarantee. The generic time-limited trackers still require retention greater than age plus skew.

Both the verified decision and execution-ready audit writes are required before production delivery. The service reloads the registry and reauthenticates the current state before handing off to the configured sink. A changed or unreadable input stops the handoff. This still leaves a race after the final observation. A receiver requiring atomic epoch transitions must coordinate with its state authority.

## Qualification

Run the [RISC Zero 3.2.0 release checks](../methods/README.md). The local Tau installer deliberately omits the guest images. The signed profile requires the proof build and independently authorized manifests. A temporary test key cannot authorize a live deployment.

MPB uses the VM SHA-256 provider. The host computes the expected commitments independently with sha2. Every offer stays in the ordered commitment. The guest evaluates policy only when the offer could beat the current winner. Ties preserve the earlier winner. The default proving segment exponent is 18. MPRD_MPB_SEGMENT_PO2 accepts 16 through 20.

## Following a handoff in the operator API

Before calling the guarded executor, signed serving persists a delivery intent tied to the decision ID. The operator store requires the verified decision, permitted verdict and all three audit hashes. The status is `unresolved` until a definitive response is recorded. Read it through the decisions API with the pending filter. The terminal panel shows WAIT. An unresolved record is excluded from automatic decision pruning, including after a restart. Review the decision, permanent slot and receiver journal together. An intent alone does not establish that the request left the process.

A positive acknowledgement produces `success`. An explicit negative result produces `failed`. Missing or malformed responses leave the intent unresolved. If the sink responds but the final audit write fails, the API preserves the reported result with a reconciliation warning. The operator store records duration and executor name and omits the receiver's free-form message. No status update authorizes another attempt.

The qualification gate covers a local receiver that accepts a request and returns an incomplete acknowledgement. It requires one request, an unresolved decision, a pending effect marker, refusal of the reordered request, and refusal to restart active service while the marker remains pending. Keep operator and nonce storage on the same persistent installation across restarts. Receiver reconciliation remains an operator decision.
