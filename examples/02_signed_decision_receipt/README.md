# Signed Decision Receipt

This example turns the `franken-decision-demo` binary into a user-runnable receipt workflow.

From the repository root, run:

```bash
cargo run --bin franken-decision-demo
```

The binary prints a JSON receipt like [`sample_receipt.json`](./sample_receipt.json).

Use [`verify.sh`](./verify.sh) to run the demo and assert the receipt contract with `jq`:

```bash
./examples/02_signed_decision_receipt/verify.sh
```

## Field Guide

- `decision`: the live guardplane containment verdict chosen by `ExecutionOrchestrator` for a real program (`source_executed`) whose publisher the operator distrusts. The guard sandboxes its host call, and the sandbox policy refuses it.
- `trusted_run`: the control. The same program without that distrust is allowed and runs to its end.
- `rationale`: human-readable explanation of the executed instruction footprint, posterior shift, and containment verdict.
- `posterior_after_millionths`: the posterior non-benign risk mass (`1_000_000 - p_benign`) after live execution, encoded on a `0..=1_000_000` scale.
- `replay_seed`: deterministic seed anchor for replay correlation.
- `ed25519_signature_hex` & `verification_key_hex`: a real 64-byte Ed25519 signature (128 lowercase hex chars) and fresh per-invocation OS-entropy 32-byte public verification key (64 lowercase hex chars) over `signed_payload`, cryptographically verified before emission (no hardcoded signing key). `signature_hex` is the 64-hex SHA-256 fingerprint of the Ed25519 signature bytes.
