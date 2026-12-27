# Self-Replacement Lineage

Impossible-by-default capability #11: when a part of the engine is replaced by a
native version, the engine says so in a signed receipt.

From the repository root, run:

```bash
./examples/16_self_replacement_lineage/verify.sh
```

It builds and runs
[`self_replacement_lineage_replay`](../self_replacement_lineage_replay.rs) on the
build workers. The program replaces the parser slot twice:

1. It takes a receipt that one of two approvers signed and changes it to ask for
   one approver. The engine refuses it.
2. It seals a signed way back, then promotes a first native version with a receipt
   that both approvers signed.
3. The way back is used, and the slot returns to the delegate.
4. A second native version is promoted.
5. It reads the stored lineage and checks that each step starts where the one
   before it ended, and that the last one ends at the active version.

The receipts, signatures, slot registry, and stored lineage are the engine's own.
The versions are made up: no parser is swapped, and the keys are fixed test keys.

## The JSON files here

> **Fixture shape check only.** Their hashes and the signature are placeholders,
> and `verify.sh` does not read them.

They show what the three records of one promotion look like:

- [`before_promotion.json`](./before_promotion.json): the component `parser_lite`
  and the hash of the delegate.
- [`after_promotion.json`](./after_promotion.json): the same component and the
  hash of the native version.
- [`lineage_receipt.json`](./lineage_receipt.json): which hash took the place of
  which, when, on what evidence, and a signature.

Node and Bun have no such record for their own parts. An application can log that
it swapped code, but the runtime does not say which version held authority.
