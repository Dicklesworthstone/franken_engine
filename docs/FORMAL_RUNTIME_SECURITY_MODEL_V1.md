# Formal Runtime Security Model V1

This document is the current mathematical model boundary for FrankenEngine
runtime security. It is deliberately narrower than the long-term theorem-backed
vision: the shipped repository now has explicit finite algebra models and
executable invariant checks, while end-to-end machine-checked proofs for all
security decision algorithms remain hypothesis/target work in the
claim-to-proof matrix.

## Scope

The model covers two enforcement layers used by untrusted extension execution:

- IFC labels and flow authorization in `crates/franken-engine/src/ifc_artifacts.rs`.
- Runtime capability profiles in `crates/franken-engine/src/capability.rs`.

The extracted `crates/franken-core/src/ifc_artifacts.rs` has its own IFC types.
The label-algebra and flow-envelope repairs below apply to both crates; this
is not a claim that their entire policy and receipt APIs are identical.

It does not claim a complete theorem proof for parser correctness, JavaScript
semantic equivalence, probabilistic guardplane optimality, TEE attestation,
transparency-log governance, or proof-carrying optimization.

## IFC Label Algebra

Let `L` be the finite built-in label set:

`Public < Internal < Confidential < Secret < TopSecret`

Custom labels extend the carrier set with an explicit non-negative `u32` level.
Two relations must be distinguished:

- **Sensitivity flow:** `a.can_flow_to(b)` means `a.level() <= b.level()`.
  Distinct labels at the same level can flow to one another. On exact label
  identities this is a preorder, not an antisymmetric order.
- **Exact deterministic order:** `Label::Ord` first compares levels, then puts
  a built-in before a same-level custom label, then orders same-level custom
  labels by name. This is the order used by deterministic collections and by
  label selection in `join` and `meet`.

Both runtime crates select `join(a, b) = max_Ord(a, b)` and
`meet(a, b) = min_Ord(a, b)`. Their sensitivity levels remain respectively
`max(a.level(), b.level())` and `min(a.level(), b.level())`. The same-level
selection rule matters: choosing the left operand on ties makes the exact
computed label, its serialized bytes, and a subsequent exact-label policy
lookup depend on operand order.

Executable obligations:

- Join and meet are idempotent, commutative, associative, and satisfy absorption.
- Join is the least upper bound and meet the greatest lower bound under the
  exact deterministic order; their levels also bound the input sensitivities.
- Computed IR2 labels use `Label::join_all`, so derived data is at least as
  sensitive as every direct input. Empty computed input retains `Public`.
- The focused cross-crate regression suite exercises the built-ins and custom
  labels sharing levels, including `u32::MAX`, plus computed-label serialization
  and exact-policy outcomes. Finite regression coverage is not a theorem over
  arbitrary program execution.

A selected label is not a union of provenance identities. These operations do
not preserve every contributing origin-specific policy prohibition. The repair
removes operand-order dependence; it does not establish full provenance-set
noninterference.

## IFC Flow Policy Semantics

For the **engine** policy `P`, source `s`, and sink `k`,
`FlowPolicy::is_flow_allowed(s, k)` applies this precedence:

1. An exact explicit prohibition returns `Prohibited`.
2. An exact explicit allow returns `Allowed`.
3. An exact declassification route returns `DeclassificationRequired`, even
   when the pair is lattice-legal.
4. Only `FlowPolicyEnforcement::LatticeOpen` admits an otherwise lattice-legal
   pair as `LatticeAllowed`.
5. All remaining flows return `Denied`.

`AllowlistOnly` is the enum default and the serde default for a missing
`enforcement_mode`. `is_flow_allowed_strict` explicitly selects that mode.
Neither lattice legality nor a configured route is permission to bypass an
explicit prohibition. A route identifies a pending obligation, not an executed
declassification.

The **extracted core** policy still has the older interface without an
`enforcement_mode` field and checks lattice legality before declassification
routes. That pre-existing difference is not changed by this repair. Tests of
shared exact-rule behavior construct the engine fixture with explicit
`AllowlistOnly`; they do not assert blanket policy equivalence or weaken the
engine default to match the core.

## Control Decided by Labelled Data

`baseline_interpreter/implicit_flow.rs` keeps one label per run, `run_label`,
which only rises. The rule gives every operation with a labelled operand one
default outcome that does not depend on the operand, and joins the operand's
label into `run_label` on any other outcome:

- Default "completes normally": the label rises if the operation throws.
- Default "runs no guest code": it rises if a getter, trap, coercion hook,
  iterator method, callback or thenable runs.
- No default: a branch, the choice of a callee or of the object or key of a
  write, a length, an iteration count, and any builtin that changes state or is
  not on the reviewed list. The label always rises.

Every other operation labels its result with the join of its operands.

A promise or request handle carries only the labels of the request, because it
exists whatever the answer is. The answer's label is on the settled value. If the
answer decides that a promise is rejected or an error callback runs, the label
rises: after a failed request, later sends to a public sink are refused.

Each network, file, console, process and exit-code sink checks
`join(value label, run_label)` against its clearance.

If the rule is complete, two runs whose `run_label` stays within a sink's
clearance have taken the same defaults and differ only inside labelled values,
so what that sink has received in either run is a prefix of one fixed sequence.
An observer then learns at most where the sequence stops: `log2(n + 1)` bits for
`n` outputs, and more over repeated runs. This is an argument about the rule,
checked by generated pairs of runs and by hand-written programs. It is not a
machine-checked proof, and completeness of the reviewed builtin list is assumed.
Budget exhaustion, the virtual clock, real time and the counts in a run's report,
such as `instructions_executed`, are outside it.

## What the Network Answers

An answer, or the failure to get one, is `Internal`, because an allowed address
can be an internal service. The network sink takes only `Public`, so a program
whose next request depends on an earlier answer is refused.

An `agent-sandbox` manifest can name origins that answer only public data in
`public_network_origins`. What such an origin answers then has the label of the
request it answers. So the answer to a request that carried protected data, or
that protected data decided, stays protected. The operator vouches for the
origin; nothing checks that its answers are public.

The declaration is matched against the address and TLS flag that the transport
connects with, taken from the same function. A name counts only over `https`,
where the certificate proves who answered. A numeric address also counts over
`http`, and must be in `network_allowlist` if there is one. Every redirect is
judged by its own destination. The declaration grants no access, free manifest
metadata cannot make one, and it is part of the signed replay input. The value
returned directly by the old synchronous form `http.get(url)` stays `Internal`.

## What a File Tells

What `fs` reads is `Internal`, or has the label of `ifc.file_read_class` if that
is higher. The class covers the bytes of a file and what follows from them, its
size and the number of bytes that a read returned. Whether a file exists, its
name, its kind, its mode and its times stay `Internal`.

## What the Module Loader Reads

The program and its modules are public: the operator chose them, and the engine
gives their text away in errors, stacks and `Function.prototype.toString`. The
files under `host_io_root` are not, and the loader can reach the same files
when that folder lies in the program's own. So before `require`, `import`,
`require.resolve` or `import.meta.resolve` asks for a path there, `run_label`
rises to what `fs` gives: `Internal` for whether a file exists, and the label
of `ifc.file_read_class` if it does. It rises for the run and not for a value,
because the module can show its contents by an error, by an export or by what
it does.

A program whose own modules lie under `host_io_root` therefore sends nothing to
the network after it has loaded one. A module anywhere else is `Public` like the
program, with these exceptions, which are `Internal`:

- **A file that the program may have written.** That is every module if the
  program may start processes, or may write files and the engine does not know
  the folder of `fs`. `agent-sandbox` always tells it. A program could otherwise
  write a secret into a file and load it as code.
- **Data beside the program.** The value of a JSON file outside `node_modules`
  is `Internal`, because it may be a credential, and a file that is no JSON
  raises `run_label` when its load fails. Any other file there that has
  no extension of a script or of WebAssembly (`require('./.env')`) raises
  `run_label`: it runs as JavaScript, and the error that this causes quotes it.
- **A module from a resolver that an embedder installed.** The interface does
  not say when such a resolver read its files.

So a program can send what a script in its own folder exports, such as a key in
`config.js`. Protected data that a module reads while it runs keeps its label on
every way out of the module. If it chose the names of the exports
(`module.exports = JSON.parse(text)`), the namespace shows them under its label,
and importing a name that is not among them raises `run_label`.

## What the Environment Holds

An environment variable is `Secret`, because an embedder may pass on its own.
An `agent-sandbox` run never reads the host's environment. Its variables are the
ones the operator wrote into the manifest's `environment`, and they are
`Internal` like the files of the sandbox: a program may print one, and may not
send one without approval. `ifc.file_read_class` raises both. Free manifest
metadata cannot lower the label, and neither can a program that names the
`env:setting_*` operation itself.

## Operator Approval of One Network Request

`egress_approval.rs` lets an operator lift the network refusal for one request.
The approval is signed and names the extension, the destination (method, scheme,
host, port), the label of the data, the highest label the operator accepts as
having steered the program, a validity window and a number of uses. It commits
to the whole request (method, URL, headers, body) with an HMAC.

The interpreter consults approvals only for a request whose labels the ordinary
sink check would refuse, and sends only if every field matches. With approvals
installed, `fetch` is decided on the finished request and not on its arguments.
What this gives:

- **What is released is what was approved.** The request that arrives is byte
  for byte the one the operator could read. The guest chooses only whether and
  when it is sent. If `run_label` is above public, that choice depends on
  labelled data, and the operator has to accept its label by name.
- **No more sends than approved.** A use is claimed before sending, by creating
  a file that must not exist and syncing its directory. Concurrent runs cannot
  claim the same use, and a crash loses the use. This assumes the directory is
  on one local filesystem, is not restored from a copy, and is not writable by
  the guest; `agent-sandbox` refuses an approval inside `host_io_root`.
- **An approval does not confirm guesses.** Its HMAC key is derived from a key
  that only the operator and the runtime hold. The saved request and the
  operator's replay record do contain the data.

A redirect is a new request and needs its own approval. Validity is judged once,
when the run starts, so a run can still send after the window closes. Replay
uses the recorded approvals and touches no use files. File writes, console
output, process arguments and compile-time flow refusals cannot be approved.

## The Signed Record of How a Run Ended

Every ended run has one entry whose signed metadata carries `terminal_record`.
Its decision type says what kind of ending it was:

| Type | Meaning |
|---|---|
| `SecurityAction` | The guardplane, a capability or flow check, or an existing quarantine decided. The action is `allow` for a normal run. |
| `GuestFailure` | The program threw or hit a runtime error. |
| `ResourceLimit` | An instruction, memory, stack, console, host I/O or work budget ran out. |
| `ProgramRejected` | The program was refused before it ran; `rejection_kind` says whether for ambient authority, a static flow or something else. |
| `ExtensionLifecycle` | The run was cancelled or the runtime failed. |

So containments are the terminal `SecurityAction` entries whose action is not
`allow`. The record names the kind of error but not its text, which can hold
protected data; `failed_execution_context_hash` commits to the exact error. A run
that cannot be replayed says why in `replay_unavailable`.

A library caller receives the record in the returned error. For a program that
never got a cell it calls `record_refusal_evidence`; refusing a contained
extension is signed at once, with a link to its containment receipt. Records
before schema 2.1 file every failure as `SecurityAction` with action `terminate`
and have no terminal mark. Replay still checks them by that rule.

## Admission of Signed Packages, and Quarantine

`package_admission.rs` decides whether a signed package may run, before any of
it is parsed. The publisher's manifest lists every file with its hash, the file
that runs and the capabilities it needs. The operator supplies a trust file,
whose digest every run must name, and a revocation list. `run` and
`agent-sandbox` admit a package only if all of this holds:

- a trusted, unexpired publisher signed the manifest and owns its scope;
- every listed file has its signed bytes, and the program is the signed entry;
- the list is signed by the pinned authority, is no older than one this machine
  has used, and names neither the publisher, the package nor any of its files.

The run gets no capability that the manifest does not declare. The module loader
compares each file again when it reads it and refuses files that are not listed,
so a change between the check and the load is caught. Without a package the
report says `unsigned`, and `FRANKENENGINE_REQUIRE_SIGNED_PACKAGES=1` refuses the
run.

A quarantine covers the extension id with any program, and the program's exact
bytes under any id. Both records are kept in `--state-db` or a default database,
so later processes see them. An unreadable database refuses every run.

What this does not give:

- Any change to an unsigned program, even a space, makes it another program.
  Only a signature ties versions to a publisher.
- Files that the program reads as data through `fs` are not compared.
- A machine that has never used a newer list cannot tell that a list is old, and
  a restored copy of the database forgets what it knew.
- An ordinary `run` rarely ends in quarantine by itself; `frankenctl quarantine`
  is the operator's way to make one. No command lifts it.

## Calls Into a Loaded Extension

`frankenctl run --calls` runs the entry module once and then calls what it
exports, one JSON line per call. Library users install a
`extension_calls::CallSession` on the orchestrator instead.

| What | From one call to the next |
|---|---|
| Heap, module state, timers, unsettled promises | Stay. Timers run while a call or the end of the session waits for them. |
| Instruction budget | Fresh for each call. Loading the program and finishing its timers share the budget of the run. A spent budget ends the instance. |
| Capabilities | Those of the run. A denied one ends the instance. |
| Labels | A call's arguments carry the label the host gives them. Which export is called and with how many arguments is not protected. If labelled data decides what runs, the program keeps that label in every later call. |
| Thrown error or rejected promise | Belongs to its call. The next call is served. |
| Quarantine or revocation | Checked again before a call when the state database, trust file or revocation list changed, and at least once a second. The refused call and pending timers do not run. |

Each call is a record in a hash chain: export, arguments, label, budget, result
and instructions used. The signed evidence holds the number of calls and the
head of the chain. The replay input holds the whole log; replay calls the
exports again and names the first call that differs. Calls are not signed one by
one, so evidence exists only once the session has ended. A process that is
killed leaves the answers it gave, each with its chain head, and no signature.

Other limits:

- Memory is collected between calls and between the jobs of an asynchronous one,
  never while a function runs. So a single call that allocates more than the heap
  limit ends the instance even if most of it is garbage. Timer callbacks have the
  same limit.
- The call log, arguments included, grows for as long as the session lasts.
- `agent-sandbox` does not take `--calls`, and neither does a run with
  `--data-contract`.

## Flow-Envelope Sealed-Sink Authorization

`FlowEnvelope::assess_flow_authorization` is a separate authorization boundary
from the policy predicate. It first requires exact source membership in
`producible_labels` and sink membership in `accessible_clearances`.
`envelope_authorized` reports that membership plus the sink's numeric clearance
ceiling; only `flow_authorized` represents immediate permission.

For `SealedSink`, every source whose sensitivity is at least
`Label::Secret.level()` requires declassification, including custom labels.
Matching only the enum variants `Secret | TopSecret` incorrectly admitted a
custom level-3 label without the authorization required for built-in `Secret`.
Both crates now use the numeric level for this decision.

- An in-scope level-3 source without a matching grant remains denied and emits
  `ExplicitAuthorizationRequired`.
- An in-scope higher-level source without a matching grant remains denied and
  emits `DeclassificationObligationRequired`.
- An existing matching built-in grant materializes a concrete obligation;
  immediate permission remains denied until the separate enforcement step.
- A built-in `sealed_sink:secret:...` or `sealed_sink:top_secret:...` grant does
  not authorize a custom label with the same name or level. Custom-label grant
  syntax is not introduced by this repair.
- A grant cannot bypass source or sink membership. Other sink classes retain
  their existing clearance behavior.

The core now reports missing authorization as pending, matching the engine's
assessment interface. Its previous false permission result remains false;
three existing tests retain the denial assertion and now require the exact
blocking advisory instead of claiming no declassification is pending.

## Cryptographic Authenticator (`HMAC`) IFC Ingress-Denial Contract (`bd-vw7s1`)

Cryptographic one-wayness is not information-flow declassification: for a known
message and a low-entropy secret key (such as Node compatibility fixture
`crypto/0015` using `'secret'`), an emitted HMAC tag acts as an offline key
verifier. Furthermore, generic `DeclassificationReceipt` records authorize a
`(source_label, sink_clearance)` obligation pre-execution and do not bind the
computed authenticator bytes at the sink.

Accordingly, `franken_engine` enforces a strict **authenticated-ingress denial
contract** across both static IR2 flow inference (`lowering_pipeline`) and
baseline-interpreter runtime execution (`core_objects_and_descriptors.rs`):

- **Finite ingress clearance (`Internal`):** Both `crypto.createHmac(alg, key)`
  (`builtin:CryptoCreateHmac`) and `hmac.update(data, encoding)`
  (`builtin:CryptoObjectUpdate` when the receiver is an HMAC handle) carry
  effective sink clearance `Label::Internal`. Any input with sensitivity above
  `Internal` (including `Confidential`, `Secret`, `TopSecret`, or same/higher
  numeric custom labels, whether direct, backing-storage-mutated on a `Buffer` /
  `TypedArray` / `DataView`, or tainted via active execution-context / PC flow)
  is denied before an `HmacActive` lifecycle can be created or advanced.
- **No generic receipt bypass:** Runtime HMAC ingress enforcement checks
  `label.can_flow_to(&Label::Internal)` directly and records the audit verdict
  without consulting generic `declassification_receipts`, because extant
  receipts do not bind authenticator output commitments.
- **Defense-in-depth `Secret` preservation:** `Hmac` state and `hmac.digest()`
  continue to join and preserve input/handle/backing-storage labels rather than
  downgrading sensitivity by literal position or digest encoding.
- **Documented compatibility divergence (`crypto/0015`):** Node compatibility
  vector `crypto/0015` (`createHmac('sha256', 'secret').update('msg').digest('hex')`
  flowing to `console.log`) is pinned as an intentional fail-closed product-policy
  divergence rather than weakened via literal demotion or console-clearance
  inflation.
- **Future explicit authenticator-release requirements:** Any future route that
  permits releasing an authenticator derived from `Secret` material must bind
  all six properties at verification time: (1) an explicit authenticator-release
  policy route, (2) cryptographic key-purpose and key-strength/entropy evidence,
  (3) a domain-separated commitment to the exact emitted tag bytes, (4) the
  exact output encoding, (5) the exact trace, call-site, and destination sink
  identities, and (6) sink-time verification with replay-status enforcement.

## Capability Authority Algebra

Let `C` be the finite set of `RuntimeCapability` variants. A
`CapabilityProfile` denotes a subset of `C`.

Subsumption is set inclusion:

`A subsumes B` iff `B.capabilities subset_of A.capabilities`

Attenuation is set intersection:

`attenuate(A, B) = A intersect B`

Executable obligations:

- `FullCaps` subsumes every canonical profile.
- `ComputeOnlyCaps` is the bottom profile and grants no side effects.
- Intersections are commutative, idempotent, and never grant capabilities absent
  from either input.
- Pairwise intersections among `EngineCoreCaps`, `PolicyCaps`, and `RemoteCaps`
  are empty, preserving authority partitioning.
- Deserialization validates canonical profile definitions and rejects profile
  kind/capability smuggling.
- Unknown hostcall tags map to no typed capability and must be rejected by
  callers that require a security capability.

## Implementation Status — Native IFC Repair (2026-09-04)

Committed directly to `main`:

- `069dabee231bb4e5d7b0bae210c01cbff8a59b49`: core exact-label join/meet,
  sensitivity-based sealed-sink admission, pending-authorization results, and
  the initial public-API regressions.
- `0ba18c83a8a2cff7817173a904a6fc2f02efe54c`: initialize the engine-only
  `enforcement_mode` in the shared test fixture, using `AllowlistOnly`.
- `714a83d638ea9b721f67552e1bbada982e8cce28`: engine sealed-sink counterpart
  and the complete 21-instance cross-crate regression source.

Publication review inspected the complete original source and resulting commit
diffs. Native compilation, the new tests, rustfmt, clippy, broader IFC replay,
and independent verification were not executed in the publication environment,
which had no Rust toolchain. Source publication is not a passing verification
result; the commands below remain required. No claim-matrix state, bead closure,
release tag, or package version is promoted by this entry.

Existing label and envelope wire shapes are unchanged. Exact computed core
labels can change for previously order-dependent same-level inputs, and some
core assessment fields intentionally change. Historical trace, hash, and
signature evidence must remain revision-bound rather than being relabeled as
fresh proof under the repaired semantics.

## Verification Commands

Run the native gates in a toolchain-equipped checkout, following the repository's
rch protocol for heavy Cargo work. Focused repair checks:

```bash
cargo test --no-default-features -p frankenengine-engine --test ifc_core_engine_label_semantics -- --nocapture
cargo test --no-default-features -p frankenengine-core --lib ifc_artifacts -- --nocapture
cargo test --no-default-features -p frankenengine-engine --lib ifc_artifacts -- --nocapture
cargo test -p frankenengine-engine --lib ifc_lattice_model -- --nocapture
cargo test -p frankenengine-engine --lib capability_profile_security_algebra -- --nocapture
```

Repository gates remain required, not replaced by the focused tests:

```bash
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo test
```

Proof-smoke bundle with structured logging:

```bash
./scripts/e2e/runtime_security_model_proof_smoke.sh
```

The smoke script writes `manifest.json`, `commands.txt`, `events.jsonl`,
`report.json`, `report.md`, and `redaction_policy.json` using
`franken-engine.proof-artifact-manifest.v1`.

## Claim Boundary

The repository may describe the shipped runtime security layer as
mathematically explicit only when that phrase refers to the finite IFC and
capability algebra above plus the executable invariant checks. Stronger claims,
including theorem-backed security decisions or proof-carrying compilation,
remain governed by `docs/CLAIM_TO_PROOF_MATRIX_V1.md` and must stay
`hypothesis` or `target` until corresponding proof artifacts ship.
