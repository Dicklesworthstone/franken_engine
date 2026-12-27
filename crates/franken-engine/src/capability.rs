//! Canonical runtime capability profiles.
//!
//! Defines five authority partitions enforced at API boundaries:
//! `FullCaps`, `EngineCoreCaps`, `PolicyCaps`, `RemoteCaps`,
//! `ComputeOnlyCaps`.  Each profile grants a specific subset of
//! runtime capabilities, preventing ambient authority leaks.
//!
//! Plan references: Section 10.11 item 1, 9G.1 (capability-context-first
//! runtime), Top-10 #2 (Guardplane), #7 (capability lattice), #8 (budgets).

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ifc_artifacts::Label;

/// Prefix carried only by lowering-authenticated `ApplyHostCall` wrappers.
/// The suffix is the exact inner capability whose result contract is reused.
pub const APPLY_HOSTCALL_TARGET_PREFIX: &str = "builtin:ApplyHostCall:";

/// Native positional constructors with a dedicated HostCall. The identifier
/// and tag need not have the same spelling (for example, URL). This table
/// also bounds the pure identity check used before native dispatch.
pub(crate) fn positional_constructor_hostcall(name: &str) -> Option<&'static str> {
    Some(match name {
        "Error" => "builtin:Error",
        "TypeError" => "builtin:TypeError",
        "RangeError" => "builtin:RangeError",
        "ReferenceError" => "builtin:ReferenceError",
        "SyntaxError" => "builtin:SyntaxError",
        "EvalError" => "builtin:EvalError",
        "URIError" => "builtin:URIError",
        "AggregateError" => "builtin:AggregateError",
        "RegExp" => "builtin:RegExp",
        "Map" => "builtin:Map",
        "Set" => "builtin:Set",
        "WeakMap" => "builtin:WeakMap",
        "WeakSet" => "builtin:WeakSet",
        "WeakRef" => "builtin:WeakRef",
        "FinalizationRegistry" => "builtin:FinalizationRegistry",
        "Proxy" => "builtin:Proxy",
        "URL" => "builtin:Url",
        "URLSearchParams" => "builtin:UrlSearchParams",
        "ArrayBuffer" => "builtin:ArrayBuffer",
        "DataView" => "builtin:DataView",
        "Int8Array" => "builtin:Int8Array",
        "Int16Array" => "builtin:Int16Array",
        "Int32Array" => "builtin:Int32Array",
        "Uint8Array" => "builtin:Uint8Array",
        "Uint8ClampedArray" => "builtin:Uint8ClampedArray",
        "Uint16Array" => "builtin:Uint16Array",
        "Uint32Array" => "builtin:Uint32Array",
        "Float32Array" => "builtin:Float32Array",
        "Float64Array" => "builtin:Float64Array",
        "BigInt64Array" => "builtin:BigInt64Array",
        "BigUint64Array" => "builtin:BigUint64Array",
        _ => return None,
    })
}

pub(crate) const CONSTRUCTOR_GUARD_PREFIX: &str = "builtin:constructor-is:";

/// Exact authority for a saved native value. Some constructors have only
/// the value path because their availability depends on the selected realm.
pub(crate) fn constructor_value_hostcall(name: &str) -> Option<&'static str> {
    match name {
        "String" => Some("builtin:String"),
        "Number" => Some("builtin:Number"),
        "Boolean" => Some("builtin:Boolean"),
        "Symbol" => Some("builtin:Symbol"),
        "SharedArrayBuffer" => Some("builtin:SharedArrayBuffer"),
        "Float16Array" => Some("builtin:Float16Array"),
        _ => positional_constructor_hostcall(name),
    }
}

/// Guarding a conversion or construction reads one internal identity.
/// Invoking that value still requires the ordinary authority at the call.
pub(crate) fn constructor_guard_name(tag: &str) -> Option<&str> {
    tag.strip_prefix(CONSTRUCTOR_GUARD_PREFIX).filter(|name| {
        matches!(*name, "String" | "Number" | "Boolean" | "Symbol")
            || positional_constructor_hostcall(name).is_some()
    })
}

/// Recover a statically bound argument-staging target only when the dispatch
/// registry accepts the wrapper. Dynamic, empty and nested wrappers carry no
/// such proof. The wrapper's own Builtin grant is still independently required.
pub(crate) fn authenticated_apply_hostcall_target(tag: &str) -> Option<&str> {
    let target = tag.strip_prefix(APPLY_HOSTCALL_TARGET_PREFIX)?;
    hostcall_registry_row(tag)?;
    Some(target)
}

pub mod trust_zone;

// ---------------------------------------------------------------------------
// RuntimeCapability — the atomic permission unit
// ---------------------------------------------------------------------------

/// Atomic capabilities that can be granted to subsystems.
///
/// Each capability represents a single, indivisible permission.
/// Profiles compose subsets of these capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RuntimeCapability {
    /// Execute VM dispatch (interpreter, IR lowering).
    VmDispatch,
    /// Invoke garbage collector.
    GcInvoke,
    /// Perform IR lowering passes.
    IrLowering,
    /// Read policy configuration.
    PolicyRead,
    /// Write/mutate policy configuration.
    PolicyWrite,
    /// Emit evidence entries to the evidence ledger.
    EvidenceEmit,
    /// Invoke decision contracts.
    DecisionInvoke,
    /// Perform network egress operations.
    NetworkEgress,
    /// Manage remote leases.
    LeaseManagement,
    /// Derive idempotency keys for remote operations.
    IdempotencyDerive,
    /// Manage extension lifecycle (load, start, suspend, terminate).
    ExtensionLifecycle,
    /// Allocate from extension heaps.
    HeapAllocate,
    /// Read environment variables.
    EnvRead,
    /// Spawn external processes.
    ProcessSpawn,
    /// Perform filesystem reads.
    FsRead,
    /// Perform filesystem writes.
    FsWrite,
    /// Load modules (require/import).
    ModuleLoad,
    /// Console output operations (log, error, warn, info).
    Console,
    /// Timer operations (setTimeout, setInterval, clearTimeout, clearInterval).
    Timer,
    /// Built-in JavaScript operations (Array.prototype.*, Object.*, etc.).
    Builtin,
    /// IFC declassification hostcalls (`declassify.*` / `declassify:*` routes).
    ///
    /// This is the *interpreter-gate* authority only: it lets a package invoke
    /// a declassification-routed hostcall at all. The per-route semantics
    /// (obligation linkage, signed receipts, source/sink label checks) are
    /// enforced separately by the orchestrator's runtime flow guards; holding
    /// this capability without a valid staged receipt still fails closed there
    /// (bd-lduxz).
    Declassify,
    /// Read fresh cryptographic entropy through the explicit host provider and
    /// replay journal. This is intentionally distinct from generic built-ins.
    RandomRead,
}

impl fmt::Display for RuntimeCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.canonical_name())
    }
}

impl RuntimeCapability {
    pub(crate) fn canonical_name(&self) -> &'static str {
        match self {
            Self::VmDispatch => "vm_dispatch",
            Self::GcInvoke => "gc_invoke",
            Self::IrLowering => "ir_lowering",
            Self::PolicyRead => "policy_read",
            Self::PolicyWrite => "policy_write",
            Self::EvidenceEmit => "evidence_emit",
            Self::DecisionInvoke => "decision_invoke",
            Self::NetworkEgress => "network_egress",
            Self::LeaseManagement => "lease_management",
            Self::IdempotencyDerive => "idempotency_derive",
            Self::ExtensionLifecycle => "extension_lifecycle",
            Self::HeapAllocate => "heap_allocate",
            Self::EnvRead => "env_read",
            Self::ProcessSpawn => "process_spawn",
            Self::FsRead => "fs_read",
            Self::FsWrite => "fs_write",
            Self::ModuleLoad => "module_load",
            Self::Console => "console",
            Self::Timer => "timer",
            Self::Builtin => "builtin",
            Self::Declassify => "declassify",
            Self::RandomRead => "random_read",
        }
    }

    /// Every runtime capability variant in canonical declaration order.
    pub const ALL: [Self; 22] = [
        Self::VmDispatch,
        Self::GcInvoke,
        Self::IrLowering,
        Self::PolicyRead,
        Self::PolicyWrite,
        Self::EvidenceEmit,
        Self::DecisionInvoke,
        Self::NetworkEgress,
        Self::LeaseManagement,
        Self::IdempotencyDerive,
        Self::ExtensionLifecycle,
        Self::HeapAllocate,
        Self::EnvRead,
        Self::ProcessSpawn,
        Self::FsRead,
        Self::FsWrite,
        Self::ModuleLoad,
        Self::Console,
        Self::Timer,
        Self::Builtin,
        Self::Declassify,
        Self::RandomRead,
    ];

    /// Map a capability-tag string (as used in [`CapabilityTag`] / hostcall
    /// dispatch) to the corresponding typed capability.
    ///
    /// Returns `None` for internal-only tags (e.g. `"promise:*"`) that are
    /// not security capabilities.
    pub fn from_tag_str(tag: &str) -> Option<Self> {
        hostcall_registry_row(tag).and_then(|row| row.authority)
    }
}

impl crate::containment_executor::SandboxPolicy {
    /// Intersect a registry-resolved runtime authority with this policy.
    /// Resolving the hostcall first prevents aliases and wrapper tags from
    /// bypassing sandbox restrictions. The interpreter also checks the
    /// original grant; a sandbox policy cannot create new authority.
    pub fn allows_runtime_capability(&self, capability: RuntimeCapability) -> bool {
        self.is_allowed(&capability.to_string())
    }
}

/// Production dispatcher selected by the canonical HostCall registry.
///
/// The variants name existing implementation families rather than duplicating
/// their (large) method tables. Recognition, authority, and IFC provenance are
/// nevertheless resolved together by [`hostcall_registry_row`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostcallDispatchBinding {
    Internal,
    Promise,
    ModuleRequire,
    ModuleImport,
    Number,
    Console,
    Timer,
    ProcessSpawn,
    Builtin,
    ClientRequest,
    HostIo,
    DeterministicNoop,
}

/// One canonical HostCall registry decision for an exact incoming tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostcallRegistryRow<'a> {
    pub tag: &'a str,
    pub authority: Option<RuntimeCapability>,
    pub result_contract: HostcallResultContract,
    pub dispatch: HostcallDispatchBinding,
}

fn result_contract_for_authority(authority: RuntimeCapability) -> HostcallResultContract {
    match authority {
        RuntimeCapability::RandomRead | RuntimeCapability::EnvRead => {
            HostcallResultContract::SourceFloor(Label::Secret)
        }
        RuntimeCapability::PolicyRead => HostcallResultContract::SourceFloor(Label::Confidential),
        RuntimeCapability::FsRead
        | RuntimeCapability::NetworkEgress
        | RuntimeCapability::ProcessSpawn
        | RuntimeCapability::ModuleLoad
        | RuntimeCapability::LeaseManagement
        | RuntimeCapability::ExtensionLifecycle => {
            HostcallResultContract::SourceFloor(Label::Internal)
        }
        RuntimeCapability::Declassify => HostcallResultContract::AuthenticatedRelease,
        RuntimeCapability::VmDispatch
        | RuntimeCapability::GcInvoke
        | RuntimeCapability::IrLowering
        | RuntimeCapability::PolicyWrite
        | RuntimeCapability::EvidenceEmit
        | RuntimeCapability::DecisionInvoke
        | RuntimeCapability::IdempotencyDerive
        | RuntimeCapability::HeapAllocate
        | RuntimeCapability::FsWrite
        | RuntimeCapability::Console
        | RuntimeCapability::Timer
        | RuntimeCapability::Builtin => HostcallResultContract::JoinInputs,
    }
}

fn internal_builtin_meta_tag(tag: &str) -> bool {
    let Some((kind, name)) = tag
        .strip_prefix("builtin:")
        .and_then(|tail| tail.split_once(':'))
    else {
        return false;
    };
    if matches!(
        name,
        "BigInt" | "Number" | "String" | "Boolean" | "Symbol" | "Function"
    ) {
        return kind == "proto";
    }
    matches!(kind, "proto" | "instanceof")
        && matches!(
            name,
            "Object"
                | "Array"
                | "Map"
                | "Set"
                | "Error"
                | "TypeError"
                | "RangeError"
                | "ReferenceError"
                | "SyntaxError"
                | "EvalError"
                | "URIError"
                | "AggregateError"
                | "EventEmitter"
        )
}

/// HostCall tags that encode an ECMAScript operation rather than a host
/// effect or an IFC check: destructuring steps, RequireObjectCoercible,
/// ToPropertyKey, object rest, class-member enumerability, the arguments
/// object and intrinsic prototype lookups. They require no authority, so
/// their capability decision is `allowed` by construction and the gate does
/// not record one per call (bd-9vouw.76).
pub fn is_language_operation_tag(tag: &str) -> bool {
    internal_builtin_meta_tag(tag)
        || constructor_guard_name(tag).is_some()
        || is_disposal_operation(tag)
        || matches!(
            tag,
            "builtin:RequireObjectCoercible"
                | "builtin:ObjectRest"
                | "builtin:ToPropertyKey"
                // Pure identity metadata; invoking the console function still
                // requires Console authority at the actual call boundary.
                | "builtin:IsConsoleIntrinsic"
                // Return the receiver only for an exact saved literal method.
                // Its invocation still checks the original HostCall tag.
                | "builtin:LiteralMethodReceiver"
                // A module of the engine gives an error its code.
                | "builtin:NodeError"
                | "builtin:DestructureIteratorInit"
                | "builtin:DestructureIteratorNext"
                | "builtin:DestructureIteratorElide"
                | "builtin:DestructureIteratorDone"
                | "builtin:ClassMembersNonEnumerable"
                | "builtin:ArgumentsObject"
                | "builtin:MapArgument"
                | "builtin:SloppyThis"
                | "builtin:StrictDeleteResult"
                | "builtin:ClassPrototypeLink"
                | "builtin:ConstructSuperSpread"
                | "builtin:ClassDefineField"
                | "builtin:ClassInitStaticFields"
                | "builtin:PrivateNameCreate"
                | "builtin:ObjectLiteralPrototype"
                | "builtin:ObjectLiteralNamedEntry"
                | "builtin:WithObject"
                | "builtin:WithHas"
                | "builtin:WithBase"
                | "builtin:WithReceiver"
                | "builtin:TemplateObject"
        )
}

/// Compiler-only lexical operations. Calling a user disposer continues
/// through normal guest dispatch, including all its own authority checks.
pub(crate) fn is_disposal_operation(tag: &str) -> bool {
    matches!(
        tag,
        "builtin:OpenDisposableScope"
            | "builtin:AddDisposableResource"
            | "builtin:AddAsyncDisposableResource"
            | "builtin:DisposalThrow"
            | "builtin:DisposeResources"
            | "builtin:TakeDisposalAwaitable"
    )
}

/// HostCall tag the lowering places after a generator's parameter prologue
/// (bd-9vouw.49). Calling a generator function runs its parameter
/// initializers and destructuring up to it, so their errors throw from the
/// call (ES2020 14.4.10: FunctionDeclarationInstantiation precedes
/// GeneratorStart). It carries no authority and does nothing when reached
/// any other way.
pub const GENERATOR_PROLOGUE_CAPABILITY: &str = "generator:prologue";

/// HostCall tag of an ImportCall, `import(specifier)` (ES2020 12.3.10). It
/// loads a module under the same `module_load` authority as a static import
/// and returns a promise for its namespace instead of the namespace itself.
pub const DYNAMIC_IMPORT_CAPABILITY: &str = "module:dynamic_import";

/// A literal-path fs/promises read. This has exactly the ordinary FsRead
/// authority and provider result contract; only Promise completion is deferred.
pub const FS_READ_PROMISE_CAPABILITY: &str = "fs:read:promise";

/// Private native-util reads of the current realm's host-supplied arguments.
/// The runtime additionally requires its explicit process-shape grant; a
/// generic Builtin grant alone never permits these input reads.
pub const UTIL_PROCESS_ARGV_CAPABILITY: &str = "builtin:UtilProcessArgv";
/// Private native-util read of optional realm launch flags. An absent field
/// retains the embedder's ordinary `[runtime, script, ...arguments]` layout.
pub const UTIL_PROCESS_EXEC_ARGV_CAPABILITY: &str = "builtin:UtilProcessExecArgv";
/// A realm-local readable at EOF. Never consult a descriptor or a host
/// provider. Like the argument getters, each read checks the live shape grant.
pub const PROCESS_STDIN_CAPABILITY: &str = "builtin:ProcessStdin";
/// `process.stdout.write` and `process.stderr.write` of the process module:
/// console output that need not end a line.
pub const PROCESS_STDOUT_CAPABILITY: &str = "console:write_stdout";
pub const PROCESS_STDERR_CAPABILITY: &str = "console:write_stderr";

/// Reads of the environment names in [`ENVIRONMENT_MODE_NAMES`]. With the
/// `env_read` grant the interpreter runs them as `env:read` and `env:has`:
/// same gate, same evidence, same result label. Without it the name reads as
/// not set, as in a process started with an empty environment, and nothing is
/// asked of the host.
pub const ENV_MODE_READ_CAPABILITY: &str = "env:mode_read";
pub const ENV_MODE_HAS_CAPABILITY: &str = "env:mode_has";

/// `env:read` and `env:has` of an environment that the operator wrote into the
/// sandbox manifest: ordinary data, like the files of the sandbox. Under any
/// other environment these tags run as `env:read` and `env:has` or are
/// refused, so naming one does not lower a label.
pub const ENV_SETTING_READ_CAPABILITY: &str = "env:setting_read";
pub const ENV_SETTING_HAS_CAPABILITY: &str = "env:setting_has";

/// Conventional switches that select how a program behaves or prints. Unset
/// is a documented state of each, so a library that tests one while it loads
/// needs no authority to learn that nobody set it. A name that can hold data
/// (`HOME`, `API_KEY`) must not be added: reading it stays an explicit
/// `env_read` denial instead of a silent `undefined`.
pub const ENVIRONMENT_MODE_NAMES: [&str; 9] = [
    "CI",
    "COLORTERM",
    "DEBUG",
    "FORCE_COLOR",
    "NODE_DEBUG",
    "NODE_DISABLE_COLORS",
    "NODE_ENV",
    "NO_COLOR",
    "TERM",
];

/// Resolve one exact HostCall tag to its authority, IFC result contract, and
/// production dispatcher. Unknown tags return `None`, which makes both the
/// capability gate and provenance analysis fail high.
///
/// Builtin/console/timer/number are intentionally registered as closed
/// dispatcher families: their existing implementations have deterministic
/// unknown-member behavior. Security-sensitive exceptions (timer scheduling
/// and entropy) are exact rows selected before the family binding.
pub fn hostcall_registry_row(tag: &str) -> Option<HostcallRegistryRow<'_>> {
    let (authority, result_contract, dispatch) = match tag {
        "promise:constructor"
        | "promise:resolve"
        | "promise:reject"
        | "promise:then"
        | "promise:catch"
        | "promise:finally"
        | "promise:all"
        | "promise:race"
        | "promise:allSettled"
        | "promise:any"
        | "promise:create" => (
            None,
            HostcallResultContract::JoinInputs,
            HostcallDispatchBinding::Promise,
        ),
        "ifc.check_flow" => (
            None,
            HostcallResultContract::JoinInputs,
            HostcallDispatchBinding::Internal,
        ),
        // The end of a generator's parameter prologue: the call runs the
        // generator up to it (bd-9vouw.49); anywhere else it does nothing.
        GENERATOR_PROLOGUE_CAPABILITY => (
            None,
            HostcallResultContract::JoinInputs,
            HostcallDispatchBinding::Internal,
        ),
        tag if is_language_operation_tag(tag) => (
            None,
            HostcallResultContract::JoinInputs,
            HostcallDispatchBinding::Builtin,
        ),
        "module:require" => (
            Some(RuntimeCapability::ModuleLoad),
            result_contract_for_authority(RuntimeCapability::ModuleLoad),
            HostcallDispatchBinding::ModuleRequire,
        ),
        "module:import" | "module.import" | "module_load" | DYNAMIC_IMPORT_CAPABILITY => (
            Some(RuntimeCapability::ModuleLoad),
            result_contract_for_authority(RuntimeCapability::ModuleLoad),
            HostcallDispatchBinding::ModuleImport,
        ),
        "process_spawn" => (
            Some(RuntimeCapability::ProcessSpawn),
            result_contract_for_authority(RuntimeCapability::ProcessSpawn),
            HostcallDispatchBinding::ProcessSpawn,
        ),
        "env:read" | "env:has" | "env.read" | "env.has" => (
            Some(RuntimeCapability::EnvRead),
            result_contract_for_authority(RuntimeCapability::EnvRead),
            HostcallDispatchBinding::HostIo,
        ),
        ENV_SETTING_READ_CAPABILITY | ENV_SETTING_HAS_CAPABILITY => (
            Some(RuntimeCapability::EnvRead),
            HostcallResultContract::SourceFloor(Label::Internal),
            HostcallDispatchBinding::HostIo,
        ),
        ENV_MODE_READ_CAPABILITY | ENV_MODE_HAS_CAPABILITY => (
            None,
            HostcallResultContract::JoinInputs,
            HostcallDispatchBinding::HostIo,
        ),
        UTIL_PROCESS_ARGV_CAPABILITY | UTIL_PROCESS_EXEC_ARGV_CAPABILITY => (
            Some(RuntimeCapability::Builtin),
            HostcallResultContract::SourceFloor(Label::Internal),
            HostcallDispatchBinding::Builtin,
        ),
        // Even a disconnected stream can schedule guest callbacks. Require
        // the same scheduling authority as the stream and process modules.
        PROCESS_STDIN_CAPABILITY => (
            Some(RuntimeCapability::Timer),
            HostcallResultContract::SourceFloor(Label::Internal),
            HostcallDispatchBinding::Builtin,
        ),
        "net:client_request" => (
            Some(RuntimeCapability::NetworkEgress),
            // Construction only retains guest inputs in an engine-local
            // handle. The deferred effect and its response have their own
            // authority and source-provenance checks at dispatch time.
            HostcallResultContract::JoinInputs,
            HostcallDispatchBinding::ClientRequest,
        ),
        // `get` ends the request at once but returns the same local handle.
        // What the network answers is labelled where it is delivered. A server
        // listens inside the program only: what reaches it is labelled as the
        // program sent it.
        "builtin:HttpRequest" | "builtin:HttpsRequest" | "builtin:HttpGet"
        | "builtin:HttpsGet" | "builtin:HttpCreateServer" | "builtin:HttpResetConnection" => (
            Some(RuntimeCapability::NetworkEgress),
            HostcallResultContract::JoinInputs,
            HostcallDispatchBinding::Builtin,
        ),
        "fs:read"
        | "fs.read"
        | FS_READ_PROMISE_CAPABILITY
        | "fs:write"
        | "fs.write"
        | "net:connect"
        | "net.connect"
        | "net:fetch"
        | "net.fetch"
        | "net:outbound"
        | "net.outbound"
        | "net:request"
        | "net.request"
        | "net.send" => {
            let authority = if matches!(tag, "fs:read" | "fs.read" | FS_READ_PROMISE_CAPABILITY) {
                RuntimeCapability::FsRead
            } else if matches!(tag, "fs:write" | "fs.write") {
                RuntimeCapability::FsWrite
            } else {
                RuntimeCapability::NetworkEgress
            };
            (
                Some(authority),
                result_contract_for_authority(authority),
                HostcallDispatchBinding::HostIo,
            )
        }
        "builtin:SetTimeout"
        | "builtin:ClearTimeout"
        | "builtin:SetInterval"
        | "builtin:ClearInterval"
        | "builtin:SetImmediate"
        | "builtin:ClearImmediate"
        | "builtin:QueueMicrotask"
        | "builtin:ProcessNextTick"
        | "builtin:TimersPromisesSetTimeout"
        | "builtin:TimersPromisesSetImmediate"
        | "builtin:TimersPromisesSetInterval" => (
            Some(RuntimeCapability::Timer),
            result_contract_for_authority(RuntimeCapability::Timer),
            HostcallDispatchBinding::Builtin,
        ),
        "builtin:CryptoRandomBytes"
        | "builtin:CryptoRandomUUID"
        | "builtin:CryptoRandomInt"
        | "builtin:CryptoRandomFillSync"
        | "builtin:CryptoRandomFill"
        // bd-53l89 slice 1: generation IS an entropy read (contract §2/§9) —
        // RandomRead authority, SourceFloor(Secret) result floor per §6.
        | "builtin:CryptoGenerateKeyPairSync"
        | "builtin:SubtleCryptoGenerateKey" => (
            Some(RuntimeCapability::RandomRead),
            result_contract_for_authority(RuntimeCapability::RandomRead),
            HostcallDispatchBinding::Builtin,
        ),
        tag if tag.starts_with("declassify.") || tag.starts_with("declassify:") => (
            Some(RuntimeCapability::Declassify),
            HostcallResultContract::AuthenticatedRelease,
            HostcallDispatchBinding::DeterministicNoop,
        ),
        tag if tag.starts_with("number:") => (
            Some(RuntimeCapability::Builtin),
            result_contract_for_authority(RuntimeCapability::Builtin),
            HostcallDispatchBinding::Number,
        ),
        tag if tag.starts_with("console:") => (
            Some(RuntimeCapability::Console),
            result_contract_for_authority(RuntimeCapability::Console),
            HostcallDispatchBinding::Console,
        ),
        tag if tag.starts_with("timer:") => (
            Some(RuntimeCapability::Timer),
            result_contract_for_authority(RuntimeCapability::Timer),
            HostcallDispatchBinding::Timer,
        ),
        "builtin:ApplyHostCall" => (
            Some(RuntimeCapability::Builtin),
            HostcallResultContract::RuntimeDelegated,
            HostcallDispatchBinding::Builtin,
        ),
        tag if tag.starts_with(APPLY_HOSTCALL_TARGET_PREFIX) => {
            let target = tag.strip_prefix(APPLY_HOSTCALL_TARGET_PREFIX)?;
            if target.is_empty()
                || target == "builtin:ApplyHostCall"
                || target.starts_with(APPLY_HOSTCALL_TARGET_PREFIX)
            {
                return None;
            }
            let target_row = hostcall_registry_row(target)?;
            (
                Some(RuntimeCapability::Builtin),
                target_row.result_contract,
                HostcallDispatchBinding::Builtin,
            )
        }
        tag if tag.starts_with("builtin:proto:")
            || tag.starts_with("builtin:instanceof:")
            || tag.starts_with(CONSTRUCTOR_GUARD_PREFIX) =>
        {
            return None;
        }
        tag if tag.starts_with("builtin:") => (
            Some(RuntimeCapability::Builtin),
            result_contract_for_authority(RuntimeCapability::Builtin),
            HostcallDispatchBinding::Builtin,
        ),
        tag => {
            let authority = match tag {
                // Canonical snake_case names (from Display)
                "vm_dispatch" => RuntimeCapability::VmDispatch,
                "gc_invoke" => RuntimeCapability::GcInvoke,
                "ir_lowering" => RuntimeCapability::IrLowering,
                "policy_read" => RuntimeCapability::PolicyRead,
                "policy_write" => RuntimeCapability::PolicyWrite,
                "evidence_emit" => RuntimeCapability::EvidenceEmit,
                "decision_invoke" => RuntimeCapability::DecisionInvoke,
                "network_egress" => RuntimeCapability::NetworkEgress,
                "lease_management" => RuntimeCapability::LeaseManagement,
                "idempotency_derive" => RuntimeCapability::IdempotencyDerive,
                "extension_lifecycle" => RuntimeCapability::ExtensionLifecycle,
                "heap_allocate" => RuntimeCapability::HeapAllocate,
                "env_read" => RuntimeCapability::EnvRead,
                "fs_read" => RuntimeCapability::FsRead,
                "fs_write" => RuntimeCapability::FsWrite,
                "console" => RuntimeCapability::Console,
                "timer" => RuntimeCapability::Timer,
                "builtin" => RuntimeCapability::Builtin,
                "declassify" => RuntimeCapability::Declassify,
                "random_read" => RuntimeCapability::RandomRead,

                // Short aliases used in IR / tests
                // bd-656a2: `net:request` is the tag emitted by the JS http.get/
                // http.request lowering (the http leg of the proof-carrying host
                // effect producer); it maps to the same NetworkEgress capability as
                // the other short network aliases so the hostcall gate authorizes it
                // only when network egress was granted on the run path.
                // bd-3894s slice (2b): `net:client_request` is the tag emitted by the
                // `http.request(url[, opts])` lowering. It does NOT egress at the call
                // site — it builds a `ClientRequest` writable-stream object whose
                // `.end()` performs the egress later, through the same SSRF-gated
                // provider. It maps to `NetworkEgress` here so the hostcall capability
                // gate fires at CREATION time: a ClientRequest cannot even be
                // constructed unless network egress was granted, closing the bypass
                // where the deferred `.end()` egress would otherwise skip the engine
                // capability gate (`.end()` runs as a builtin, not a HostCall IR op).
                "network"
                | "net"
                | "net.write"
                | "network.write"
                | "net.send"
                | "net.connect"
                | "net.fetch"
                | "net.request"
                | "net.outbound" => RuntimeCapability::NetworkEgress,
                "fs" | "fs.read" => RuntimeCapability::FsRead,
                "fs.write" => RuntimeCapability::FsWrite,
                "env.read" | "env.has" => RuntimeCapability::EnvRead,
                "telemetry.emit" | "evidence.emit" => RuntimeCapability::EvidenceEmit,
                "timer.set" => RuntimeCapability::Timer,
                "random.read" => RuntimeCapability::RandomRead,
                "process.spawn" => RuntimeCapability::ProcessSpawn,
                _ => return None,
            };
            (
                Some(authority),
                result_contract_for_authority(authority),
                HostcallDispatchBinding::DeterministicNoop,
            )
        }
    };
    Some(HostcallRegistryRow {
        tag,
        authority,
        result_contract,
        dispatch,
    })
}

/// Canonical IFC contract for the value returned by a HostCall capability.
///
/// This is deliberately separate from [`RuntimeCapability`]'s authority
/// decision. Authority answers whether a call may execute; this contract
/// answers where the returned value's information came from. Keeping the
/// contract shared prevents static lowering and the baseline interpreter from
/// independently inventing result provenance (bd-z1peg).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostcallResultContract {
    /// The implementation introduces no source above `Public`; direct
    /// operands and any precise runtime-published provenance may only raise
    /// the result. This covers pure transforms, constants, acknowledgements,
    /// and engine-local handles without claiming they are value-derived from
    /// every operand.
    JoinInputs,
    /// The host introduces data at this minimum label; operands and any
    /// runtime-published hidden-state provenance may only raise it.
    SourceFloor(Label),
    /// The outer capability delegates to a runtime-selected inner HostCall.
    /// Static analysis has no authenticated inner result contract, so absence
    /// of a runtime publication fails high. A publication is rejoined with the
    /// outer operands so delegation cannot become an implicit release.
    RuntimeDelegated,
    /// A receipt-authenticated runtime path owns the effective result label.
    /// Without an explicit runtime publication, the result fails high.
    AuthenticatedRelease,
    /// No result-provenance contract is known for this capability.
    FailClosed,
}

impl HostcallResultContract {
    /// Apply this contract to the direct operand join and an optional precise
    /// label published by the runtime implementation.
    ///
    /// Authenticated releases intentionally do not rejoin the original inputs:
    /// doing so would make an authorized downgrade impossible. The runtime
    /// publication is the proof-bearing effective label; its absence fails
    /// high instead of silently treating an authority grant as declassification.
    pub fn result_label(&self, inputs: &Label, runtime: Option<&Label>) -> Label {
        match self {
            Self::JoinInputs => {
                runtime.map_or_else(|| inputs.clone(), |runtime| inputs.join(runtime))
            }
            Self::SourceFloor(floor) => runtime.map_or_else(
                || floor.join(inputs),
                |runtime| floor.join(inputs).join(runtime),
            ),
            Self::RuntimeDelegated => runtime
                .map(|runtime| inputs.join(runtime))
                .unwrap_or(Label::TopSecret),
            Self::AuthenticatedRelease => runtime.cloned().unwrap_or(Label::TopSecret),
            Self::FailClosed => Label::TopSecret,
        }
    }
}

/// Resolve a HostCall's returned-value IFC contract from its exact dispatch
/// tag and typed authority class.
///
/// Exact entropy routes are classified before the generic `builtin:*` family,
/// so fresh host randomness cannot inherit the old operand-only default.
/// Read-like authority classes receive conservative source floors. Unknown
/// authority tags fail high. Declassification-shaped tags remain unusable as
/// releases unless their runtime implementation publishes a receipt-validated
/// effective label.
///
/// `Builtin`, `Console`, and `Timer` are closed semantic families in the
/// current dispatcher: their unmatched routes return deterministic
/// `undefined`, while matched routes are engine-contained transforms,
/// acknowledgements, or local handles. A future route that introduces fresh
/// host data must therefore receive a dedicated typed capability and contract,
/// as `RandomRead` does. `builtin:ApplyHostCall` is classified first as a
/// runtime-authenticated delegation boundary because it can target those
/// source-producing capabilities. This accessor intentionally contains no
/// classifier of its own: it projects the contract from the exact-tag registry.
pub fn hostcall_result_contract(tag: &str) -> HostcallResultContract {
    hostcall_registry_row(tag).map_or(HostcallResultContract::FailClosed, |row| {
        row.result_contract
    })
}

// ---------------------------------------------------------------------------
// Canonicalisation helper (bd-y4h7h)
//
// The audit (bd-ooaka FIND-y4h7h) flagged that the engine accepts 5+ wire
// representations for some logical capabilities ("fs_read" / "fs" / "fs:read"
// / "fs.read" all map to FsRead). External tools that re-parse capability
// tags from policy files, audit logs, or wire formats drift away from the
// engine's `from_tag_str` table — a policy that blocks `fs:write` does not
// catch `fs.write` or `fs_write` even though all three are accepted at the
// gate.
//
// `canonicalize_capability_tag` gives downstream consumers a single
// authoritative normaliser: any recognised alias returns the canonical
// snake_case form (`Display::fmt`); unknown tags return `None`. Prefix-
// based capabilities (`console:*`, `timer:*`, `builtin:*`, `number:*`)
// return their root capability's canonical name with no suffix, because
// the suffix is hostcall-method routing, not a distinct capability.
// ---------------------------------------------------------------------------

/// Map any accepted capability-tag wire form to its single canonical
/// snake_case representation.
///
/// Returns `None` for tags that `RuntimeCapability::from_tag_str` does not
/// recognise (i.e. for internal-only namespaces like `promise:*` /
/// `ifc.check_flow` / or genuinely unknown tags that fail closed at the
/// gate).
///
/// Use this helper at every boundary where a capability tag enters the
/// engine from an external source: policy file loaders, audit-log
/// aggregators, capability-comparison code in tooling. Calling
/// `canonicalize_capability_tag` at boundary entry ensures the same
/// logical capability is named identically in every downstream record,
/// closing the parser-divergence drift hazard.
///
/// Example:
/// ```ignore
/// assert_eq!(canonicalize_capability_tag("fs.read"), Some("fs_read".to_string()));
/// assert_eq!(canonicalize_capability_tag("net"), Some("network_egress".to_string()));
/// assert_eq!(canonicalize_capability_tag("console:log"), Some("console".to_string()));
/// assert_eq!(canonicalize_capability_tag("promise:resolve"), None);
/// assert_eq!(canonicalize_capability_tag("unknown_tag"), None);
/// ```
pub fn canonicalize_capability_tag(tag: &str) -> Option<String> {
    RuntimeCapability::from_tag_str(tag).map(|cap| cap.to_string())
}

// ---------------------------------------------------------------------------
// CapabilityProfile — named profiles with their capability sets
// ---------------------------------------------------------------------------

/// Named capability profile identifying a standard authority partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ProfileKind {
    /// Union of all capabilities — orchestrator and test harness only.
    Full,
    /// VM dispatch, GC, IR lowering, heap allocation — no network, no policy mutation.
    EngineCore,
    /// Policy read/write, evidence emission, decision contracts — no VM, no network.
    Policy,
    /// Network egress, lease management, idempotency — no policy mutation, no VM.
    Remote,
    /// Pure computation, zero side effects — no I/O, no network, no policy.
    ComputeOnly,
}

impl fmt::Display for ProfileKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Full => "FullCaps",
            Self::EngineCore => "EngineCoreCaps",
            Self::Policy => "PolicyCaps",
            Self::Remote => "RemoteCaps",
            Self::ComputeOnly => "ComputeOnlyCaps",
        };
        f.write_str(name)
    }
}

/// A concrete capability profile: a named set of granted capabilities.
///
/// Uses `BTreeSet` for deterministic serialization and iteration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapabilityProfile {
    kind: ProfileKind,
    capabilities: BTreeSet<RuntimeCapability>,
}

impl<'de> serde::Deserialize<'de> for CapabilityProfile {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(serde::Deserialize)]
        struct RawProfile {
            kind: ProfileKind,
            capabilities: BTreeSet<RuntimeCapability>,
        }

        let raw = RawProfile::deserialize(deserializer)?;
        let profile = CapabilityProfile {
            kind: raw.kind,
            capabilities: raw.capabilities,
        };

        // SECURITY: Validate that the profile matches its canonical definition
        // Prevents capability smuggling where kind and capabilities mismatch
        profile
            .validate_canonical()
            .map_err(serde::de::Error::custom)?;
        Ok(profile)
    }
}

impl CapabilityProfile {
    /// Create the `FullCaps` profile (all capabilities).
    pub fn full() -> Self {
        use RuntimeCapability::*;
        Self {
            kind: ProfileKind::Full,
            capabilities: BTreeSet::from([
                VmDispatch,
                GcInvoke,
                IrLowering,
                PolicyRead,
                PolicyWrite,
                EvidenceEmit,
                DecisionInvoke,
                NetworkEgress,
                LeaseManagement,
                IdempotencyDerive,
                ExtensionLifecycle,
                HeapAllocate,
                EnvRead,
                ProcessSpawn,
                FsRead,
                FsWrite,
                ModuleLoad,
                Console,
                Timer,
                Builtin,
                Declassify,
                RandomRead,
            ]),
        }
    }

    /// Create the `EngineCoreCaps` profile.
    pub fn engine_core() -> Self {
        use RuntimeCapability::*;
        Self {
            kind: ProfileKind::EngineCore,
            capabilities: BTreeSet::from([
                VmDispatch,
                GcInvoke,
                IrLowering,
                HeapAllocate,
                Console,
                Timer,
                Builtin,
            ]),
        }
    }

    /// Create the `PolicyCaps` profile.
    pub fn policy() -> Self {
        use RuntimeCapability::*;
        Self {
            kind: ProfileKind::Policy,
            capabilities: BTreeSet::from([PolicyRead, PolicyWrite, EvidenceEmit, DecisionInvoke]),
        }
    }

    /// Create the `RemoteCaps` profile.
    pub fn remote() -> Self {
        use RuntimeCapability::*;
        Self {
            kind: ProfileKind::Remote,
            capabilities: BTreeSet::from([NetworkEgress, LeaseManagement, IdempotencyDerive]),
        }
    }

    /// Create the `ComputeOnlyCaps` profile (zero side effects).
    pub fn compute_only() -> Self {
        Self {
            kind: ProfileKind::ComputeOnly,
            capabilities: BTreeSet::new(),
        }
    }

    /// Check whether this profile grants a specific capability.
    pub fn has(&self, cap: RuntimeCapability) -> bool {
        self.capabilities.contains(&cap)
    }

    /// Check whether this profile is a superset of another.
    pub fn subsumes(&self, other: &CapabilityProfile) -> bool {
        other.capabilities.is_subset(&self.capabilities)
    }

    /// Intersect two profiles (narrowing — always safe).
    ///
    /// The result contains only capabilities present in both profiles.
    /// The resulting kind is `ComputeOnly` since intersection produces
    /// a non-standard profile.
    pub fn intersect(&self, other: &CapabilityProfile) -> CapabilityProfile {
        let caps: BTreeSet<RuntimeCapability> = self
            .capabilities
            .intersection(&other.capabilities)
            .copied()
            .collect();

        // Determine the correct ProfileKind based on the intersection
        let kind = if caps.is_empty() {
            ProfileKind::ComputeOnly
        } else if caps == *CapabilityProfile::full().capabilities() {
            ProfileKind::Full
        } else if caps == *CapabilityProfile::engine_core().capabilities() {
            ProfileKind::EngineCore
        } else if caps == *CapabilityProfile::policy().capabilities() {
            ProfileKind::Policy
        } else if caps == *CapabilityProfile::remote().capabilities() {
            ProfileKind::Remote
        } else {
            // If no exact match with named profiles, use ComputeOnly as default
            // (This could be enhanced to use Custom in future if that variant is added)
            ProfileKind::ComputeOnly
        };

        CapabilityProfile {
            kind,
            capabilities: caps,
        }
    }

    /// Number of capabilities in this profile.
    pub fn len(&self) -> usize {
        self.capabilities.len()
    }

    pub fn is_empty(&self) -> bool {
        self.capabilities.is_empty()
    }

    /// Get the profile kind.
    pub fn kind(&self) -> ProfileKind {
        self.kind
    }

    /// Get the capabilities in this profile.
    pub fn capabilities(&self) -> &BTreeSet<RuntimeCapability> {
        &self.capabilities
    }

    /// Validate that this profile matches its canonical definition.
    ///
    /// Prevents capability smuggling by ensuring that deserialized profiles
    /// have exactly the capabilities they claim to have based on their kind.
    fn validate_canonical(&self) -> Result<(), String> {
        let expected = match self.kind {
            ProfileKind::Full => CapabilityProfile::full(),
            ProfileKind::EngineCore => CapabilityProfile::engine_core(),
            ProfileKind::Policy => CapabilityProfile::policy(),
            ProfileKind::Remote => CapabilityProfile::remote(),
            ProfileKind::ComputeOnly => CapabilityProfile::compute_only(),
        };

        if self.capabilities != *expected.capabilities() {
            return Err(format!(
                "capability smuggling detected: {} profile has {} capabilities but canonical definition requires {}",
                self.kind,
                self.capabilities.len(),
                expected.capabilities().len()
            ));
        }

        Ok(())
    }
}

impl fmt::Display for CapabilityProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}[{}]", self.kind, self.capabilities.len())
    }
}

// ---------------------------------------------------------------------------
// CapabilityCheck — runtime capability enforcement
// ---------------------------------------------------------------------------

/// Error returned when a required capability is not held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityDenied {
    /// The capability that was required.
    pub required: RuntimeCapability,
    /// The profile that was held.
    pub held_profile: ProfileKind,
    /// The component that attempted the operation.
    pub component: String,
}

impl fmt::Display for CapabilityDenied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "capability denied: '{}' requires '{}' but held profile '{}' does not grant it",
            self.component, self.required, self.held_profile
        )
    }
}

impl std::error::Error for CapabilityDenied {}

/// Check that a profile grants a required capability.
///
/// Returns `Ok(())` if granted, `Err(CapabilityDenied)` if not.
pub fn require_capability(
    profile: &CapabilityProfile,
    required: RuntimeCapability,
    component: &str,
) -> Result<(), CapabilityDenied> {
    if profile.has(required) {
        Ok(())
    } else {
        Err(CapabilityDenied {
            required,
            held_profile: profile.kind(),
            component: component.to_string(),
        })
    }
}

/// Check that a profile grants all required capabilities.
///
/// Returns all denials (not fail-fast) for structured error reporting.
pub fn require_all(
    profile: &CapabilityProfile,
    required: &[RuntimeCapability],
    component: &str,
) -> Result<(), Vec<CapabilityDenied>> {
    let denials: Vec<CapabilityDenied> = required
        .iter()
        .filter(|cap| !profile.has(**cap))
        .map(|cap| CapabilityDenied {
            required: *cap,
            held_profile: profile.kind(),
            component: component.to_string(),
        })
        .collect();

    if denials.is_empty() {
        Ok(())
    } else {
        Err(denials)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_policy_resolves_every_runtime_capability_without_implicit_grants() {
        use crate::containment_executor::SandboxPolicy;

        for selected in RuntimeCapability::ALL {
            let policy = SandboxPolicy {
                allowed_capabilities: vec![selected.to_string().replace('_', "-")],
                allow_network: true,
                allow_fs_write: true,
                allow_process_spawn: true,
                max_memory_bytes: 1024,
            };
            for candidate in RuntimeCapability::ALL {
                assert_eq!(
                    policy.allows_runtime_capability(candidate),
                    candidate == selected,
                    "{selected:?} must not grant {candidate:?}"
                );
            }
        }
        let default = SandboxPolicy::default();
        for capability in RuntimeCapability::ALL {
            assert_eq!(
                default.allows_runtime_capability(capability),
                capability == RuntimeCapability::FsRead,
                "{capability:?}"
            );
        }
    }

    // -- Profile contents --

    #[test]
    fn full_caps_contains_all_capabilities() {
        let full = CapabilityProfile::full();
        assert_eq!(full.len(), RuntimeCapability::ALL.len());
        for capability in RuntimeCapability::ALL {
            assert!(full.has(capability), "missing {capability:?}");
        }
    }

    #[test]
    fn engine_core_caps_contains_only_vm_gc_ir_heap_and_local_runtime() {
        let ec = CapabilityProfile::engine_core();
        assert_eq!(ec.len(), 7);
        assert!(ec.has(RuntimeCapability::VmDispatch));
        assert!(ec.has(RuntimeCapability::GcInvoke));
        assert!(ec.has(RuntimeCapability::IrLowering));
        assert!(ec.has(RuntimeCapability::HeapAllocate));
        assert!(ec.has(RuntimeCapability::Console));
        assert!(ec.has(RuntimeCapability::Timer));
        assert!(ec.has(RuntimeCapability::Builtin));
        // Must NOT have policy, network, or lifecycle.
        assert!(!ec.has(RuntimeCapability::PolicyWrite));
        assert!(!ec.has(RuntimeCapability::NetworkEgress));
        assert!(!ec.has(RuntimeCapability::ExtensionLifecycle));
    }

    #[test]
    fn policy_caps_contains_only_policy_evidence_decision() {
        let pol = CapabilityProfile::policy();
        assert_eq!(pol.len(), 4);
        assert!(pol.has(RuntimeCapability::PolicyRead));
        assert!(pol.has(RuntimeCapability::PolicyWrite));
        assert!(pol.has(RuntimeCapability::EvidenceEmit));
        assert!(pol.has(RuntimeCapability::DecisionInvoke));
        // Must NOT have VM or network.
        assert!(!pol.has(RuntimeCapability::VmDispatch));
        assert!(!pol.has(RuntimeCapability::NetworkEgress));
    }

    #[test]
    fn remote_caps_contains_only_network_lease_idempotency() {
        let rem = CapabilityProfile::remote();
        assert_eq!(rem.len(), 3);
        assert!(rem.has(RuntimeCapability::NetworkEgress));
        assert!(rem.has(RuntimeCapability::LeaseManagement));
        assert!(rem.has(RuntimeCapability::IdempotencyDerive));
        // Must NOT have policy or VM.
        assert!(!rem.has(RuntimeCapability::PolicyWrite));
        assert!(!rem.has(RuntimeCapability::VmDispatch));
    }

    #[test]
    fn compute_only_caps_is_empty() {
        let co = CapabilityProfile::compute_only();
        assert!(co.is_empty());
        assert_eq!(co.len(), 0);
        assert!(!co.has(RuntimeCapability::VmDispatch));
    }

    // -- Profiles are disjoint (except Full) --

    #[test]
    fn standard_profiles_are_pairwise_disjoint() {
        let ec = CapabilityProfile::engine_core();
        let pol = CapabilityProfile::policy();
        let rem = CapabilityProfile::remote();

        assert!(ec.intersect(&pol).is_empty());
        assert!(ec.intersect(&rem).is_empty());
        assert!(pol.intersect(&rem).is_empty());
    }

    // -- Subsumption --

    #[test]
    fn full_subsumes_all_profiles() {
        let full = CapabilityProfile::full();
        assert!(full.subsumes(&CapabilityProfile::engine_core()));
        assert!(full.subsumes(&CapabilityProfile::policy()));
        assert!(full.subsumes(&CapabilityProfile::remote()));
        assert!(full.subsumes(&CapabilityProfile::compute_only()));
    }

    #[test]
    fn narrow_profile_does_not_subsume_broader() {
        let ec = CapabilityProfile::engine_core();
        let full = CapabilityProfile::full();
        assert!(!ec.subsumes(&full));
    }

    #[test]
    fn profile_subsumes_itself() {
        let ec = CapabilityProfile::engine_core();
        assert!(ec.subsumes(&ec));
    }

    // -- Intersection --

    #[test]
    fn intersection_produces_common_caps() {
        // Create a custom profile that has engine_core + policy_read capabilities
        // We'll simulate this by creating it using the internal constructor
        use RuntimeCapability::*;
        let custom_a = CapabilityProfile {
            kind: ProfileKind::ComputeOnly, // Custom profile gets ComputeOnly kind
            capabilities: BTreeSet::from([
                VmDispatch,
                GcInvoke,
                IrLowering,
                HeapAllocate,
                Console,
                Timer,
                Builtin,    // engine_core caps
                PolicyRead, // additional capability
            ]),
        };

        let pol = CapabilityProfile::policy();
        let inter = custom_a.intersect(&pol);
        assert_eq!(inter.len(), 1);
        assert!(inter.has(RuntimeCapability::PolicyRead));
    }

    #[test]
    fn intersection_is_monotonic_narrowing() {
        let full = CapabilityProfile::full();
        let ec = CapabilityProfile::engine_core();
        let inter = full.intersect(&ec);
        assert_eq!(inter.capabilities(), ec.capabilities());
    }

    // -- Capability checks --

    #[test]
    fn require_capability_succeeds_when_granted() {
        let ec = CapabilityProfile::engine_core();
        assert!(require_capability(&ec, RuntimeCapability::VmDispatch, "test-vm").is_ok());
    }

    #[test]
    fn require_capability_fails_when_denied() {
        let ec = CapabilityProfile::engine_core();
        let err =
            require_capability(&ec, RuntimeCapability::NetworkEgress, "test-net").unwrap_err();
        assert_eq!(err.required, RuntimeCapability::NetworkEgress);
        assert_eq!(err.held_profile, ProfileKind::EngineCore);
        assert_eq!(err.component, "test-net");
    }

    #[test]
    fn require_all_succeeds_when_all_granted() {
        let full = CapabilityProfile::full();
        assert!(
            require_all(
                &full,
                &[
                    RuntimeCapability::VmDispatch,
                    RuntimeCapability::PolicyWrite
                ],
                "test"
            )
            .is_ok()
        );
    }

    #[test]
    fn require_all_collects_all_denials() {
        let co = CapabilityProfile::compute_only();
        let denials = require_all(
            &co,
            &[
                RuntimeCapability::VmDispatch,
                RuntimeCapability::NetworkEgress,
                RuntimeCapability::PolicyWrite,
            ],
            "test-multi",
        )
        .unwrap_err();
        assert_eq!(denials.len(), 3);
    }

    // -- Display --

    #[test]
    fn profile_kind_display() {
        assert_eq!(ProfileKind::Full.to_string(), "FullCaps");
        assert_eq!(ProfileKind::EngineCore.to_string(), "EngineCoreCaps");
        assert_eq!(ProfileKind::Policy.to_string(), "PolicyCaps");
        assert_eq!(ProfileKind::Remote.to_string(), "RemoteCaps");
        assert_eq!(ProfileKind::ComputeOnly.to_string(), "ComputeOnlyCaps");
    }

    #[test]
    fn capability_display() {
        assert_eq!(RuntimeCapability::VmDispatch.to_string(), "vm_dispatch");
        assert_eq!(RuntimeCapability::PolicyWrite.to_string(), "policy_write");
        assert_eq!(
            RuntimeCapability::NetworkEgress.to_string(),
            "network_egress"
        );
    }

    #[test]
    fn capability_denied_display() {
        let err = CapabilityDenied {
            required: RuntimeCapability::NetworkEgress,
            held_profile: ProfileKind::EngineCore,
            component: "remote-sender".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "capability denied: 'remote-sender' requires 'network_egress' but held profile 'EngineCoreCaps' does not grant it"
        );
    }

    #[test]
    fn capability_profile_display() {
        let ec = CapabilityProfile::engine_core();
        assert_eq!(ec.to_string(), "EngineCoreCaps[7]");
    }

    // -- Serialization --

    #[test]
    fn capability_profile_serialization_round_trip() {
        let full = CapabilityProfile::full();
        let json = serde_json::to_string(&full).expect("serde serialization should succeed");
        let restored: CapabilityProfile =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(full, restored);
    }

    #[test]
    fn all_profiles_serialize_deterministically() {
        let profiles = [
            CapabilityProfile::full(),
            CapabilityProfile::engine_core(),
            CapabilityProfile::policy(),
            CapabilityProfile::remote(),
            CapabilityProfile::compute_only(),
        ];
        for profile in &profiles {
            let json1 = serde_json::to_string(profile).expect("serde serialization should succeed");
            let json2 = serde_json::to_string(profile).expect("serde serialization should succeed");
            assert_eq!(
                json1, json2,
                "non-deterministic serialization for {}",
                profile.kind
            );
        }
    }

    // -- Enrichment: serde, ordering, std::error --

    #[test]
    fn runtime_capability_serde_all_variants() {
        let all = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::GcInvoke,
            RuntimeCapability::IrLowering,
            RuntimeCapability::PolicyRead,
            RuntimeCapability::PolicyWrite,
            RuntimeCapability::EvidenceEmit,
            RuntimeCapability::DecisionInvoke,
            RuntimeCapability::NetworkEgress,
            RuntimeCapability::LeaseManagement,
            RuntimeCapability::IdempotencyDerive,
            RuntimeCapability::ExtensionLifecycle,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::EnvRead,
            RuntimeCapability::ProcessSpawn,
            RuntimeCapability::FsRead,
            RuntimeCapability::FsWrite,
        ];
        for cap in &all {
            let json = serde_json::to_string(cap).expect("serde serialization should succeed");
            let restored: RuntimeCapability =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*cap, restored);
        }
    }

    #[test]
    fn profile_kind_serde_all_variants() {
        let all = [
            ProfileKind::Full,
            ProfileKind::EngineCore,
            ProfileKind::Policy,
            ProfileKind::Remote,
            ProfileKind::ComputeOnly,
        ];
        for kind in &all {
            let json = serde_json::to_string(kind).expect("serde serialization should succeed");
            let restored: ProfileKind =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*kind, restored);
        }
    }

    #[test]
    fn runtime_capability_ordering() {
        assert!(RuntimeCapability::VmDispatch < RuntimeCapability::GcInvoke);
        assert!(RuntimeCapability::GcInvoke < RuntimeCapability::IrLowering);
        assert!(RuntimeCapability::IrLowering < RuntimeCapability::PolicyRead);
        assert!(RuntimeCapability::FsRead < RuntimeCapability::FsWrite);
    }

    #[test]
    fn profile_kind_ordering() {
        assert!(ProfileKind::Full < ProfileKind::EngineCore);
        assert!(ProfileKind::EngineCore < ProfileKind::Policy);
        assert!(ProfileKind::Policy < ProfileKind::Remote);
        assert!(ProfileKind::Remote < ProfileKind::ComputeOnly);
    }

    #[test]
    fn capability_denied_implements_std_error() {
        let denied = CapabilityDenied {
            required: RuntimeCapability::PolicyWrite,
            held_profile: ProfileKind::EngineCore,
            component: "test".to_string(),
        };
        let err: &dyn std::error::Error = &denied;
        assert!(!format!("{err}").is_empty());
        assert!(err.source().is_none());
    }

    #[test]
    fn capability_denied_serialization_round_trip() {
        let denied = CapabilityDenied {
            required: RuntimeCapability::PolicyWrite,
            held_profile: ProfileKind::EngineCore,
            component: "test".to_string(),
        };
        let json = serde_json::to_string(&denied).expect("serde serialization should succeed");
        let restored: CapabilityDenied =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(denied, restored);
    }

    // ── Enrichment: intersection edge cases ──────────────────────

    #[test]
    fn intersection_with_self_preserves_capabilities() {
        let ec = CapabilityProfile::engine_core();
        let inter = ec.intersect(&ec);
        assert_eq!(inter.capabilities(), ec.capabilities());
    }

    #[test]
    fn intersection_with_compute_only_is_empty() {
        let full = CapabilityProfile::full();
        let co = CapabilityProfile::compute_only();
        let inter = full.intersect(&co);
        assert!(inter.is_empty());
    }

    #[test]
    fn intersection_is_commutative() {
        let ec = CapabilityProfile::engine_core();
        let pol = CapabilityProfile::policy();
        let ab = ec.intersect(&pol);
        let ba = pol.intersect(&ec);
        assert_eq!(ab.capabilities(), ba.capabilities());
    }

    #[test]
    fn intersection_result_kind_matches_actual_capabilities() {
        let full = CapabilityProfile::full();
        let ec = CapabilityProfile::engine_core();
        let inter = full.intersect(&ec);
        // full ∩ engine_core = engine_core capabilities, so kind should be EngineCore
        assert_eq!(inter.kind, ProfileKind::EngineCore);
        assert_eq!(inter.capabilities(), ec.capabilities());
    }

    // ── Enrichment: has / len / is_empty ─────────────────────────

    #[test]
    fn full_profile_has_all_capabilities() {
        let full = CapabilityProfile::full();
        for cap in RuntimeCapability::ALL {
            assert!(full.has(cap), "full should have {:?}", cap);
        }
        assert_eq!(full.len(), RuntimeCapability::ALL.len());
        assert!(!full.is_empty());
    }

    #[test]
    fn compute_only_has_no_capability() {
        let co = CapabilityProfile::compute_only();
        assert!(!co.has(RuntimeCapability::VmDispatch));
        assert!(!co.has(RuntimeCapability::FsWrite));
        assert!(!co.has(RuntimeCapability::ExtensionLifecycle));
    }

    // ── Enrichment: subsumption transitivity ─────────────────────

    #[test]
    fn compute_only_subsumes_nothing_but_itself() {
        let co = CapabilityProfile::compute_only();
        assert!(co.subsumes(&co));
        assert!(!co.subsumes(&CapabilityProfile::engine_core()));
        assert!(!co.subsumes(&CapabilityProfile::policy()));
        assert!(!co.subsumes(&CapabilityProfile::remote()));
    }

    #[test]
    fn no_non_full_profile_subsumes_full() {
        let full = CapabilityProfile::full();
        assert!(!CapabilityProfile::engine_core().subsumes(&full));
        assert!(!CapabilityProfile::policy().subsumes(&full));
        assert!(!CapabilityProfile::remote().subsumes(&full));
        assert!(!CapabilityProfile::compute_only().subsumes(&full));
    }

    // ── Enrichment: require_all edge cases ───────────────────────

    #[test]
    fn require_all_empty_requirements_succeeds() {
        let co = CapabilityProfile::compute_only();
        assert!(require_all(&co, &[], "test-empty").is_ok());
    }

    #[test]
    fn require_all_denials_have_correct_component() {
        let co = CapabilityProfile::compute_only();
        let denials =
            require_all(&co, &[RuntimeCapability::VmDispatch], "my-component").unwrap_err();
        assert_eq!(denials[0].component, "my-component");
        assert_eq!(denials[0].held_profile, ProfileKind::ComputeOnly);
    }

    // ── Enrichment: Display completeness ─────────────────────────

    #[test]
    fn all_runtime_capabilities_have_display() {
        let all = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::GcInvoke,
            RuntimeCapability::IrLowering,
            RuntimeCapability::PolicyRead,
            RuntimeCapability::PolicyWrite,
            RuntimeCapability::EvidenceEmit,
            RuntimeCapability::DecisionInvoke,
            RuntimeCapability::NetworkEgress,
            RuntimeCapability::LeaseManagement,
            RuntimeCapability::IdempotencyDerive,
            RuntimeCapability::ExtensionLifecycle,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::EnvRead,
            RuntimeCapability::ProcessSpawn,
            RuntimeCapability::FsRead,
            RuntimeCapability::FsWrite,
        ];
        for cap in &all {
            let s = cap.to_string();
            assert!(!s.is_empty());
            assert!(s.chars().all(|c| c.is_ascii_lowercase() || c == '_'));
        }
    }

    #[test]
    fn capability_profile_display_includes_count() {
        let full = CapabilityProfile::full();
        assert_eq!(
            full.to_string(),
            format!("FullCaps[{}]", RuntimeCapability::ALL.len())
        );
        let co = CapabilityProfile::compute_only();
        assert_eq!(co.to_string(), "ComputeOnlyCaps[0]");
    }

    // ── Enrichment: profile disjointness exhaustive ──────────────

    #[test]
    fn engine_core_policy_remote_union_is_subset_of_full() {
        let full = CapabilityProfile::full();
        let ec = CapabilityProfile::engine_core();
        let pol = CapabilityProfile::policy();
        let rem = CapabilityProfile::remote();
        let mut combined = BTreeSet::new();
        combined.extend(ec.capabilities());
        combined.extend(pol.capabilities());
        combined.extend(rem.capabilities());
        assert!(combined.is_subset(full.capabilities()));
    }

    // ── Enrichment: deterministic serialization ──────────────────

    #[test]
    fn capability_denied_serde_preserves_all_fields() {
        let denied = CapabilityDenied {
            required: RuntimeCapability::FsWrite,
            held_profile: ProfileKind::Remote,
            component: "fs-writer".to_string(),
        };
        let json = serde_json::to_string(&denied).expect("serde serialization should succeed");
        let back: CapabilityDenied =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(back.required, RuntimeCapability::FsWrite);
        assert_eq!(back.held_profile, ProfileKind::Remote);
        assert_eq!(back.component, "fs-writer");
    }

    // -- Enrichment batch 3: deeper edge cases --

    #[test]
    fn profile_clone_preserves_equality() {
        let full = CapabilityProfile::full();
        let cloned = full.clone();
        assert_eq!(full, cloned);
        assert_eq!(full.kind, cloned.kind);
        assert_eq!(full.capabilities(), cloned.capabilities());
    }

    #[test]
    fn same_profile_created_twice_is_equal() {
        assert_eq!(CapabilityProfile::full(), CapabilityProfile::full());
        assert_eq!(
            CapabilityProfile::engine_core(),
            CapabilityProfile::engine_core()
        );
        assert_eq!(CapabilityProfile::policy(), CapabilityProfile::policy());
        assert_eq!(CapabilityProfile::remote(), CapabilityProfile::remote());
        assert_eq!(
            CapabilityProfile::compute_only(),
            CapabilityProfile::compute_only()
        );
    }

    #[test]
    fn different_profiles_are_not_equal() {
        assert_ne!(CapabilityProfile::full(), CapabilityProfile::engine_core());
        assert_ne!(
            CapabilityProfile::engine_core(),
            CapabilityProfile::policy()
        );
        assert_ne!(CapabilityProfile::policy(), CapabilityProfile::remote());
        assert_ne!(
            CapabilityProfile::remote(),
            CapabilityProfile::compute_only()
        );
    }

    #[test]
    fn require_all_partial_denials() {
        let ec = CapabilityProfile::engine_core();
        // VmDispatch is granted, NetworkEgress is not
        let denials = require_all(
            &ec,
            &[
                RuntimeCapability::VmDispatch,
                RuntimeCapability::NetworkEgress,
            ],
            "partial-test",
        )
        .unwrap_err();
        assert_eq!(denials.len(), 1);
        assert_eq!(denials[0].required, RuntimeCapability::NetworkEgress);
    }

    #[test]
    fn intersection_associativity() {
        let full = CapabilityProfile::full();
        let ec = CapabilityProfile::engine_core();
        let pol = CapabilityProfile::policy();
        let ab_c = full.intersect(&ec).intersect(&pol);
        let a_bc = full.intersect(&ec.intersect(&pol));
        assert_eq!(ab_c.capabilities(), a_bc.capabilities());
    }

    #[test]
    fn full_profile_is_not_empty() {
        let full = CapabilityProfile::full();
        assert!(!full.is_empty());
    }

    #[test]
    fn require_capability_on_full_always_succeeds() {
        let full = CapabilityProfile::full();
        let all_caps = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::GcInvoke,
            RuntimeCapability::IrLowering,
            RuntimeCapability::PolicyRead,
            RuntimeCapability::PolicyWrite,
            RuntimeCapability::EvidenceEmit,
            RuntimeCapability::DecisionInvoke,
            RuntimeCapability::NetworkEgress,
            RuntimeCapability::LeaseManagement,
            RuntimeCapability::IdempotencyDerive,
            RuntimeCapability::ExtensionLifecycle,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::EnvRead,
            RuntimeCapability::ProcessSpawn,
            RuntimeCapability::FsRead,
            RuntimeCapability::FsWrite,
        ];
        for cap in &all_caps {
            assert!(
                require_capability(&full, *cap, "full-test").is_ok(),
                "full should grant {:?}",
                cap
            );
        }
    }

    #[test]
    fn require_all_on_full_with_all_caps() {
        let full = CapabilityProfile::full();
        let all_caps = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::GcInvoke,
            RuntimeCapability::IrLowering,
            RuntimeCapability::PolicyRead,
            RuntimeCapability::PolicyWrite,
            RuntimeCapability::EvidenceEmit,
            RuntimeCapability::DecisionInvoke,
            RuntimeCapability::NetworkEgress,
            RuntimeCapability::LeaseManagement,
            RuntimeCapability::IdempotencyDerive,
            RuntimeCapability::ExtensionLifecycle,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::EnvRead,
            RuntimeCapability::ProcessSpawn,
            RuntimeCapability::FsRead,
            RuntimeCapability::FsWrite,
        ];
        assert!(require_all(&full, &all_caps, "all-caps-test").is_ok());
    }

    #[test]
    fn capability_denied_display_contains_all_fields() {
        let denied = CapabilityDenied {
            required: RuntimeCapability::ProcessSpawn,
            held_profile: ProfileKind::Policy,
            component: "task-runner".to_string(),
        };
        let display = denied.to_string();
        assert!(display.contains("task-runner"));
        assert!(display.contains("process_spawn"));
        assert!(display.contains("PolicyCaps"));
    }

    #[test]
    fn runtime_capability_copy_semantics() {
        let cap = RuntimeCapability::VmDispatch;
        let cap2 = cap;
        assert_eq!(cap, cap2);
    }

    #[test]
    fn profile_kind_copy_semantics() {
        let kind = ProfileKind::Full;
        let kind2 = kind;
        assert_eq!(kind, kind2);
    }

    #[test]
    fn capability_profile_json_contains_expected_fields() {
        let ec = CapabilityProfile::engine_core();
        let json = serde_json::to_string(&ec).expect("serde serialization should succeed");
        assert!(json.contains("\"kind\""));
        assert!(json.contains("\"capabilities\""));
        assert!(json.contains("EngineCore"));
    }

    #[test]
    fn intersect_full_with_full_equals_full_caps() {
        let full1 = CapabilityProfile::full();
        let full2 = CapabilityProfile::full();
        let inter = full1.intersect(&full2);
        assert_eq!(inter.capabilities(), full1.capabilities());
    }

    #[test]
    fn profile_kind_display_all_unique() {
        let displays: BTreeSet<String> = [
            ProfileKind::Full,
            ProfileKind::EngineCore,
            ProfileKind::Policy,
            ProfileKind::Remote,
            ProfileKind::ComputeOnly,
        ]
        .iter()
        .map(|k| k.to_string())
        .collect();
        assert_eq!(
            displays.len(),
            5,
            "all 5 ProfileKind variants have unique Display"
        );
    }

    #[test]
    fn runtime_capability_display_all_unique() {
        let displays: BTreeSet<String> = RuntimeCapability::ALL
            .iter()
            .map(|c| c.to_string())
            .collect();
        assert_eq!(
            displays.len(),
            RuntimeCapability::ALL.len(),
            "all RuntimeCapability variants have unique Display"
        );
    }

    #[test]
    fn engine_core_has_no_remote_caps() {
        let ec = CapabilityProfile::engine_core();
        assert!(!ec.has(RuntimeCapability::NetworkEgress));
        assert!(!ec.has(RuntimeCapability::LeaseManagement));
        assert!(!ec.has(RuntimeCapability::IdempotencyDerive));
    }

    #[test]
    fn remote_has_no_policy_caps() {
        let rem = CapabilityProfile::remote();
        assert!(!rem.has(RuntimeCapability::PolicyRead));
        assert!(!rem.has(RuntimeCapability::PolicyWrite));
        assert!(!rem.has(RuntimeCapability::EvidenceEmit));
        assert!(!rem.has(RuntimeCapability::DecisionInvoke));
    }

    #[test]
    fn require_all_with_single_requirement() {
        let ec = CapabilityProfile::engine_core();
        assert!(require_all(&ec, &[RuntimeCapability::VmDispatch], "single").is_ok());
        let denied = require_all(&ec, &[RuntimeCapability::PolicyWrite], "single").unwrap_err();
        assert_eq!(denied.len(), 1);
    }

    #[test]
    fn capability_denied_for_compute_only_contains_profile_name() {
        let denied = CapabilityDenied {
            required: RuntimeCapability::VmDispatch,
            held_profile: ProfileKind::ComputeOnly,
            component: "vm".to_string(),
        };
        assert!(denied.to_string().contains("ComputeOnlyCaps"));
    }

    #[test]
    fn subsumption_reflexive_for_all_profiles() {
        let profiles = [
            CapabilityProfile::full(),
            CapabilityProfile::engine_core(),
            CapabilityProfile::policy(),
            CapabilityProfile::remote(),
            CapabilityProfile::compute_only(),
        ];
        for p in &profiles {
            assert!(p.subsumes(p), "{} should subsume itself", p.kind);
        }
    }

    #[test]
    fn compute_only_subsumes_compute_only() {
        let co1 = CapabilityProfile::compute_only();
        let co2 = CapabilityProfile::compute_only();
        assert!(co1.subsumes(&co2));
    }

    #[test]
    fn all_profiles_serde_roundtrip() {
        let profiles = [
            CapabilityProfile::full(),
            CapabilityProfile::engine_core(),
            CapabilityProfile::policy(),
            CapabilityProfile::remote(),
            CapabilityProfile::compute_only(),
        ];
        for p in &profiles {
            let json = serde_json::to_string(p).expect("serde serialization should succeed");
            let restored: CapabilityProfile =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*p, restored, "serde roundtrip failed for {}", p.kind);
        }
    }

    #[test]
    fn full_profile_display_shows_count() {
        assert_eq!(
            CapabilityProfile::full().to_string(),
            format!("FullCaps[{}]", RuntimeCapability::ALL.len())
        );
    }

    #[test]
    fn remote_profile_display_shows_count_3() {
        assert_eq!(CapabilityProfile::remote().to_string(), "RemoteCaps[3]");
    }

    #[test]
    fn policy_profile_display_shows_count_4() {
        assert_eq!(CapabilityProfile::policy().to_string(), "PolicyCaps[4]");
    }

    // -- Enum completeness --------------------------------------------------

    #[test]
    fn full_profile_contains_all_capabilities_against_canonical_list() {
        let full = CapabilityProfile::full();
        for cap in RuntimeCapability::ALL {
            assert!(full.has(cap), "full profile should have {:?}", cap);
        }
        assert_eq!(full.len(), RuntimeCapability::ALL.len());
    }

    #[test]
    fn runtime_capability_display_canonical_list_unique() {
        let strings: BTreeSet<String> = RuntimeCapability::ALL
            .iter()
            .map(|c| c.to_string())
            .collect();
        assert_eq!(
            strings.len(),
            RuntimeCapability::ALL.len(),
            "all display strings should be unique"
        );
    }

    // -- Profile disjointness pairwise matrix -------------------------------

    #[test]
    fn narrow_profiles_pairwise_disjoint() {
        let ec = CapabilityProfile::engine_core();
        let pol = CapabilityProfile::policy();
        let rem = CapabilityProfile::remote();
        // engine_core ∩ policy = ∅
        assert!(ec.intersect(&pol).is_empty());
        // engine_core ∩ remote = ∅
        assert!(ec.intersect(&rem).is_empty());
        // policy ∩ remote = ∅
        assert!(pol.intersect(&rem).is_empty());
    }

    // -- Subsumption exhaustive pairwise ------------------------------------

    #[test]
    fn subsumption_pairwise_matrix() {
        let profiles = [
            CapabilityProfile::full(),
            CapabilityProfile::engine_core(),
            CapabilityProfile::policy(),
            CapabilityProfile::remote(),
            CapabilityProfile::compute_only(),
        ];
        for (i, a) in profiles.iter().enumerate() {
            for (j, b) in profiles.iter().enumerate() {
                if i == j {
                    assert!(a.subsumes(b), "{} should subsume itself", a.kind);
                } else if i == 0 {
                    // Full subsumes everything.
                    assert!(a.subsumes(b), "full should subsume {}", b.kind);
                } else if j == 4 {
                    // Everything subsumes compute_only (empty set).
                    assert!(a.subsumes(b), "{} should subsume compute_only", a.kind);
                } else if i != 0 && j != 4 && i != j {
                    // Narrow profiles should not subsume each other.
                    assert!(!a.subsumes(b), "{} should not subsume {}", a.kind, b.kind);
                }
            }
        }
    }

    // -- Intersection properties --------------------------------------------

    #[test]
    fn intersection_idempotent() {
        let ec = CapabilityProfile::engine_core();
        let pol = CapabilityProfile::policy();
        let ab = ec.intersect(&pol);
        let ab_b = ab.intersect(&pol);
        assert_eq!(ab.capabilities(), ab_b.capabilities());
    }

    #[test]
    fn intersection_with_full_preserves_caps() {
        let full = CapabilityProfile::full();
        let ec = CapabilityProfile::engine_core();
        let result = full.intersect(&ec);
        assert_eq!(result.capabilities(), ec.capabilities());
    }

    #[test]
    fn intersection_result_kind_reflects_actual_intersection() {
        let full = CapabilityProfile::full();
        let ec = CapabilityProfile::engine_core();
        let result = full.intersect(&ec);
        // full ∩ engine_core should have EngineCore kind since it contains exactly EngineCore capabilities
        assert_eq!(result.kind, ProfileKind::EngineCore);
        assert_eq!(result.capabilities(), ec.capabilities());
    }

    // -- Capability profile intersection kind correctness tests (bd-3pa1u.4) --

    #[test]
    fn intersect_full_with_full_returns_full_kind() {
        let full1 = CapabilityProfile::full();
        let full2 = CapabilityProfile::full();
        let result = full1.intersect(&full2);
        assert_eq!(result.kind, ProfileKind::Full);
        assert_eq!(result.capabilities(), full1.capabilities());
    }

    #[test]
    fn intersect_compute_only_with_anything_returns_compute_only() {
        let co = CapabilityProfile::compute_only();
        let ec = CapabilityProfile::engine_core();
        let full = CapabilityProfile::full();
        let policy = CapabilityProfile::policy();

        let result1 = co.intersect(&ec);
        assert_eq!(result1.kind, ProfileKind::ComputeOnly);
        assert!(result1.is_empty());

        let result2 = ec.intersect(&co);
        assert_eq!(result2.kind, ProfileKind::ComputeOnly);
        assert!(result2.is_empty());

        let result3 = co.intersect(&full);
        assert_eq!(result3.kind, ProfileKind::ComputeOnly);
        assert!(result3.is_empty());

        let result4 = policy.intersect(&co);
        assert_eq!(result4.kind, ProfileKind::ComputeOnly);
        assert!(result4.is_empty());
    }

    #[test]
    fn intersect_engine_core_with_remote_has_no_overlap() {
        let ec = CapabilityProfile::engine_core();
        let remote = CapabilityProfile::remote();
        let result = ec.intersect(&remote);
        // EngineCore and Remote have no overlapping capabilities, so intersection is empty
        assert_eq!(result.kind, ProfileKind::ComputeOnly);
        assert!(result.is_empty());
    }

    #[test]
    fn intersect_profile_with_itself_preserves_identity() {
        let profiles = [
            CapabilityProfile::full(),
            CapabilityProfile::engine_core(),
            CapabilityProfile::policy(),
            CapabilityProfile::remote(),
            CapabilityProfile::compute_only(),
        ];

        for profile in &profiles {
            let result = profile.intersect(profile);
            assert_eq!(result.kind, profile.kind);
            assert_eq!(result.capabilities(), profile.capabilities());
        }
    }

    #[test]
    fn intersect_full_with_engine_core_returns_engine_core_kind() {
        let full = CapabilityProfile::full();
        let ec = CapabilityProfile::engine_core();
        let result = full.intersect(&ec);
        // This is the key test case from the bead requirements
        assert_eq!(result.kind, ProfileKind::EngineCore);
        assert_eq!(result.capabilities(), ec.capabilities());
    }

    #[test]
    fn sequential_intersections_narrow_to_empty() {
        let mut result = CapabilityProfile::full();
        result = result.intersect(&CapabilityProfile::engine_core());
        assert_eq!(result.len(), CapabilityProfile::engine_core().len());
        result = result.intersect(&CapabilityProfile::policy());
        assert!(result.is_empty(), "ec ∩ policy should be empty");
    }

    // -- Custom profile construction ----------------------------------------

    #[test]
    fn custom_profile_has_and_len() {
        let profile = CapabilityProfile {
            kind: ProfileKind::ComputeOnly,
            capabilities: BTreeSet::from([RuntimeCapability::FsRead, RuntimeCapability::FsWrite]),
        };
        assert_eq!(profile.len(), 2);
        assert!(profile.has(RuntimeCapability::FsRead));
        assert!(profile.has(RuntimeCapability::FsWrite));
        assert!(!profile.has(RuntimeCapability::NetworkEgress));
    }

    #[test]
    fn custom_profile_subsumption() {
        let fs_only = CapabilityProfile {
            kind: ProfileKind::ComputeOnly,
            capabilities: BTreeSet::from([RuntimeCapability::FsRead, RuntimeCapability::FsWrite]),
        };
        let full = CapabilityProfile::full();
        assert!(full.subsumes(&fs_only));
        assert!(!fs_only.subsumes(&full));
    }

    // -- require_all edge cases ---------------------------------------------

    #[test]
    fn require_all_empty_requirements_always_ok() {
        let co = CapabilityProfile::compute_only();
        assert!(require_all(&co, &[], "test").is_ok());
    }

    #[test]
    fn require_all_duplicate_requirements() {
        let ec = CapabilityProfile::engine_core();
        // Duplicate missing cap should produce duplicate denials.
        let result = require_all(
            &ec,
            &[
                RuntimeCapability::NetworkEgress,
                RuntimeCapability::NetworkEgress,
            ],
            "test",
        );
        let denials = result.unwrap_err();
        assert_eq!(denials.len(), 2);
    }

    #[test]
    fn require_all_collects_all_denials_with_component() {
        let co = CapabilityProfile::compute_only();
        let caps = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::PolicyRead,
            RuntimeCapability::NetworkEgress,
        ];
        let denials = require_all(&co, &caps, "orchestrator").unwrap_err();
        assert_eq!(denials.len(), 3);
        for denial in &denials {
            assert_eq!(denial.component, "orchestrator");
            assert_eq!(denial.held_profile, ProfileKind::ComputeOnly);
        }
    }

    #[test]
    fn require_all_partial_denials_specific_caps() {
        let ec = CapabilityProfile::engine_core();
        let caps = [
            RuntimeCapability::VmDispatch,    // granted
            RuntimeCapability::PolicyRead,    // denied
            RuntimeCapability::HeapAllocate,  // granted
            RuntimeCapability::NetworkEgress, // denied
        ];
        let denials = require_all(&ec, &caps, "mixed").unwrap_err();
        assert_eq!(denials.len(), 2);
        assert!(
            denials
                .iter()
                .any(|d| d.required == RuntimeCapability::PolicyRead)
        );
        assert!(
            denials
                .iter()
                .any(|d| d.required == RuntimeCapability::NetworkEgress)
        );
    }

    // -- require_capability edge cases --------------------------------------

    #[test]
    fn require_capability_denied_fields() {
        let ec = CapabilityProfile::engine_core();
        let err = require_capability(&ec, RuntimeCapability::FsWrite, "writer").unwrap_err();
        assert_eq!(err.required, RuntimeCapability::FsWrite);
        assert_eq!(err.held_profile, ProfileKind::EngineCore);
        assert_eq!(err.component, "writer");
    }

    #[test]
    fn require_capability_display_message() {
        let err = CapabilityDenied {
            required: RuntimeCapability::ProcessSpawn,
            held_profile: ProfileKind::Remote,
            component: "sandbox".to_string(),
        };
        let msg = err.to_string();
        assert!(msg.contains("sandbox"));
        assert!(msg.contains("process_spawn"));
        assert!(msg.contains("RemoteCaps"));
    }

    // -- CapabilityDenied serde roundtrip -----------------------------------

    #[test]
    fn capability_denied_serde_roundtrip() {
        let denied = CapabilityDenied {
            required: RuntimeCapability::GcInvoke,
            held_profile: ProfileKind::Remote,
            component: "gc-manager".to_string(),
        };
        let json = serde_json::to_string(&denied).expect("serde serialization should succeed");
        let back: CapabilityDenied =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(denied, back);
    }

    // -- ProfileKind ordering full chain ------------------------------------

    #[test]
    fn profile_kind_ordering_full_chain() {
        assert!(ProfileKind::Full < ProfileKind::EngineCore);
        assert!(ProfileKind::EngineCore < ProfileKind::Policy);
        assert!(ProfileKind::Policy < ProfileKind::Remote);
        assert!(ProfileKind::Remote < ProfileKind::ComputeOnly);
    }

    #[test]
    fn profile_kind_display_strings_unique() {
        let kinds = [
            ProfileKind::Full,
            ProfileKind::EngineCore,
            ProfileKind::Policy,
            ProfileKind::Remote,
            ProfileKind::ComputeOnly,
        ];
        let strings: BTreeSet<String> = kinds.iter().map(|k| k.to_string()).collect();
        assert_eq!(strings.len(), 5);
    }

    // -- RuntimeCapability ordering -----------------------------------------

    #[test]
    fn runtime_capability_ordering_full_chain() {
        use RuntimeCapability::*;
        let ordered = [
            VmDispatch,
            GcInvoke,
            IrLowering,
            PolicyRead,
            PolicyWrite,
            EvidenceEmit,
            DecisionInvoke,
            NetworkEgress,
            LeaseManagement,
            IdempotencyDerive,
            ExtensionLifecycle,
            HeapAllocate,
            EnvRead,
            ProcessSpawn,
            FsRead,
            FsWrite,
        ];
        for i in 0..ordered.len() {
            for j in (i + 1)..ordered.len() {
                assert!(
                    ordered[i] < ordered[j],
                    "{:?} should be < {:?}",
                    ordered[i],
                    ordered[j]
                );
            }
        }
    }

    // -- Profile union coverage check ---------------------------------------

    #[test]
    fn narrow_profiles_union_equals_full_minus_extras() {
        let ec = CapabilityProfile::engine_core();
        let pol = CapabilityProfile::policy();
        let rem = CapabilityProfile::remote();
        let mut union_caps: BTreeSet<RuntimeCapability> = BTreeSet::new();
        union_caps.extend(&ec.capabilities);
        union_caps.extend(&pol.capabilities);
        union_caps.extend(&rem.capabilities);
        // The union of narrow profiles should be a subset of full.
        let full = CapabilityProfile::full();
        assert!(union_caps.is_subset(&full.capabilities));
        // But should not cover the full authority surface.
        assert!(union_caps.len() < RuntimeCapability::ALL.len());
    }

    // -- Deterministic serialization ----------------------------------------

    #[test]
    fn profile_serialization_deterministic() {
        let p1 = CapabilityProfile::full();
        let p2 = CapabilityProfile::full();
        let j1 = serde_json::to_string(&p1).expect("serde serialization should succeed");
        let j2 = serde_json::to_string(&p2).expect("serde serialization should succeed");
        assert_eq!(j1, j2);
    }

    // -- is_empty correctness -----------------------------------------------

    #[test]
    fn compute_only_is_empty() {
        assert!(CapabilityProfile::compute_only().is_empty());
    }

    #[test]
    fn full_is_not_empty() {
        assert!(!CapabilityProfile::full().is_empty());
    }

    #[test]
    fn engine_core_is_not_empty() {
        assert!(!CapabilityProfile::engine_core().is_empty());
    }

    // -- from_tag_str mapping --

    #[test]
    fn from_tag_str_canonical_names() {
        for capability in RuntimeCapability::ALL {
            assert_eq!(
                RuntimeCapability::from_tag_str(&capability.to_string()),
                Some(capability),
                "canonical tag for {capability:?} must round-trip"
            );
        }
    }

    #[test]
    fn from_tag_str_short_aliases() {
        assert_eq!(
            RuntimeCapability::from_tag_str("network"),
            Some(RuntimeCapability::NetworkEgress)
        );
        assert_eq!(
            RuntimeCapability::from_tag_str("net"),
            Some(RuntimeCapability::NetworkEgress)
        );
        assert_eq!(
            RuntimeCapability::from_tag_str("fs"),
            Some(RuntimeCapability::FsRead)
        );
        assert_eq!(
            RuntimeCapability::from_tag_str("fs:read"),
            Some(RuntimeCapability::FsRead)
        );
        assert_eq!(
            RuntimeCapability::from_tag_str("fs:write"),
            Some(RuntimeCapability::FsWrite)
        );
        assert_eq!(
            RuntimeCapability::from_tag_str("net:connect"),
            Some(RuntimeCapability::NetworkEgress)
        );
        // bd-3894s slice (2b): the ClientRequest-creation tag maps to NetworkEgress
        // so the hostcall capability gate fires at `http.request(...)` time.
        assert_eq!(
            RuntimeCapability::from_tag_str("net:client_request"),
            Some(RuntimeCapability::NetworkEgress)
        );
        assert_eq!(
            RuntimeCapability::from_tag_str("module:require"),
            Some(RuntimeCapability::ModuleLoad)
        );
        assert_eq!(
            RuntimeCapability::from_tag_str("module:import"),
            Some(RuntimeCapability::ModuleLoad)
        );
    }

    #[test]
    fn from_tag_str_timer_builtin_aliases_are_exact_and_bounded() {
        let builtin_only = BTreeSet::from([RuntimeCapability::Builtin]);
        let timer_only = BTreeSet::from([RuntimeCapability::Timer]);
        for tag in [
            "builtin:SetTimeout",
            "builtin:ClearTimeout",
            "builtin:SetInterval",
            "builtin:ClearInterval",
            "builtin:SetImmediate",
            "builtin:ClearImmediate",
            "builtin:QueueMicrotask",
            "builtin:ProcessNextTick",
            "builtin:TimersPromisesSetTimeout",
            "builtin:TimersPromisesSetImmediate",
            "builtin:TimersPromisesSetInterval",
        ] {
            assert_eq!(
                RuntimeCapability::from_tag_str(tag),
                Some(RuntimeCapability::Timer),
                "source-lowered timer tag {tag} must require Timer authority"
            );
            assert!(
                !crate::baseline_interpreter::live_hostcall_decision(tag, &builtin_only),
                "Builtin alone must not authorize {tag}"
            );
            assert!(
                crate::baseline_interpreter::live_hostcall_decision(tag, &timer_only),
                "Timer authority must authorize {tag}"
            );
        }
        assert_eq!(
            RuntimeCapability::from_tag_str("builtin:TimerEscape"),
            Some(RuntimeCapability::Builtin),
            "unregistered builtin names must not acquire Timer authority"
        );
    }

    #[test]
    fn global_constructor_identity_checks_are_exact_and_do_not_grant_invocation() {
        for name in ["Symbol", "String", "Error", "Uint8Array", "Map", "URL"] {
            let tag = format!("{CONSTRUCTOR_GUARD_PREFIX}{name}");
            assert_eq!(constructor_guard_name(&tag), Some(name));
            let row = hostcall_registry_row(&tag).unwrap();
            assert_eq!(row.authority, None);
            assert_eq!(row.result_contract, HostcallResultContract::JoinInputs);
            if let Some(target) = positional_constructor_hostcall(name) {
                assert_eq!(
                    hostcall_registry_row(target).unwrap().authority,
                    Some(RuntimeCapability::Builtin)
                );
            }
        }
        for name in [
            "",
            "Map:",
            "map",
            "Symbol.iterator",
            "URL\0",
            "Fetch",
            "builtin:Map",
        ] {
            let tag = format!("{CONSTRUCTOR_GUARD_PREFIX}{name}");
            assert!(!is_language_operation_tag(&tag));
            assert!(hostcall_registry_row(&tag).is_none());
        }
    }

    #[test]
    fn crypto_entropy_tags_require_random_read_not_generic_builtin_bd_opsnv() {
        for tag in [
            "builtin:CryptoRandomBytes",
            "builtin:CryptoRandomUUID",
            "builtin:CryptoRandomInt",
            "builtin:CryptoRandomFillSync",
            "builtin:CryptoRandomFill",
        ] {
            assert_eq!(
                RuntimeCapability::from_tag_str(tag),
                Some(RuntimeCapability::RandomRead),
                "{tag} must not inherit generic Builtin authority"
            );
        }
        assert_eq!(
            RuntimeCapability::from_tag_str("builtin:CryptoInvalidRandomInt"),
            Some(RuntimeCapability::Builtin),
            "a statically invalid range throws without consuming entropy"
        );
        assert!(CapabilityProfile::full().has(RuntimeCapability::RandomRead));
        assert!(!CapabilityProfile::engine_core().has(RuntimeCapability::RandomRead));
    }

    #[test]
    fn hostcall_result_contracts_are_source_aware_and_fail_closed_bd_z1peg() {
        for tag in [
            "net:client_request",
            "builtin:HttpRequest",
            "builtin:HttpsRequest",
            "builtin:HttpGet",
            "builtin:HttpsGet",
            "builtin:HttpCreateServer",
            "builtin:HttpResetConnection",
        ] {
            assert_eq!(
                RuntimeCapability::from_tag_str(tag),
                Some(RuntimeCapability::NetworkEgress),
                "local construction still requires network authority"
            );
            assert_eq!(
                hostcall_result_contract(tag).result_label(&Label::Public, None),
                Label::Public,
                "a local request handle introduces no network response bytes"
            );
            assert_eq!(
                hostcall_result_contract(tag).result_label(&Label::Secret, None),
                Label::Secret,
                "construction cannot declassify its inputs"
            );
            assert_eq!(
                hostcall_result_contract(tag).result_label(&Label::Public, Some(&Label::Internal)),
                Label::Internal,
                "precise runtime provenance may still raise the local handle"
            );
        }
        assert_eq!(
            hostcall_result_contract("net:request").result_label(&Label::Public, None),
            Label::Internal,
            "actual network response data retains its source floor"
        );
        for tag in [
            "builtin:CryptoRandomBytes",
            "builtin:CryptoRandomUUID",
            "builtin:CryptoRandomInt",
            "builtin:CryptoRandomFillSync",
            "builtin:CryptoRandomFill",
            "env_read",
        ] {
            assert_eq!(
                hostcall_result_contract(tag),
                HostcallResultContract::SourceFloor(Label::Secret),
                "{tag} must introduce Secret source provenance"
            );
        }
        for tag in ["fs", "fs:read", "fs.read", "fs_read"] {
            assert_eq!(
                hostcall_result_contract(tag),
                HostcallResultContract::SourceFloor(Label::Internal),
                "filesystem-read aliases must share one result contract"
            );
        }
        assert_eq!(
            hostcall_result_contract("promise:resolve"),
            HostcallResultContract::JoinInputs
        );
        assert_eq!(
            hostcall_result_contract("builtin:ApplyHostCall"),
            HostcallResultContract::RuntimeDelegated
        );
        assert_eq!(
            hostcall_result_contract("builtin:ApplyHostCall:fs.read"),
            HostcallResultContract::SourceFloor(Label::Internal)
        );
        assert_eq!(
            hostcall_result_contract("builtin:ApplyHostCall:promise:resolve"),
            HostcallResultContract::JoinInputs
        );
        assert_eq!(
            hostcall_result_contract("builtin:ApplyHostCall:builtin:ApplyHostCall"),
            HostcallResultContract::FailClosed
        );
        for tag in [
            "builtin:FutureDeterministicOperation",
            "number:future-deterministic-operation",
            "console:future-acknowledgement",
            "timer:future-local-handle",
        ] {
            assert_eq!(
                hostcall_result_contract(tag),
                HostcallResultContract::JoinInputs,
                "{tag} belongs to a no-higher-source-than-inputs dispatcher family"
            );
        }
        assert_eq!(
            hostcall_result_contract("declassify.audit"),
            HostcallResultContract::AuthenticatedRelease
        );
        assert_eq!(
            hostcall_result_contract("future:host-source"),
            HostcallResultContract::FailClosed
        );

        let secret_source =
            hostcall_result_contract("builtin:CryptoRandomUUID").result_label(&Label::Public, None);
        assert_eq!(secret_source, Label::Secret);
        let preserved =
            hostcall_result_contract("promise:resolve").result_label(&Label::Secret, None);
        assert_eq!(preserved, Label::Secret);
        let delegated_without_runtime =
            hostcall_result_contract("builtin:ApplyHostCall").result_label(&Label::Public, None);
        assert_eq!(delegated_without_runtime, Label::TopSecret);
        let delegated_with_runtime = hostcall_result_contract("builtin:ApplyHostCall")
            .result_label(&Label::Secret, Some(&Label::Internal));
        assert_eq!(delegated_with_runtime, Label::Secret);
        let raised_source = hostcall_result_contract("builtin:CryptoRandomBytes")
            .result_label(&Label::Public, Some(&Label::TopSecret));
        assert_eq!(raised_source, Label::TopSecret);
        assert_eq!(
            hostcall_result_contract("future:host-source").result_label(&Label::Public, None),
            Label::TopSecret
        );
        assert_eq!(
            hostcall_result_contract("declassify.audit").result_label(&Label::Secret, None),
            Label::TopSecret,
            "a capability grant alone must not authenticate a release"
        );
        assert_eq!(
            hostcall_result_contract("declassify.audit")
                .result_label(&Label::Secret, Some(&Label::Public)),
            Label::Public,
            "a proof-bearing runtime publication owns an authenticated release label"
        );
    }

    #[test]
    fn exact_tag_registry_drives_authority_ifc_and_dispatch_bd_z1peg_1() {
        let cases = [
            (
                "fs:read",
                Some(RuntimeCapability::FsRead),
                HostcallResultContract::SourceFloor(Label::Internal),
                HostcallDispatchBinding::HostIo,
            ),
            (
                FS_READ_PROMISE_CAPABILITY,
                Some(RuntimeCapability::FsRead),
                HostcallResultContract::SourceFloor(Label::Internal),
                HostcallDispatchBinding::HostIo,
            ),
            (
                ENV_SETTING_READ_CAPABILITY,
                Some(RuntimeCapability::EnvRead),
                HostcallResultContract::SourceFloor(Label::Internal),
                HostcallDispatchBinding::HostIo,
            ),
            (
                "builtin:CryptoRandomBytes",
                Some(RuntimeCapability::RandomRead),
                HostcallResultContract::SourceFloor(Label::Secret),
                HostcallDispatchBinding::Builtin,
            ),
            (
                "module:require",
                Some(RuntimeCapability::ModuleLoad),
                HostcallResultContract::SourceFloor(Label::Internal),
                HostcallDispatchBinding::ModuleRequire,
            ),
            (
                DYNAMIC_IMPORT_CAPABILITY,
                Some(RuntimeCapability::ModuleLoad),
                HostcallResultContract::SourceFloor(Label::Internal),
                HostcallDispatchBinding::ModuleImport,
            ),
            (
                "promise:then",
                None,
                HostcallResultContract::JoinInputs,
                HostcallDispatchBinding::Promise,
            ),
            (
                "console:log",
                Some(RuntimeCapability::Console),
                HostcallResultContract::JoinInputs,
                HostcallDispatchBinding::Console,
            ),
            (
                "timer:setTimeout",
                Some(RuntimeCapability::Timer),
                HostcallResultContract::JoinInputs,
                HostcallDispatchBinding::Timer,
            ),
            (
                "number:isFinite",
                Some(RuntimeCapability::Builtin),
                HostcallResultContract::JoinInputs,
                HostcallDispatchBinding::Number,
            ),
        ];

        for (tag, authority, result_contract, dispatch) in cases {
            let row = hostcall_registry_row(tag).expect("representative tag must be registered");
            assert_eq!(row.tag, tag);
            assert_eq!(row.authority, authority);
            assert_eq!(row.result_contract, result_contract);
            assert_eq!(row.dispatch, dispatch);
            assert_eq!(RuntimeCapability::from_tag_str(tag), authority);
            assert_eq!(hostcall_result_contract(tag), result_contract);
        }
    }

    #[test]
    fn exact_tag_registry_unknowns_fail_high_bd_z1peg_1() {
        for tag in [
            "promise:thenLater",
            "fs:read:promise:suffix",
            "fs:read:promise ",
            "fs:read:Promise",
            "builtin:proto:DefinitelyNotAConstructor",
            "unknown:hostcall",
            "",
        ] {
            assert!(
                hostcall_registry_row(tag).is_none(),
                "{tag} must be unknown"
            );
            assert_eq!(RuntimeCapability::from_tag_str(tag), None);
            assert_eq!(
                hostcall_result_contract(tag),
                HostcallResultContract::FailClosed
            );
            assert_eq!(
                hostcall_result_contract(tag).result_label(&Label::Public, None),
                Label::TopSecret
            );
        }
    }

    #[test]
    fn from_tag_str_unknown_returns_none() {
        assert_eq!(RuntimeCapability::from_tag_str("promise:resolve"), None);
        assert_eq!(RuntimeCapability::from_tag_str("unknown"), None);
        assert_eq!(RuntimeCapability::from_tag_str(""), None);
    }

    #[test]
    fn full_profile_includes_module_load() {
        let full = CapabilityProfile::full();
        assert!(full.has(RuntimeCapability::ModuleLoad));
    }

    #[test]
    fn capability_profile_security_algebra_satisfies_subsumption_and_attenuation_laws() {
        let profiles = [
            CapabilityProfile::full(),
            CapabilityProfile::engine_core(),
            CapabilityProfile::policy(),
            CapabilityProfile::remote(),
            CapabilityProfile::compute_only(),
        ];
        let full = CapabilityProfile::full();
        let bottom = CapabilityProfile::compute_only();
        let mut checked_pairs = 0usize;

        for profile in &profiles {
            assert!(
                full.subsumes(profile),
                "FullCaps must subsume {}",
                profile.kind()
            );
            assert!(
                profile.subsumes(&bottom),
                "{} must subsume bottom ComputeOnlyCaps",
                profile.kind()
            );
            assert_eq!(
                profile.intersect(profile).capabilities(),
                profile.capabilities(),
                "intersection idempotence failed for {}",
                profile.kind()
            );

            for other in &profiles {
                checked_pairs += 1;
                let left = profile.intersect(other);
                let right = other.intersect(profile);

                assert_eq!(
                    left.capabilities(),
                    right.capabilities(),
                    "intersection commutativity failed for {} and {}",
                    profile.kind(),
                    other.kind()
                );
                assert!(
                    profile.capabilities().is_superset(left.capabilities()),
                    "attenuation granted a capability absent from {}",
                    profile.kind()
                );
                assert!(
                    other.capabilities().is_superset(left.capabilities()),
                    "attenuation granted a capability absent from {}",
                    other.kind()
                );
            }
        }

        println!(
            "capability_profile_security_algebra: checked {checked_pairs} profile pairs over {} canonical profiles",
            profiles.len()
        );
    }

    #[test]
    fn capability_profile_security_algebra_keeps_authority_partitions_disjoint() {
        let partitions = [
            CapabilityProfile::engine_core(),
            CapabilityProfile::policy(),
            CapabilityProfile::remote(),
        ];

        for (idx, profile) in partitions.iter().enumerate() {
            for other in partitions.iter().skip(idx + 1) {
                let intersection = profile.intersect(other);
                assert!(
                    intersection.is_empty(),
                    "{} and {} must not share ambient authority; shared caps: {:?}",
                    profile.kind(),
                    other.kind(),
                    intersection.capabilities()
                );
            }
        }

        println!(
            "capability_profile_security_algebra: verified EngineCore, Policy, and Remote authority partitions are pairwise disjoint"
        );
    }

    #[test]
    fn capability_profile_security_algebra_unknown_tags_do_not_create_authority() {
        for unknown in ["", "promise:resolve", "host:escape", "unknown:cap"] {
            assert_eq!(
                RuntimeCapability::from_tag_str(unknown),
                None,
                "unknown tag {unknown:?} must not map to a typed capability"
            );
        }

        println!(
            "capability_profile_security_algebra: unknown hostcall tags stay outside the capability lattice"
        );
    }

    // ── Security: capability smuggling prevention ─────────────────

    #[test]
    fn deserialize_rejects_capability_smuggling_compute_only() {
        // SECURITY: Verify that malicious JSON claiming ComputeOnly but containing
        // elevated capabilities is rejected during deserialization
        let malicious_json = r#"{
            "kind": "ComputeOnly",
            "capabilities": ["FsWrite", "ProcessSpawn", "NetworkEgress"]
        }"#;

        let result: Result<CapabilityProfile, _> = serde_json::from_str(malicious_json);
        assert!(result.is_err(), "capability smuggling should be rejected");

        let error_msg = result.unwrap_err().to_string();
        assert!(
            error_msg.contains("capability smuggling detected"),
            "error should mention capability smuggling, got: {}",
            error_msg
        );
    }

    #[test]
    fn deserialize_rejects_capability_smuggling_remote() {
        // SECURITY: Verify Remote profile with wrong capabilities is rejected
        let malicious_json = r#"{
            "kind": "Remote",
            "capabilities": ["NetworkEgress", "FsWrite", "ProcessSpawn"]
        }"#;

        let result: Result<CapabilityProfile, _> = serde_json::from_str(malicious_json);
        assert!(
            result.is_err(),
            "Remote with wrong capabilities should be rejected"
        );
    }

    #[test]
    fn deserialize_accepts_canonical_profiles() {
        // SECURITY: Verify that canonical profiles are still accepted
        let canonical_profiles = [
            (CapabilityProfile::full(), "Full"),
            (CapabilityProfile::engine_core(), "EngineCore"),
            (CapabilityProfile::policy(), "Policy"),
            (CapabilityProfile::remote(), "Remote"),
            (CapabilityProfile::compute_only(), "ComputeOnly"),
        ];

        for (profile, name) in &canonical_profiles {
            let json = serde_json::to_string(profile).expect("serialization should succeed");
            let restored: CapabilityProfile = serde_json::from_str(&json).unwrap_or_else(|_| {
                panic!("canonical {name} profile should deserialize successfully")
            });
            assert_eq!(
                *profile, restored,
                "canonical {} profile should round-trip",
                name
            );
        }
    }

    // ── bd-y4h7h: canonicalize_capability_tag ──────────────────────────

    #[test]
    fn canonicalize_capability_tag_maps_dot_alias_to_snake() {
        assert_eq!(
            canonicalize_capability_tag("fs.read"),
            Some("fs_read".to_string())
        );
        assert_eq!(
            canonicalize_capability_tag("fs.write"),
            Some("fs_write".to_string())
        );
        assert_eq!(
            canonicalize_capability_tag("network.write"),
            Some("network_egress".to_string())
        );
        assert_eq!(
            canonicalize_capability_tag("module.import"),
            Some("module_load".to_string())
        );
    }

    #[test]
    fn canonicalize_capability_tag_maps_colon_alias_to_snake() {
        assert_eq!(
            canonicalize_capability_tag("fs:read"),
            Some("fs_read".to_string())
        );
        assert_eq!(
            canonicalize_capability_tag("fs:write"),
            Some("fs_write".to_string())
        );
        assert_eq!(
            canonicalize_capability_tag("net:connect"),
            Some("network_egress".to_string())
        );
        assert_eq!(
            canonicalize_capability_tag("module:require"),
            Some("module_load".to_string())
        );
    }

    #[test]
    fn canonicalize_capability_tag_maps_short_alias_to_snake() {
        assert_eq!(
            canonicalize_capability_tag("fs"),
            Some("fs_read".to_string())
        );
        assert_eq!(
            canonicalize_capability_tag("net"),
            Some("network_egress".to_string())
        );
        assert_eq!(
            canonicalize_capability_tag("network"),
            Some("network_egress".to_string())
        );
    }

    #[test]
    fn canonicalize_capability_tag_is_identity_for_canonical_form() {
        // Every variant's Display string must round-trip through the
        // helper unchanged — the canonical form is the fixed point.
        for cap in RuntimeCapability::ALL {
            let canonical = cap.to_string();
            assert_eq!(
                canonicalize_capability_tag(&canonical),
                Some(canonical.clone()),
                "Display form of {canonical} must be the helper's fixed point",
            );
        }
    }

    #[test]
    fn canonicalize_capability_tag_prefix_namespaces_drop_suffix() {
        // The hostcall suffix ("log", "warn", "set", …) is method routing,
        // not a distinct capability — the canonical capability tag is the
        // namespace root.
        assert_eq!(
            canonicalize_capability_tag("console:log"),
            Some("console".to_string())
        );
        assert_eq!(
            canonicalize_capability_tag("timer:set"),
            Some("timer".to_string())
        );
        assert_eq!(
            canonicalize_capability_tag("builtin:Object.create"),
            Some("builtin".to_string())
        );
        assert_eq!(
            canonicalize_capability_tag("number:isFinite"),
            Some("builtin".to_string())
        );
    }

    #[test]
    fn canonicalize_capability_tag_internal_and_unknown_return_none() {
        // Internal namespaces (promise:* / ifc.check_flow) are NOT
        // security capabilities — from_tag_str returns None on them, so
        // the canonicaliser must too.
        assert_eq!(canonicalize_capability_tag("promise:resolve"), None);
        assert_eq!(canonicalize_capability_tag("promise:reject"), None);
        assert_eq!(canonicalize_capability_tag("ifc.check_flow"), None);
        // Genuinely unknown tags fail closed.
        assert_eq!(
            canonicalize_capability_tag("totally_unknown_capability"),
            None
        );
        assert_eq!(canonicalize_capability_tag(""), None);
    }

    #[test]
    fn lean_isomorphism_truth_table_parity() {
        // 1. Verify exact 22-variant bijection with CapabilityAlgebraSpecification.lean (`Fin 22`).
        let expected_order = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::GcInvoke,
            RuntimeCapability::IrLowering,
            RuntimeCapability::PolicyRead,
            RuntimeCapability::PolicyWrite,
            RuntimeCapability::EvidenceEmit,
            RuntimeCapability::DecisionInvoke,
            RuntimeCapability::NetworkEgress,
            RuntimeCapability::LeaseManagement,
            RuntimeCapability::IdempotencyDerive,
            RuntimeCapability::ExtensionLifecycle,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::EnvRead,
            RuntimeCapability::ProcessSpawn,
            RuntimeCapability::FsRead,
            RuntimeCapability::FsWrite,
            RuntimeCapability::ModuleLoad,
            RuntimeCapability::Console,
            RuntimeCapability::Timer,
            RuntimeCapability::Builtin,
            RuntimeCapability::Declassify,
            RuntimeCapability::RandomRead,
        ];
        assert_eq!(RuntimeCapability::ALL, expected_order);

        let to_bitmask = |profile: &CapabilityProfile| -> u32 {
            let mut mask = 0u32;
            for (idx, cap) in RuntimeCapability::ALL.iter().enumerate() {
                if profile.has(*cap) {
                    mask |= 1u32 << idx;
                }
            }
            mask
        };
        let full = CapabilityProfile::full();
        let ec = CapabilityProfile::engine_core();
        let pol = CapabilityProfile::policy();
        let rem = CapabilityProfile::remote();
        let co = CapabilityProfile::compute_only();

        assert_eq!(to_bitmask(&full), (1u32 << 22) - 1);
        assert_eq!(
            to_bitmask(&ec),
            (1 << 0) | (1 << 1) | (1 << 2) | (1 << 11) | (1 << 17) | (1 << 18) | (1 << 19)
        );
        assert_eq!(to_bitmask(&pol), (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6));
        assert_eq!(to_bitmask(&rem), (1 << 7) | (1 << 8) | (1 << 9));
        assert_eq!(to_bitmask(&co), 0);

        let standard = [&full, &ec, &pol, &rem, &co];
        for a in &standard {
            assert_eq!(a.intersect(a), **a, "ValidProfile idempotence must hold");
            for b in &standard {
                let inter = a.intersect(b);
                assert_eq!(to_bitmask(&inter), to_bitmask(a) & to_bitmask(b));
                assert_eq!(
                    a.subsumes(b),
                    (to_bitmask(b) & to_bitmask(a)) == to_bitmask(b)
                );
            }
        }

        // Verify the explicit raw invalid struct counterexample from Lean (`<Full, empty>`).
        let raw_invalid = CapabilityProfile {
            kind: ProfileKind::Full,
            capabilities: BTreeSet::new(),
        };
        assert_ne!(raw_invalid.intersect(&raw_invalid), raw_invalid);
        assert_eq!(raw_invalid.intersect(&raw_invalid), co);

        // 2. Verify exact 5-level IFC Label lattice & flow truth-table parity with IFCLatticeIsomorphism.lean.
        let labels = [
            Label::Public,
            Label::Internal,
            Label::Confidential,
            Label::Secret,
            Label::TopSecret,
        ];
        for (i, li) in labels.iter().enumerate() {
            assert_eq!(li.level() as usize, i);
            for (j, lj) in labels.iter().enumerate() {
                assert_eq!(li.can_flow_to(lj), i <= j);
                assert_eq!(li.join(lj), labels[i.max(j)]);
                assert_eq!(li.meet(lj), labels[i.min(j)]);
            }
        }
    }
}
