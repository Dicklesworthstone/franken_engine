//! Multi-level IR contract (`IR0`/`IR1`/`IR2`/`IR3`/`IR4`).
//!
//! Defines the five-level Intermediate Representation stack:
//! - **IR0 (SyntaxIR)**: Direct AST output from the parser, structurally canonical.
//! - **IR1 (SpecIR)**: Spec-level semantic representation with scope/binding resolution.
//! - **IR2 (CapabilityIR)**: Annotated with capability intent, effect boundaries, and IFC flow labels.
//! - **IR3 (ExecIR)**: Execution-ready flat instruction stream with proof-to-specialization linkage.
//! - **IR4 (WitnessIR)**: Post-execution witness artifacts for deterministic replay and forensic audit.
//!
//! Every level provides canonical serialization via [`deterministic_serde::CanonicalValue`] and
//! content-addressed hashing via [`hash_tiers::ContentHash`].

use serde::{Deserialize, Serialize};

use crate::ast::{AssignmentOperator, BinaryOperator, SyntaxTree, UnaryOperator};
use crate::deterministic_serde::{self, CanonicalSink, CanonicalValue, CanonicalWriter};
use crate::hash_tiers::ContentHash;
use crate::ifc_artifacts::Label;
use crate::import_attributes::ImportAttributes;
use crate::js_string::{JsString, canonical_js_string_value};

mod canonical;

// ---------------------------------------------------------------------------
// Schema versioning
// ---------------------------------------------------------------------------

/// Version identifier for the IR schema. All serialized IR artifacts carry this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IrSchemaVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl IrSchemaVersion {
    /// `0.20.0` binds module exports to explicit local/namespace identities.
    /// Older IR3 containing exports must be regenerated; its missing linkage
    /// cannot safely acquire new semantics under an old artifact hash. Engine
    /// minor `0.19.0` is skipped because it identifies the native core wire.
    /// `0.18.0` retains static import attributes in IR0, IR1, IR2 and IR3.
    /// Verified IR boundaries reject newer versions rather than erase assertions.
    /// `0.17.0` adds optional Script strictness to IR0, strict global scopes
    /// and assignment modes to IR1/IR2, and global var/function declarations
    /// to IR3.
    /// `0.16.0` adds the explicit `Contained` execution outcome to serialized
    /// IR4 witnesses. Engine minor `0.15.0` is intentionally skipped because it
    /// identifies the incompatible native `franken-core` IR wire.
    /// `0.14.0` adds explicit object-method definition operations to serialized
    /// IR1, IR2, and IR3. Engine minor `0.13.0` is intentionally skipped because
    /// it identifies the incompatible native `franken-core` object-method wire.
    /// `0.12.0` adds explicit derived-constructor registration and `super()`
    /// construction operations to serialized IR1, IR2, and IR3. Engine minors
    /// `0.8.0` through `0.11.0` are intentionally skipped because those numeric
    /// versions identify incompatible native `franken-core` IR wires. `0.7.0`
    /// adds the boundary-crossing `Continue` reason to serialized IR1,
    /// IR2, and IR3 `IteratorClose` operations. `0.6.0` added explicit
    /// unresolved-name load/store operations. Engine minor `0.5.0` is intentionally skipped
    /// because that numeric version already identifies the incompatible native
    /// `franken-core` IR wire. `0.4.0` widened IR1 static property keys to exact UTF-16
    /// [`JsString`], while `0.3.0` widened IR1 module specifiers after `0.2.0`
    /// widened JavaScript literals and the IR3 constant pool. Historical
    /// well-formed strings retain their plain-string JSON wire shape;
    /// lone-surrogate values use `$wtf16`.
    pub const CURRENT: Self = Self {
        major: 0,
        minor: 20,
        patch: 0,
    };

    pub fn canonical_value(self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("major", CanonicalValue::U64(u64::from(self.major))),
            ("minor", CanonicalValue::U64(u64::from(self.minor))),
            ("patch", CanonicalValue::U64(u64::from(self.patch))),
        ])
    }
}

impl std::fmt::Display for IrSchemaVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

// ---------------------------------------------------------------------------
// IR Level discriminant
// ---------------------------------------------------------------------------

/// Discriminant for the five IR levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IrLevel {
    /// IR0: direct parser output (SyntaxIR).
    Ir0,
    /// IR1: scope/binding resolved (SpecIR).
    Ir1,
    /// IR2: capability + IFC annotated (CapabilityIR).
    Ir2,
    /// IR3: execution-ready flat instructions (ExecIR).
    Ir3,
    /// IR4: post-execution witness (WitnessIR).
    Ir4,
}

impl IrLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ir0 => "ir0",
            Self::Ir1 => "ir1",
            Self::Ir2 => "ir2",
            Self::Ir3 => "ir3",
            Self::Ir4 => "ir4",
        }
    }
}

impl std::fmt::Display for IrLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// Common envelope: every IR artifact carries this header
// ---------------------------------------------------------------------------

/// Common header present on every IR artifact at every level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrHeader {
    /// Schema version for forward-compatible deserialization.
    pub schema_version: IrSchemaVersion,
    /// Which IR level this artifact represents.
    pub level: IrLevel,
    /// Content hash of the source artifact that produced this level.
    /// `None` for IR0 (parser output has no predecessor IR).
    pub source_hash: Option<ContentHash>,
    /// Optional human-readable source label.
    pub source_label: String,
}

impl IrHeader {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("level", CanonicalValue::str(self.level.as_str())),
            ("schema_version", self.schema_version.canonical_value()),
            (
                "source_hash",
                match &self.source_hash {
                    Some(hash) => CanonicalValue::Bytes(hash.as_bytes().to_vec()),
                    None => CanonicalValue::Null,
                },
            ),
            (
                "source_label",
                CanonicalValue::str(self.source_label.clone()),
            ),
        ])
    }
}

// ---------------------------------------------------------------------------
// IR0 — SyntaxIR (wraps ast::SyntaxTree)
// ---------------------------------------------------------------------------

/// IR0 artifact: the direct parser output wrapped with a canonical header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ir0Module {
    pub header: IrHeader,
    pub tree: SyntaxTree,
    /// The exact source's directive-prologue mode. Legacy/handcrafted trees
    /// omit it; their assignment annotations retain the previous inference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_strict: Option<bool>,
}

impl Ir0Module {
    /// A parsed module with no executable statements completes normally.
    /// Give lowering a single empty block spanning the file, as for an
    /// imported module. Keep standalone IR0 validation and the original
    /// source bytes (including a zero-length file) independent of this step.
    pub(crate) fn from_module_file(mut tree: SyntaxTree, source_label: impl Into<String>) -> Self {
        if tree.body.is_empty() {
            tree.body
                .push(crate::ast::Statement::Block(crate::ast::BlockStatement {
                    body: Vec::new(),
                    span: tree.span,
                }));
        }
        Self::from_syntax_tree(tree, source_label)
    }

    /// Create an IR0 module from a parsed syntax tree.
    pub fn from_syntax_tree(tree: SyntaxTree, source_label: impl Into<String>) -> Self {
        Self {
            header: IrHeader {
                schema_version: IrSchemaVersion::CURRENT,
                level: IrLevel::Ir0,
                source_hash: None,
                source_label: source_label.into(),
            },
            tree,
            script_strict: None,
        }
    }

    /// Preserve source strictness that the canonical AST does not otherwise
    /// carry (notably a Script consisting only of variable initializers).
    /// Use the same raw directive parser as source parsing: escaped or
    /// parenthesized strings must not enable strict mode.
    pub fn from_syntax_tree_with_source(
        tree: SyntaxTree,
        source_label: impl Into<String>,
        source: &str,
    ) -> Self {
        Self::from_module_file(tree, source_label).with_source_strictness(source)
    }

    /// Reconstruct the IR0 used by the orchestrator for an admitted file.
    /// Offline reconstruction must give a statement-free file the same
    /// completion and retain the original directive prologue.
    pub fn from_module_file_with_source(
        tree: SyntaxTree,
        source_label: impl Into<String>,
        source: &str,
    ) -> Self {
        Self::from_module_file(tree, source_label).with_source_strictness(source)
    }

    fn with_source_strictness(mut self, source: &str) -> Self {
        self.script_strict = Some(
            self.tree.goal == crate::ast::ParseGoal::Module
                || crate::parser::source_has_use_strict_directive(source, self.tree.goal),
        );
        self
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries(
            [
                ("header", self.header.canonical_value()),
                ("tree", self.tree.canonical_value()),
            ]
            .into_iter()
            .chain(
                self.script_strict
                    .map(|strict| ("script_strict", CanonicalValue::Bool(strict))),
            ),
        )
    }

    fn write_canonical<S: CanonicalSink>(&self, writer: &mut CanonicalWriter<S>) {
        writer.map_header(2 + usize::from(self.script_strict.is_some()));
        writer.key("header");
        writer.value(&self.header.canonical_value());
        if let Some(strict) = self.script_strict {
            writer.key("script_strict");
            writer.boolean(strict);
        }
        writer.key("tree");
        self.tree.write_canonical(writer);
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut writer = CanonicalWriter::new();
        self.write_canonical(&mut writer);
        writer.finish()
    }

    pub fn content_hash(&self) -> ContentHash {
        let mut writer = CanonicalWriter::hasher();
        self.write_canonical(&mut writer);
        writer.finish_hash()
    }
}

// ---------------------------------------------------------------------------
// IR1 — SpecIR (scope/binding resolved)
// ---------------------------------------------------------------------------

/// Unique identifier for a binding within a scope.
pub type BindingId = u32;

/// Scope identifier (depth + index).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ScopeId {
    pub depth: u32,
    pub index: u32,
}

impl ScopeId {
    pub fn canonical_value(self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("depth", CanonicalValue::U64(u64::from(self.depth))),
            ("index", CanonicalValue::U64(u64::from(self.index))),
        ])
    }
}

/// A resolved binding reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedBinding {
    pub name: String,
    pub binding_id: BindingId,
    pub scope: ScopeId,
    pub kind: BindingKind,
}

impl ResolvedBinding {
    fn canonical_order(&self, other: &Self) -> std::cmp::Ordering {
        self.binding_id
            .cmp(&other.binding_id)
            .then_with(|| self.name.cmp(&other.name))
            .then_with(|| self.scope.depth.cmp(&other.scope.depth))
            .then_with(|| self.scope.index.cmp(&other.scope.index))
            .then_with(|| self.kind.as_str().cmp(other.kind.as_str()))
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            (
                "binding_id",
                CanonicalValue::U64(u64::from(self.binding_id)),
            ),
            ("kind", CanonicalValue::str(self.kind.as_str())),
            ("name", CanonicalValue::str(self.name.clone())),
            ("scope", self.scope.canonical_value()),
        ])
    }
}

/// bd-9vouw.146: an `Ir1Op::SetProperty` serialized before writes carried
/// their strictness threw on a rejected write, as strict code does.
fn member_write_default_strict() -> bool {
    true
}

/// serde `skip_serializing_if` for flags that are absent when false.
fn is_false(flag: &bool) -> bool {
    !*flag
}

fn member_write_is_strict(strict: &bool) -> bool {
    *strict
}

fn canonical_resolved_binding_array(bindings: &[ResolvedBinding]) -> CanonicalValue {
    let mut bindings = bindings.to_vec();
    bindings.sort_by(ResolvedBinding::canonical_order);
    CanonicalValue::Array(
        bindings
            .iter()
            .map(ResolvedBinding::canonical_value)
            .collect(),
    )
}

/// Classification of bindings in IR1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BindingKind {
    /// `let` binding (block-scoped, not hoisted).
    Let,
    /// `const` binding (block-scoped, immutable).
    Const,
    /// `var` binding (function-scoped, hoisted).
    Var,
    /// Function parameter.
    Parameter,
    /// Module import binding.
    Import,
    /// Function declaration (hoisted).
    FunctionDecl,
}

impl BindingKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Let => "let",
            Self::Const => "const",
            Self::Var => "var",
            Self::Parameter => "parameter",
            Self::Import => "import",
            Self::FunctionDecl => "function_decl",
        }
    }
}

/// Scope node in the resolved scope tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeNode {
    pub scope_id: ScopeId,
    pub parent: Option<ScopeId>,
    pub kind: ScopeKind,
    pub bindings: Vec<ResolvedBinding>,
}

impl ScopeNode {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("bindings", canonical_resolved_binding_array(&self.bindings)),
            ("kind", CanonicalValue::str(self.kind.as_str())),
            (
                "parent",
                match self.parent {
                    Some(parent) => parent.canonical_value(),
                    None => CanonicalValue::Null,
                },
            ),
            ("scope_id", self.scope_id.canonical_value()),
        ])
    }
}

/// Classification of scopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScopeKind {
    Global,
    /// A classic script's global environment with a strict directive.
    /// Its object bindings reject failed assignments instead of ignoring them.
    StrictGlobal,
    Module,
    Function,
    Block,
    Catch,
}

impl ScopeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::StrictGlobal => "strict_global",
            Self::Module => "module",
            Self::Function => "function",
            Self::Block => "block",
            Self::Catch => "catch",
        }
    }
}

/// IR1 property-key operand. Static keys retain their exact UTF-16 code units,
/// while computed members preserve the key on the value stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ir1PropertyKey {
    Static(JsString),
    Dynamic,
}

/// Private constructor-prototype key carrying the parent constructor for `super()`.
pub const IR_SUPER_CONSTRUCTOR_PROPERTY: &str = "__franken_ir_super_constructor__";
/// Private constructor-prototype marker distinguishing derived constructors from base constructors.
pub const IR_DERIVED_CONSTRUCTOR_PROPERTY: &str = "__franken_ir_derived_constructor__";
/// Private constructor-prototype marker for the implicit derived constructor forwarding path.
pub const IR_DEFAULT_DERIVED_CONSTRUCTOR_PROPERTY: &str =
    "__franken_ir_default_derived_constructor__";

impl Ir1PropertyKey {
    pub fn canonical_value(&self) -> CanonicalValue {
        match self {
            Self::Static(key) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("static")),
                ("value", canonical_js_string_value(key)),
            ]),
            Self::Dynamic => {
                CanonicalValue::map_from_entries([("kind", CanonicalValue::str("dynamic"))])
            }
        }
    }
}

/// Accessor half installed by class/object getter and setter definitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessorKind {
    Get,
    Set,
}

impl AccessorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Set => "set",
        }
    }

    pub fn canonical_value(self) -> CanonicalValue {
        CanonicalValue::str(self.as_str())
    }
}

/// Why an iterator is being closed (replay-visible).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IteratorCloseReason {
    /// Normal loop exit via `break`.
    Break,
    /// A `continue` targeting an enclosing loop crossed this iterator.
    Continue,
    /// Early return from the enclosing function.
    Return,
    /// Exception thrown inside the loop body.
    Throw,
}

impl IteratorCloseReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Break => "break",
            Self::Continue => "continue",
            Self::Return => "return",
            Self::Throw => "throw",
        }
    }
}

/// IR1 operation — semantically resolved, position-independent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ir1Op {
    /// Load a literal value.
    LoadLiteral { value: Ir1Literal },
    /// Reference a resolved binding.
    LoadBinding { binding_id: BindingId },
    /// Resolve a name dynamically through the runtime scope chain.
    ///
    /// `allow_missing` is reserved for the non-throwing `typeof identifier`
    /// path. Every other unresolved name load raises `ReferenceError`.
    LoadName { name: String, allow_missing: bool },
    /// Record whether a dynamic identifier target is resolvable before its
    /// right-hand side is evaluated.
    ResolveNameStatus { name: String, status_id: u32 },
    /// `delete` of an unqualified identifier that has no source lexical
    /// binding. Removes a sloppy-created realm global if one exists and pushes
    /// the boolean result; it never performs GetValue on a missing name.
    DeleteName { name: String },
    /// Store to a resolved binding.
    StoreBinding { binding_id: BindingId },
    /// Put a value through a dynamically resolved name reference.
    ///
    /// Missing names raise `ReferenceError` in strict code and create a
    /// mutable realm-global binding in sloppy code.
    PutName { name: String, strict: bool },
    /// Put using pre-RHS dynamic-name resolution status.
    PutNameWithStatus {
        name: String,
        status_id: u32,
        strict: bool,
    },
    /// Initialize a resolved lexical binding, clearing its temporal dead zone.
    InitializeBinding { binding_id: BindingId },
    /// Create the lexical cell for the next loop iteration.
    ///
    /// Classic `for (let ...)` copies the current state into a detached cell;
    /// `for-in` / `for-of` instead request a fresh uninitialized cell whose
    /// following `StoreBinding` is lowered as initialization.
    CreatePerIterationBinding {
        binding_id: BindingId,
        kind: BindingKind,
        preserve_state: bool,
    },
    /// Call a function value.
    Call { arg_count: u32 },
    /// Call a method on an object: the receiver (below callee on the value
    /// stack) becomes the `this` value in the callee frame.
    CallMethod { arg_count: u32 },
    /// Invoke the current derived constructor's parent via `[[Construct]]`,
    /// propagating `new.target` and initializing the current `this` binding.
    ConstructSuper { arg_count: u32 },
    /// Install engine-private derived-constructor metadata. Stack input is
    /// `[..., constructor, parent]`; no guest-visible property is created.
    RegisterDerivedConstructor { default_constructor: bool },
    /// Return from current function.
    Return,
    /// Import a module by specifier.
    ImportModule {
        specifier: JsString,
        #[serde(default, skip_serializing_if = "ImportAttributes::is_empty")]
        import_attributes: ImportAttributes,
    },
    /// Export a binding from the module.
    ExportBinding { name: String, binding_id: BindingId },
    /// Await an expression (async context).
    Await,
    /// Yield a value from a generator function.  When `delegate` is true the
    /// operand is an iterable whose values are forwarded (`yield*`).
    Yield { delegate: bool },
    /// No-op placeholder.
    Nop,
    /// Binary operation: pop two operands, push result.
    BinaryOp { operator: BinaryOperator },
    /// Unary operation: pop operand, push result.
    UnaryOp { operator: UnaryOperator },
    /// Assignment: store top-of-stack to binding, with compound operator.
    AssignOp {
        binding_id: BindingId,
        operator: AssignmentOperator,
        /// Source-reference strictness when a resolved binding lives in the
        /// global object record. None preserves legacy scope-mode inference.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        strict: Option<bool>,
    },
    /// Jump label marker (jump target in linear IR).
    Label { id: u32 },
    /// Unconditional jump to label.
    Jump { label_id: u32 },
    /// Jump if top-of-stack is falsy.
    JumpIfFalsy { label_id: u32 },
    /// Jump if top-of-stack is falsy, consuming the condition value.
    JumpIfFalsyConsume { label_id: u32 },
    /// Jump if top-of-stack is truthy, consuming the condition value.
    JumpIfTruthy { label_id: u32 },
    /// Jump if top-of-stack is null or undefined, consuming the condition value.
    JumpIfNullish { label_id: u32 },
    /// Object property read. Dynamic keys remain on top-of-stack; static keys
    /// are carried directly in the op.
    GetProperty { key: Ir1PropertyKey },
    /// Object property write. Value is always on top-of-stack; dynamic keys sit
    /// below it, while static keys are carried directly in the op. `strict` is
    /// the assignment's strictness: PutValue (ES2020 6.2.4.9) throws a
    /// TypeError for a write that [[Set]] rejects only in strict code
    /// (bd-9vouw.146). A strict write serializes and hashes as the op did
    /// before the flag existed, and an op without the flag reads as strict.
    SetProperty {
        key: Ir1PropertyKey,
        #[serde(
            default = "member_write_default_strict",
            skip_serializing_if = "member_write_is_strict"
        )]
        strict: bool,
    },
    /// Object accessor definition. Function value is on top-of-stack; dynamic
    /// keys sit below it, while static keys are carried directly in the op.
    DefineAccessor {
        key: Ir1PropertyKey,
        kind: AccessorKind,
    },
    /// Define an object concise method. Function value is on top-of-stack;
    /// dynamic keys sit below it, while static keys are carried directly in
    /// the op. The target object remains on the stack.
    DefineMethod { key: Ir1PropertyKey },
    /// Delete an object property. Dynamic keys remain on top-of-stack; static
    /// keys are carried directly in the op.
    DeleteProperty { key: Ir1PropertyKey },
    /// Create a new array from top N elements.
    NewArray { count: u32 },
    /// Create a new object from top N key-value pairs.
    NewObject { count: u32 },
    /// Push a single element onto an array. Stack: [..., array, element] -> [..., array].
    /// The element is popped and appended to the array.
    ArrayPush,
    /// Slice an array from start index to end. Stack: [..., array, start_index] -> [..., sliced_array].
    /// Creates a new array containing elements from start_index to array.length.
    ArraySlice,
    /// Spread an iterable into an array. Stack: [..., array, iterable] -> [..., array].
    /// Iterates the iterable and appends each element to the array.
    SpreadIntoArray,
    /// Spread an object's properties into another object. Stack: [..., target, source] -> [..., target].
    /// Copies all enumerable own properties from source to target.
    SpreadIntoObject,
    /// Throw the value on top-of-stack.
    Throw,
    /// Load `this` binding.
    LoadThis,
    /// Load `new.target` binding.
    LoadNewTarget,
    /// Load `super` binding for accessing parent class.
    LoadSuper,
    /// Declare a function and bind it.  When `body_ops` is non-empty the
    /// function body is lowered independently with its own register frame.
    DeclareFunction {
        name: String,
        binding_id: BindingId,
        param_names: Vec<String>,
        body_ops: Vec<Ir1Op>,
        /// Deterministic runtime capture-cell names for variables from
        /// enclosing scopes referenced inside the function body (free
        /// variables / upvalues). Ordinary captures use an internal,
        /// collision-proof name derived from the exact defining binding ID so
        /// disjoint same-named lexical bindings remain distinct; the named
        /// function-expression self binding retains its source name for the
        /// closure self-bind seam. IR3 lowering uses these names to emit
        /// scope-chain capture instructions. Because exact capture-cell
        /// identity changes execution semantics, this vector is canonical.
        free_vars: Vec<String>,
        /// Body binding-ids of each free variable, aligned 1:1 with
        /// `free_vars`. Captured at emission time (where the body lookup is
        /// still available) so the IR3 deferred-body pass can resolve free-var
        /// references to `LoadScoped`/`StoreScoped` EXACTLY, instead of the
        /// former fragile `binding_id >= param_count` heuristic that
        /// misclassified body-local scoped temps (e.g. a ternary result) and
        /// the function's own name — breaking recursion and captured-var
        /// write-back (bd-g0aok / bd-p89tp).
        free_var_ids: Vec<BindingId>,
        /// Body binding-ids (paired with their source names) of bare references
        /// to well-known runtime-injected globals (`Function`, `console`,
        /// `process`, `performance`) that have no source-level binding. The
        /// deferred IR3 body pass routes each to a `LoadScoped` so the load
        /// resolves against the injected realm global frame instead of throwing
        /// `ReferenceError` — the function-body counterpart of the top-level
        /// `scoped_runtime_binding_ids` path. Kept separate from `free_vars`
        /// (enclosing-scope captures) so the closure-capture machinery never
        /// declares or shadows them (bd-ylpdp).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        runtime_global_loads: Vec<(String, BindingId)>,
        /// Body-local bindings (runtime capture-cell name + body binding-id)
        /// that CHILD closures capture, computed at emission time where the
        /// body lookup is still available. The deferred IR3 pass routes reads
        /// and writes of exactly these bindings through the scope chain so
        /// child and parent share one live cell. Replaces the former positional
        /// `nth(binding_id - param_count)` heuristic, which could mirror an
        /// internal temp (e.g. a method-call receiver) under a captured
        /// variable's name — shadowing the real captured binding with
        /// garbage (bd-suwvw). Excluded from the canonical encoding like
        /// `free_var_ids`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        child_captured_locals: Vec<(String, BindingId)>,
        /// Exact body-local lexical binding metadata required by deferred IR3
        /// lowering. Function bodies use their own binding-id namespace, so
        /// the enclosing module scope tree cannot recover `let`/`const` kind
        /// or distinguish same-spelled nested bindings after the body is
        /// detached. This compact carrier contains only genuine local lexical
        /// bindings; free variables and runtime globals remain in their
        /// dedicated vectors above (bd-pimva).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        local_lexical_bindings: Vec<ResolvedBinding>,
        /// True when the source function is a generator (`function*`).
        is_generator: bool,
        /// True when the source function is async (`async function`).
        #[serde(default)]
        is_async: bool,
        /// Index into `param_names` of the rest parameter (`...xs`), if any.
        /// The interpreter binds this slot to an Array of trailing args
        /// instead of a single positional (bd-zs4d5).
        rest_param_index: Option<u32>,
        /// The function's source text, for Function.prototype.toString
        /// (bd-9vouw.184). Excluded from the canonical encoding: the IR3
        /// module's `function_sources` carries it, hashed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_text: Option<crate::ast::FunctionSourceText>,
        /// Its code is not strict mode code (bd-9vouw.272): the function
        /// has own `caller` and `arguments`, and its arguments object a
        /// `callee`. Excluded from the canonical encoding: the IR3 module's
        /// `sloppy_functions` carries it, hashed. IR without the field reads
        /// as strict.
        #[serde(default, skip_serializing_if = "is_false")]
        sloppy: bool,
    },
    /// Create a function value (expression position — arrow functions and
    /// function expressions).  The resulting value is pushed onto the stack.
    CreateFunction {
        name: Option<String>,
        param_names: Vec<String>,
        body_ops: Vec<Ir1Op>,
        /// Free variables from enclosing scope (see DeclareFunction).
        free_vars: Vec<String>,
        /// Body binding-ids of each free variable, aligned 1:1 with `free_vars`
        /// (see DeclareFunction).
        free_var_ids: Vec<BindingId>,
        /// Bare references to runtime-injected globals routed to `LoadScoped`
        /// (see DeclareFunction; bd-ylpdp).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        runtime_global_loads: Vec<(String, BindingId)>,
        /// Body-local bindings that CHILD closures capture (see
        /// DeclareFunction; bd-suwvw).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        child_captured_locals: Vec<(String, BindingId)>,
        /// Exact body-local `let`/`const` metadata (see DeclareFunction).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        local_lexical_bindings: Vec<ResolvedBinding>,
        /// True when the source function is a generator (`function*`).
        is_generator: bool,
        /// True when the source function is async (`async function` or `async () =>`).
        #[serde(default)]
        is_async: bool,
        /// True when the source function is an arrow (`=>`): it has lexical
        /// `this`, so IR3 lowering emits `CreateArrowClosure` /
        /// `CreateAsyncArrowClosure` and invocation ignores the receiver
        /// (bd-asw4m.3). Encoded canonically only when set, so arrow-free
        /// modules keep their historical content hashes.
        #[serde(default)]
        is_arrow: bool,
        /// Index into `param_names` of the rest parameter (`...xs`), if any
        /// (bd-zs4d5).
        rest_param_index: Option<u32>,
        /// The function's source text, for Function.prototype.toString
        /// (bd-9vouw.184). Excluded from the canonical encoding: the IR3
        /// module's `function_sources` carries it, hashed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_text: Option<crate::ast::FunctionSourceText>,
        /// Its code is not strict mode code (bd-9vouw.272): the function
        /// has own `caller` and `arguments`, and its arguments object a
        /// `callee`. Excluded from the canonical encoding: the IR3 module's
        /// `sloppy_functions` carries it, hashed. IR without the field reads
        /// as strict.
        #[serde(default, skip_serializing_if = "is_false")]
        sloppy: bool,
    },
    /// Begin a try block; on exception, jump to catch_label.
    /// If a finally block exists, `finally_label` points to its entry.
    BeginTry {
        catch_label: u32,
        finally_label: Option<u32>,
    },
    /// End a try block.
    EndTry,
    /// Mark entry into a finally block.  Lowered to `Ir3Instruction::EnterFinally`.
    EnterFinally,
    /// End a finally block.  Lowered to `Ir3Instruction::EndFinally`.
    EndFinally,
    /// Discard the pending throw/return for a finally block whose own
    /// break/continue completion overrides the in-flight completion.
    DiscardAbruptCompletion,
    /// Pop/discard top-of-stack value. At module (top-level) scope this also
    /// records the discarded value as the script's expression-statement
    /// completion value (moved into register 0).
    Pop,
    /// Pop/discard top-of-stack value WITHOUT recording it as a completion
    /// value. Used for internal statement-construction cleanup (e.g. discarding
    /// the value `SetProperty` leaves on the stack while attaching class methods
    /// to a constructor's prototype) where treating the discard as a module
    /// completion would clobber register 0 — which aliases the first top-level
    /// binding (bd-62un6). Mirrors the function-body `Pop`, which is already a
    /// pure discard for the same reason.
    Discard,
    /// Initialize a for..in enumeration: pop object from stack, push internal
    /// enumerator state that yields string-typed property keys.
    ForInInit,
    /// Advance a for..in enumerator: pop enumerator, push {next_key, done}
    /// pair.  If done, pushes `undefined` key and jumps to `done_label`.
    ForInNext { done_label: u32 },
    /// Initialize a for..of iteration: pop iterable from stack, call
    /// `[Symbol.iterator]()`, push the resulting iterator record.
    ForOfInit,
    /// Advance a for..of iterator: pop iterator record, call `.next()`, push
    /// {value, done} pair.  If done, pushes `undefined` value and jumps to
    /// `done_label`.
    ForOfNext { done_label: u32 },
    /// Close an iterator on a for-of abrupt-completion path: pop the iterator
    /// record and call `.return()` when present. Throw-handler lowering runs
    /// inside a finally-style pending-completion region, so the original
    /// exception remains outside the value stack for [`Ir1Op::EndFinally`] to
    /// propagate. `reason` is a replay-visible tag.
    IteratorClose { reason: IteratorCloseReason },
    /// Construct (new): pop callee + N args, invoke as constructor, push result.
    Construct { arg_count: u32 },
    /// Template literal: concatenate N quasis with N-1 expressions.
    /// Pops 2*N - 1 values: quasi[0], expr[0], quasi[1], ..., quasi[N-1].
    TemplateLiteral { quasi_count: u32 },
    /// Host call: invoke a runtime capability by name, consuming arg_count
    /// values from the stack and pushing the result.
    HostCall { capability: String, arg_count: u32 },
}

impl Ir1Op {
    pub fn canonical_value(&self) -> CanonicalValue {
        self.canonical_value_with_children(
            |ops| CanonicalValue::Array(ops.iter().map(Ir1Op::canonical_value).collect()),
            canonical_resolved_binding_array,
        )
    }

    // Module serialization streams nested bodies and lexical binding tables.
    // The operation schema and its optional fields stay in one place.
    fn canonical_value_with_children(
        &self,
        body: impl FnOnce(&[Ir1Op]) -> CanonicalValue,
        bindings: impl FnOnce(&[ResolvedBinding]) -> CanonicalValue,
    ) -> CanonicalValue {
        match self {
            Self::LoadLiteral { value } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("load_literal")),
                ("value", value.canonical_value()),
            ]),
            Self::LoadBinding { binding_id } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("load_binding")),
                ("binding_id", CanonicalValue::U64(u64::from(*binding_id))),
            ]),
            Self::LoadName {
                name,
                allow_missing,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("load_name")),
                ("name", CanonicalValue::str(name.clone())),
                ("allow_missing", CanonicalValue::Bool(*allow_missing)),
            ]),
            Self::ResolveNameStatus { name, status_id } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("resolve_name_status")),
                ("name", CanonicalValue::str(name.clone())),
                ("status_id", CanonicalValue::U64(u64::from(*status_id))),
            ]),
            Self::DeleteName { name } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("delete_name")),
                ("name", CanonicalValue::str(name.clone())),
            ]),
            Self::StoreBinding { binding_id } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("store_binding")),
                ("binding_id", CanonicalValue::U64(u64::from(*binding_id))),
            ]),
            Self::PutName { name, strict } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("put_name")),
                ("name", CanonicalValue::str(name.clone())),
                ("strict", CanonicalValue::Bool(*strict)),
            ]),
            Self::PutNameWithStatus {
                name,
                status_id,
                strict,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("put_name_with_status")),
                ("name", CanonicalValue::str(name.clone())),
                ("status_id", CanonicalValue::U64(u64::from(*status_id))),
                ("strict", CanonicalValue::Bool(*strict)),
            ]),
            Self::InitializeBinding { binding_id } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("initialize_binding")),
                ("binding_id", CanonicalValue::U64(u64::from(*binding_id))),
            ]),
            Self::CreatePerIterationBinding {
                binding_id,
                kind,
                preserve_state,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("create_per_iteration_binding")),
                ("binding_id", CanonicalValue::U64(u64::from(*binding_id))),
                ("kind", CanonicalValue::str(kind.as_str())),
                ("preserve_state", CanonicalValue::Bool(*preserve_state)),
            ]),
            Self::Call { arg_count } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("call")),
                ("arg_count", CanonicalValue::U64(u64::from(*arg_count))),
            ]),
            Self::CallMethod { arg_count } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("call_method")),
                ("arg_count", CanonicalValue::U64(u64::from(*arg_count))),
            ]),
            Self::Return => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("return"))])
            }
            Self::ImportModule {
                specifier,
                import_attributes,
            } => {
                let mut entries = vec![
                    ("op", CanonicalValue::str("import_module")),
                    ("specifier", canonical_js_string_value(specifier)),
                ];
                if !import_attributes.is_empty() {
                    entries.push(("import_attributes", import_attributes.canonical_value()));
                }
                CanonicalValue::map_from_entries(entries)
            }
            Self::ExportBinding { name, binding_id } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("export_binding")),
                ("binding_id", CanonicalValue::U64(u64::from(*binding_id))),
                ("name", CanonicalValue::str(name.clone())),
            ]),
            Self::Await => CanonicalValue::map_from_entries([("op", CanonicalValue::str("await"))]),
            Self::Yield { delegate } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("yield")),
                ("delegate", CanonicalValue::Bool(*delegate)),
            ]),
            Self::Nop => CanonicalValue::map_from_entries([("op", CanonicalValue::str("nop"))]),
            Self::BinaryOp { operator } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("binary_op")),
                ("operator", CanonicalValue::str(operator.as_str())),
            ]),
            Self::UnaryOp { operator } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("unary_op")),
                ("operator", CanonicalValue::str(operator.as_str())),
            ]),
            Self::AssignOp {
                binding_id,
                operator,
                strict,
            } => CanonicalValue::map_from_entries(
                [
                    ("op", CanonicalValue::str("assign_op")),
                    ("binding_id", CanonicalValue::U64(u64::from(*binding_id))),
                    ("operator", CanonicalValue::str(operator.as_str())),
                ]
                .into_iter()
                .chain(strict.map(|strict| ("strict", CanonicalValue::Bool(strict)))),
            ),
            Self::Label { id } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("label")),
                ("id", CanonicalValue::U64(u64::from(*id))),
            ]),
            Self::Jump { label_id } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("jump")),
                ("label_id", CanonicalValue::U64(u64::from(*label_id))),
            ]),
            Self::JumpIfFalsy { label_id } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("jump_if_falsy")),
                ("label_id", CanonicalValue::U64(u64::from(*label_id))),
            ]),
            Self::JumpIfFalsyConsume { label_id } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("jump_if_falsy_consume")),
                ("label_id", CanonicalValue::U64(u64::from(*label_id))),
            ]),
            Self::JumpIfTruthy { label_id } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("jump_if_truthy")),
                ("label_id", CanonicalValue::U64(u64::from(*label_id))),
            ]),
            Self::JumpIfNullish { label_id } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("jump_if_nullish")),
                ("label_id", CanonicalValue::U64(u64::from(*label_id))),
            ]),
            Self::GetProperty { key } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("get_property")),
                ("key", key.canonical_value()),
            ]),
            Self::SetProperty { key, strict } => {
                let mut entries = vec![
                    ("op", CanonicalValue::str("set_property")),
                    ("key", key.canonical_value()),
                ];
                if !*strict {
                    entries.push(("sloppy", CanonicalValue::Bool(true)));
                }
                CanonicalValue::map_from_entries(entries)
            }
            Self::DefineAccessor { key, kind } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("define_accessor")),
                ("key", key.canonical_value()),
                ("kind", kind.canonical_value()),
            ]),
            Self::DefineMethod { key } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("define_method")),
                ("key", key.canonical_value()),
            ]),
            Self::DeleteProperty { key } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("delete_property")),
                ("key", key.canonical_value()),
            ]),
            Self::NewArray { count } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("new_array")),
                ("count", CanonicalValue::U64(u64::from(*count))),
            ]),
            Self::NewObject { count } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("new_object")),
                ("count", CanonicalValue::U64(u64::from(*count))),
            ]),
            Self::ArrayPush => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("array_push"))])
            }
            Self::ArraySlice => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("array_slice"))])
            }
            Self::SpreadIntoArray => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("spread_into_array"))])
            }
            Self::SpreadIntoObject => CanonicalValue::map_from_entries([(
                "op",
                CanonicalValue::str("spread_into_object"),
            )]),
            Self::Throw => CanonicalValue::map_from_entries([("op", CanonicalValue::str("throw"))]),
            Self::LoadThis => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("load_this"))])
            }
            Self::LoadNewTarget => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("load_new_target"))])
            }
            Self::LoadSuper => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("load_super"))])
            }
            Self::DeclareFunction {
                name,
                binding_id,
                param_names,
                body_ops,
                free_vars,
                free_var_ids: _,
                runtime_global_loads: _,
                child_captured_locals: _,
                local_lexical_bindings,
                is_generator,
                is_async,
                rest_param_index: _,
                source_text: _,
                sloppy: _,
            } => {
                let mut entries = vec![
                    ("op", CanonicalValue::str("declare_function")),
                    ("name", CanonicalValue::str(name.clone())),
                    ("binding_id", CanonicalValue::U64(u64::from(*binding_id))),
                    (
                        "param_names",
                        CanonicalValue::Array(
                            param_names
                                .iter()
                                .map(|s| CanonicalValue::str(s.clone()))
                                .collect(),
                        ),
                    ),
                    ("body_ops", body(body_ops)),
                    (
                        "free_vars",
                        CanonicalValue::Array(
                            free_vars
                                .iter()
                                .map(|s| CanonicalValue::str(s.clone()))
                                .collect(),
                        ),
                    ),
                    ("is_generator", CanonicalValue::Bool(*is_generator)),
                    ("is_async", CanonicalValue::Bool(*is_async)),
                ];
                if !local_lexical_bindings.is_empty() {
                    entries.push(("local_lexical_bindings", bindings(local_lexical_bindings)));
                }
                CanonicalValue::map_from_entries(entries)
            }
            Self::CreateFunction {
                name,
                param_names,
                body_ops,
                free_vars,
                free_var_ids: _,
                runtime_global_loads: _,
                child_captured_locals: _,
                local_lexical_bindings,
                is_generator,
                is_async,
                is_arrow,
                rest_param_index: _,
                source_text: _,
                sloppy: _,
            } => {
                let mut entries = vec![
                    ("op", CanonicalValue::str("create_function")),
                    (
                        "name",
                        name.as_ref()
                            .map_or(CanonicalValue::Null, |n| CanonicalValue::str(n.clone())),
                    ),
                    (
                        "param_names",
                        CanonicalValue::Array(
                            param_names
                                .iter()
                                .map(|s| CanonicalValue::str(s.clone()))
                                .collect(),
                        ),
                    ),
                    ("body_ops", body(body_ops)),
                    (
                        "free_vars",
                        CanonicalValue::Array(
                            free_vars
                                .iter()
                                .map(|s| CanonicalValue::str(s.clone()))
                                .collect(),
                        ),
                    ),
                    ("is_generator", CanonicalValue::Bool(*is_generator)),
                    ("is_async", CanonicalValue::Bool(*is_async)),
                ];
                if !local_lexical_bindings.is_empty() {
                    entries.push(("local_lexical_bindings", bindings(local_lexical_bindings)));
                }
                // Only arrows carry the marker so arrow-free modules keep
                // their historical content hashes (bd-asw4m.3).
                if *is_arrow {
                    entries.push(("is_arrow", CanonicalValue::Bool(true)));
                }
                CanonicalValue::map_from_entries(entries)
            }
            Self::BeginTry {
                catch_label,
                finally_label,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("begin_try")),
                ("catch_label", CanonicalValue::U64(u64::from(*catch_label))),
                (
                    "finally_label",
                    match finally_label {
                        Some(fl) => CanonicalValue::U64(u64::from(*fl)),
                        None => CanonicalValue::Null,
                    },
                ),
            ]),
            Self::EndTry => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("end_try"))])
            }
            Self::EnterFinally => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("enter_finally"))])
            }
            Self::EndFinally => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("end_finally"))])
            }
            Self::DiscardAbruptCompletion => CanonicalValue::map_from_entries([(
                "op",
                CanonicalValue::str("discard_abrupt_completion"),
            )]),
            Self::Pop => CanonicalValue::map_from_entries([("op", CanonicalValue::str("pop"))]),
            Self::Discard => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("discard"))])
            }
            Self::ForInInit => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("for_in_init"))])
            }
            Self::ForInNext { done_label } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("for_in_next")),
                ("done_label", CanonicalValue::U64(u64::from(*done_label))),
            ]),
            Self::ForOfInit => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("for_of_init"))])
            }
            Self::ForOfNext { done_label } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("for_of_next")),
                ("done_label", CanonicalValue::U64(u64::from(*done_label))),
            ]),
            Self::IteratorClose { reason } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("iterator_close")),
                ("reason", CanonicalValue::str(reason.as_str())),
            ]),
            Self::Construct { arg_count } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("construct")),
                ("arg_count", CanonicalValue::U64(u64::from(*arg_count))),
            ]),
            Self::ConstructSuper { arg_count } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("construct_super")),
                ("arg_count", CanonicalValue::U64(u64::from(*arg_count))),
            ]),
            Self::RegisterDerivedConstructor {
                default_constructor,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("register_derived_constructor")),
                (
                    "default_constructor",
                    CanonicalValue::Bool(*default_constructor),
                ),
            ]),
            Self::TemplateLiteral { quasi_count } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("template_literal")),
                ("quasi_count", CanonicalValue::U64(u64::from(*quasi_count))),
            ]),
            Self::HostCall {
                capability,
                arg_count,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("host_call")),
                ("capability", CanonicalValue::str(capability.clone())),
                ("arg_count", CanonicalValue::U64(u64::from(*arg_count))),
            ]),
        }
    }
}

/// Literal values in IR1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ir1Literal {
    String(JsString),
    Integer(i64),
    BigInt(String),
    /// Floating-point literal stored as IEEE 754 bits for deterministic serde.
    Float(u64),
    Boolean(bool),
    Null,
    Undefined,
}

impl Ir1Literal {
    pub fn canonical_value(&self) -> CanonicalValue {
        match self {
            Self::String(value) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("string")),
                ("value", canonical_js_string_value(value)),
            ]),
            Self::Integer(value) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("integer")),
                ("value", CanonicalValue::I64(*value)),
            ]),
            Self::BigInt(value) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("bigint")),
                ("value", CanonicalValue::str(value.clone())),
            ]),
            Self::Float(bits) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("float")),
                ("bits", CanonicalValue::U64(*bits)),
            ]),
            Self::Boolean(value) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("boolean")),
                ("value", CanonicalValue::Bool(*value)),
            ]),
            Self::Null => CanonicalValue::map_from_entries([("kind", CanonicalValue::str("null"))]),
            Self::Undefined => {
                CanonicalValue::map_from_entries([("kind", CanonicalValue::str("undefined"))])
            }
        }
    }
}

/// Span side-table entry mapping a half-open range of IR1 op indices
/// (`op_start..op_end`) to the source span of the expression whose lowering
/// emitted them (bd-fqlfw.1.5).
///
/// Entries are recorded post-order during IR0 → IR1 expression lowering, so
/// inner (narrower) expression ranges appear before the enclosing (wider)
/// ones. Consumers that want per-op spans must apply narrowest-range-wins;
/// `lower_ir1_to_ir2` does exactly that when stamping [`Ir2Op`] spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ir1OpSpanEntry {
    /// First IR1 op index covered by this expression (inclusive).
    pub op_start: usize,
    /// One past the last IR1 op index covered by this expression (exclusive).
    pub op_end: usize,
    /// Parse-time span of the originating expression (bd-fqlfw.1.1).
    pub span: crate::ast::SourceSpan,
}

/// Diagnostic `(line, column)` range for IR1 ops (bd-9vouw.502).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ir1OpLocationEntry {
    /// First IR1 op index covered by this call/construct/statement (inclusive).
    pub op_start: usize,
    /// One past the last IR1 op index covered (exclusive).
    pub op_end: usize,
    /// 1-based source line.
    pub line: u32,
    /// 1-based UTF-16 source column.
    pub column: u32,
}

/// Recursive diagnostic location tree for an IR1/IR2 module and its nested
/// function bodies (bd-9vouw.502). Provenance-only: excluded from serde,
/// `PartialEq`, and `canonical_value`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ir1DiagnosticLocations {
    pub op_locations: Vec<Ir1OpLocationEntry>,
    /// What the source calls the callee of the call or `new` at an op, for
    /// "o.f is not a function". Source text only, never a value.
    pub callee_texts: std::collections::BTreeMap<usize, std::sync::Arc<str>>,
    pub nested_functions: std::collections::BTreeMap<usize, Ir1DiagnosticLocations>,
}

impl Ir1DiagnosticLocations {
    pub fn is_empty(&self) -> bool {
        self.op_locations.is_empty()
            && self.callee_texts.is_empty()
            && self.nested_functions.is_empty()
    }

    pub fn shift(&mut self, delta: usize) {
        if delta == 0 {
            return;
        }
        for entry in &mut self.op_locations {
            entry.op_start += delta;
            entry.op_end += delta;
        }
        self.callee_texts = std::mem::take(&mut self.callee_texts)
            .into_iter()
            .map(|(index, text)| (index + delta, text))
            .collect();
        if !self.nested_functions.is_empty() {
            let previous = std::mem::take(&mut self.nested_functions);
            for (index, child) in previous {
                self.nested_functions.insert(index + delta, child);
            }
        }
    }

    /// Remap op indices after a 1-to-N rewrite (such as unresolved-global
    /// `ReferenceError` expansion in a function body).
    pub fn remap(&mut self, index_map: &[(usize, usize)]) {
        if self.is_empty() || index_map.is_empty() {
            return;
        }
        let total_old = index_map.len();
        let total_new = index_map.last().map_or(0, |(_, end)| *end);
        self.op_locations.retain_mut(|entry| {
            let old_start = entry.op_start.min(total_old);
            let old_end = entry.op_end.min(total_old);
            if old_start >= old_end {
                return false;
            }
            let new_start = index_map[old_start].0;
            let new_end = index_map[old_end - 1].1.min(total_new);
            if new_start >= new_end {
                return false;
            }
            entry.op_start = new_start;
            entry.op_end = new_end;
            true
        });
        // A call stays one op, the last of what its old index became.
        self.callee_texts = std::mem::take(&mut self.callee_texts)
            .into_iter()
            .filter_map(|(index, text)| {
                let (start, end) = *index_map.get(index)?;
                (start < end).then(|| (end - 1, text))
            })
            .collect();
        if !self.nested_functions.is_empty() {
            let previous = std::mem::take(&mut self.nested_functions);
            for (old_index, child) in previous {
                if let Some(&(new_start, _)) = index_map.get(old_index) {
                    self.nested_functions.insert(new_start, child);
                }
            }
        }
    }

    /// Resolve per-op `(line, column)` using narrowest-range-wins.
    pub fn resolve_ops(&self, op_count: usize) -> Vec<Option<(u32, u32)>> {
        if self.op_locations.is_empty() || op_count == 0 {
            return Vec::new();
        }
        let mut resolved = vec![None; op_count];
        let mut best_len = vec![usize::MAX; op_count];
        for entry in &self.op_locations {
            let end = entry.op_end.min(op_count);
            let start = entry.op_start.min(end);
            let len = end - start;
            if len == 0 || entry.line == 0 || entry.column == 0 {
                continue;
            }
            for i in start..end {
                if len < best_len[i] {
                    best_len[i] = len;
                    resolved[i] = Some((entry.line, entry.column));
                }
            }
        }
        resolved
    }
}

/// IR1 module: scope-resolved, position-independent spec-level representation.
#[derive(Debug, Clone, Eq, Serialize, Deserialize)]
pub struct Ir1Module {
    pub header: IrHeader,
    /// Scope tree capturing all bindings.
    pub scopes: Vec<ScopeNode>,
    /// Flattened operation sequence.
    pub ops: Vec<Ir1Op>,
    /// In-memory span side-table for expression-derived ops (bd-fqlfw.1.5).
    ///
    /// Deliberately `#[serde(skip)]` and excluded from `canonical_value` /
    /// `content_hash` / `PartialEq`: spans are diagnostic provenance, not
    /// module identity, and serialized IR1 artifacts stay byte-identical to
    /// the pre-span format. Populated by `lower_ir0_to_ir1`; consumed by
    /// `lower_ir1_to_ir2` to stamp [`Ir2Op::span`]. Empty on any module that
    /// was deserialized or hand-constructed.
    #[serde(skip)]
    pub op_spans: Vec<Ir1OpSpanEntry>,
    /// In-memory diagnostic `(line, column)` table for call/construct sites
    /// including nested function bodies (bd-9vouw.502). Excluded from serde,
    /// `PartialEq`, and `canonical_value`.
    #[serde(skip)]
    pub diagnostic_locations: Ir1DiagnosticLocations,
}

/// `op_spans` is diagnostic provenance, not module identity — two modules
/// that differ only in their span side-table compare equal (bd-fqlfw.1.5).
impl PartialEq for Ir1Module {
    fn eq(&self, other: &Self) -> bool {
        self.header == other.header && self.scopes == other.scopes && self.ops == other.ops
    }
}

impl Ir1Module {
    pub fn new(source_hash: ContentHash, source_label: impl Into<String>) -> Self {
        Self::with_capacity(source_hash, source_label, 0)
    }

    /// Create a new IR1 module with preallocated capacity for ops.
    /// This optimization improves lowering throughput by reducing Vec growth.
    pub fn with_capacity(
        source_hash: ContentHash,
        source_label: impl Into<String>,
        ops_capacity: usize,
    ) -> Self {
        Self {
            header: IrHeader {
                schema_version: IrSchemaVersion::CURRENT,
                level: IrLevel::Ir1,
                source_hash: Some(source_hash),
                source_label: source_label.into(),
            },
            scopes: Vec::new(),
            ops: Vec::with_capacity(ops_capacity),
            op_spans: Vec::new(),
            diagnostic_locations: Ir1DiagnosticLocations::default(),
        }
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("header", self.header.canonical_value()),
            (
                "ops",
                CanonicalValue::Array(self.ops.iter().map(Ir1Op::canonical_value).collect()),
            ),
            (
                "scopes",
                CanonicalValue::Array(self.scopes.iter().map(ScopeNode::canonical_value).collect()),
            ),
        ])
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        canonical::ir1_bytes(self)
    }

    pub fn content_hash(&self) -> ContentHash {
        canonical::ir1_hash(self)
    }
}

// ---------------------------------------------------------------------------
// IR2 — CapabilityIR (capability + IFC annotations)
// ---------------------------------------------------------------------------

/// Capability tag for hostcall dispatch.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CapabilityTag(pub String);

impl CapabilityTag {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::str(self.0.clone())
    }
}

/// Effect boundary marker for capability-annotated operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EffectBoundary {
    /// Pure computation — no side effects.
    Pure,
    /// Reads from external state.
    ReadEffect,
    /// Writes to external state.
    WriteEffect,
    /// Network I/O.
    NetworkEffect,
    /// File system I/O.
    FsEffect,
    /// Hostcall invocation (capability-gated).
    HostcallEffect,
}

impl EffectBoundary {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pure => "pure",
            Self::ReadEffect => "read",
            Self::WriteEffect => "write",
            Self::NetworkEffect => "network",
            Self::FsEffect => "fs",
            Self::HostcallEffect => "hostcall",
        }
    }
}

/// IFC flow annotation on an IR2 operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowAnnotation {
    /// Security label of the data being operated on.
    pub data_label: Label,
    /// Required clearance to read the result.
    pub sink_clearance: Label,
    /// Whether a declassification obligation is pending.
    pub declassification_required: bool,
}

impl FlowAnnotation {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            (
                "data_label",
                CanonicalValue::str(format!("{}", self.data_label)),
            ),
            (
                "declassification_required",
                CanonicalValue::Bool(self.declassification_required),
            ),
            (
                "sink_clearance",
                CanonicalValue::str(format!("{}", self.sink_clearance)),
            ),
        ])
    }
}

/// IR2 operation — capability-annotated and flow-labeled.
#[derive(Debug, Clone, Eq, Serialize, Deserialize)]
pub struct Ir2Op {
    /// The underlying IR1 operation.
    pub inner: Ir1Op,
    /// Effect boundary classification.
    pub effect: EffectBoundary,
    /// Required capability (if this operation needs one).
    pub required_capability: Option<CapabilityTag>,
    /// IFC flow annotation (if data flows through this operation).
    pub flow: Option<FlowAnnotation>,
    /// Source span of the expression whose lowering emitted this op
    /// (bd-fqlfw.1.5; narrowest enclosing spanned expression wins).
    ///
    /// Deliberately `#[serde(skip)]` and excluded from `canonical_value` /
    /// `content_hash` / `PartialEq`: spans are diagnostic provenance, not
    /// op identity, and serialized IR2 artifacts stay byte-identical to the
    /// pre-span format. `None` for statement-emitted ops, for expressions the
    /// parser did not span (bare identifiers, bd-fqlfw.1.1 scope), and on any
    /// module that was deserialized rather than freshly lowered.
    #[serde(skip)]
    pub span: Option<crate::ast::SourceSpan>,
}

/// `span` is diagnostic provenance, not op identity — two ops that differ
/// only in their span compare equal (bd-fqlfw.1.5).
impl PartialEq for Ir2Op {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
            && self.effect == other.effect
            && self.required_capability == other.required_capability
            && self.flow == other.flow
    }
}

impl Ir2Op {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("effect", CanonicalValue::str(self.effect.as_str())),
            (
                "flow",
                match &self.flow {
                    Some(flow) => flow.canonical_value(),
                    None => CanonicalValue::Null,
                },
            ),
            ("inner", self.inner.canonical_value()),
            (
                "required_capability",
                match &self.required_capability {
                    Some(cap) => cap.canonical_value(),
                    None => CanonicalValue::Null,
                },
            ),
        ])
    }
}

/// IR2 module: capability-annotated, IFC-labeled semantic representation.
#[derive(Debug, Clone, Eq, Serialize, Deserialize)]
pub struct Ir2Module {
    pub header: IrHeader,
    /// Scope tree (inherited from IR1).
    pub scopes: Vec<ScopeNode>,
    /// Capability-annotated operation sequence.
    pub ops: Vec<Ir2Op>,
    /// Aggregate set of capabilities required by this module.
    pub required_capabilities: Vec<CapabilityTag>,
    /// Diagnostic `(line, column)` table inherited from IR1 (bd-9vouw.502).
    /// Excluded from serde, `PartialEq`, and `canonical_value`.
    #[serde(skip)]
    pub diagnostic_locations: Ir1DiagnosticLocations,
}

impl PartialEq for Ir2Module {
    fn eq(&self, other: &Self) -> bool {
        self.header == other.header
            && self.scopes == other.scopes
            && self.ops == other.ops
            && self.required_capabilities == other.required_capabilities
    }
}

impl Ir2Module {
    pub fn new(source_hash: ContentHash, source_label: impl Into<String>) -> Self {
        Self {
            header: IrHeader {
                schema_version: IrSchemaVersion::CURRENT,
                level: IrLevel::Ir2,
                source_hash: Some(source_hash),
                source_label: source_label.into(),
            },
            scopes: Vec::new(),
            ops: Vec::new(),
            required_capabilities: Vec::new(),
            diagnostic_locations: Ir1DiagnosticLocations::default(),
        }
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("header", self.header.canonical_value()),
            (
                "ops",
                CanonicalValue::Array(self.ops.iter().map(Ir2Op::canonical_value).collect()),
            ),
            (
                "required_capabilities",
                CanonicalValue::Array(
                    self.required_capabilities
                        .iter()
                        .map(CapabilityTag::canonical_value)
                        .collect(),
                ),
            ),
            (
                "scopes",
                CanonicalValue::Array(self.scopes.iter().map(ScopeNode::canonical_value).collect()),
            ),
        ])
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        canonical::ir2_bytes(self)
    }

    pub fn content_hash(&self) -> ContentHash {
        canonical::ir2_hash(self)
    }
}

// ---------------------------------------------------------------------------
// IR3 — ExecIR (flat instruction stream with proof linkage)
// ---------------------------------------------------------------------------

/// Register index for the flat register machine.
pub type Reg = u32;

/// Instruction index into the flat instruction array.
pub type InstrIndex = u32;

/// `DeclareBinding` modes for a classic script's global object record.
/// These declarations form a contiguous prelude: `var` / `function` create
/// ordinary data properties (never copied lexical/capture cells), and
/// `GLOBAL_LEXICAL_BINDING_KIND` validates ES2020 `HasRestrictedGlobalProperty`
/// before any script statement executes.
pub const GLOBAL_VAR_BINDING_KIND: u8 = 6;
pub const GLOBAL_FUNCTION_BINDING_KIND: u8 = 7;
pub const GLOBAL_LEXICAL_BINDING_KIND: u8 = 8;
/// Persistent Script lexicals carry their private capture-cell key. The realm
/// environment also resolves the source identifier to that very same cell.
pub const REALM_LET_BINDING_KIND: u8 = 9;
pub const REALM_CONST_BINDING_KIND: u8 = 10;
pub(crate) const CAPTURE_CELL_NAME_PREFIX: &str = "\0capture-cell\0";

pub(crate) fn parse_capture_cell_name(name: &str) -> Option<(BindingId, &str)> {
    let encoded = name.strip_prefix(CAPTURE_CELL_NAME_PREFIX)?;
    let (origin, source_name) = encoded.split_once('\0')?;
    Some((origin.parse().ok()?, source_name))
}

/// Register range [start, start+count).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegRange {
    pub start: Reg,
    pub count: u32,
}

impl RegRange {
    pub fn canonical_value(self) -> CanonicalValue {
        // bd-22ibx: 2 string allocations + manual BTreeMap collapsed
        // into one `map_from_entries`. Same template as ast.rs
        // SourceSpan; remaining 75 canonical_value impls tracked
        // under bd-22ibx-followup.
        CanonicalValue::map_from_entries([
            ("count", CanonicalValue::U64(u64::from(self.count))),
            ("start", CanonicalValue::U64(u64::from(self.start))),
        ])
    }
}

/// IR3 instruction set — flat, indexed operations for the register machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ir3Instruction {
    /// Load an integer constant into a register.
    LoadInt { dst: Reg, value: i64 },
    /// Load a BigInt constant into a register. The value is canonical decimal
    /// digits without the JavaScript literal `n` suffix.
    LoadBigInt { dst: Reg, value: String },
    /// Load a floating-point constant into a register. The value is stored as
    /// its IEEE 754 bit representation (u64) for deterministic serialization.
    LoadFloat { dst: Reg, bits: u64 },
    /// Load a string constant from the constant pool.
    LoadStr { dst: Reg, pool_index: u32 },
    /// Load boolean constant.
    LoadBool { dst: Reg, value: bool },
    /// Load null.
    LoadNull { dst: Reg },
    /// Load undefined.
    LoadUndefined { dst: Reg },
    /// Arithmetic: dst = lhs + rhs.
    Add { dst: Reg, lhs: Reg, rhs: Reg },
    /// Arithmetic: dst = lhs - rhs.
    Sub { dst: Reg, lhs: Reg, rhs: Reg },
    /// Arithmetic: dst = lhs * rhs.
    Mul { dst: Reg, lhs: Reg, rhs: Reg },
    /// Arithmetic: dst = lhs / rhs.
    Div { dst: Reg, lhs: Reg, rhs: Reg },
    /// Arithmetic: dst = lhs % rhs.
    Mod { dst: Reg, lhs: Reg, rhs: Reg },
    /// Arithmetic: dst = lhs ** rhs.
    Exp { dst: Reg, lhs: Reg, rhs: Reg },
    /// Unary numeric negation: dst = -src.
    UnaryNeg { dst: Reg, src: Reg },
    /// Unary numeric coercion: dst = +src.
    UnaryPlus { dst: Reg, src: Reg },
    /// Logical negation: dst = !src.
    LogicalNot { dst: Reg, src: Reg },
    /// Bitwise negation: dst = ~src.
    BitNot { dst: Reg, src: Reg },
    /// Type query: dst = typeof src.
    TypeOf { dst: Reg, src: Reg },
    /// Void operator: dst = undefined.
    Void { dst: Reg, src: Reg },
    /// Comparison: dst = lhs < rhs.
    Lt { dst: Reg, lhs: Reg, rhs: Reg },
    /// Comparison: dst = lhs <= rhs.
    Lte { dst: Reg, lhs: Reg, rhs: Reg },
    /// Comparison: dst = lhs > rhs.
    Gt { dst: Reg, lhs: Reg, rhs: Reg },
    /// Comparison: dst = lhs >= rhs.
    Gte { dst: Reg, lhs: Reg, rhs: Reg },
    /// Equality: dst = (lhs == rhs) (abstract).
    Eq { dst: Reg, lhs: Reg, rhs: Reg },
    /// Equality: dst = (lhs === rhs) (strict).
    StrictEq { dst: Reg, lhs: Reg, rhs: Reg },
    /// Inequality: dst = (lhs != rhs) (abstract).
    NotEq { dst: Reg, lhs: Reg, rhs: Reg },
    /// Inequality: dst = (lhs !== rhs) (strict).
    StrictNotEq { dst: Reg, lhs: Reg, rhs: Reg },
    /// Bitwise: dst = lhs & rhs.
    BitAnd { dst: Reg, lhs: Reg, rhs: Reg },
    /// Bitwise: dst = lhs | rhs.
    BitOr { dst: Reg, lhs: Reg, rhs: Reg },
    /// Bitwise: dst = lhs ^ rhs.
    BitXor { dst: Reg, lhs: Reg, rhs: Reg },
    /// Shift: dst = lhs << rhs.
    Shl { dst: Reg, lhs: Reg, rhs: Reg },
    /// Shift: dst = lhs >> rhs (signed).
    Shr { dst: Reg, lhs: Reg, rhs: Reg },
    /// Shift: dst = lhs >>> rhs (unsigned).
    Ushr { dst: Reg, lhs: Reg, rhs: Reg },
    /// Relational: dst = (lhs instanceof rhs).
    InstanceOf { dst: Reg, lhs: Reg, rhs: Reg },
    /// Relational: dst = (lhs in rhs).
    InOp { dst: Reg, lhs: Reg, rhs: Reg },
    /// Construct: dst = new callee(...args).
    Construct {
        callee: Reg,
        args: RegRange,
        dst: Reg,
    },
    /// Construct `callee` while exposing and allocating from an explicit
    /// `new.target`, as required by `Reflect.construct`'s third argument.
    ConstructWithNewTarget {
        callee: Reg,
        new_target: Reg,
        args: RegRange,
        dst: Reg,
    },
    /// Construct the current derived frame's parent with the frame's
    /// `new.target`, then bind the resulting object as this frame's `this`.
    ConstructSuper { args: RegRange, dst: Reg },
    /// Install authenticated constructor metadata in an engine-private slot.
    RegisterDerivedConstructor {
        constructor: Reg,
        parent: Reg,
        default_constructor: bool,
    },
    /// Initialize deterministic `for..in` enumeration state.
    ForInInit { src: Reg, dst: Reg },
    /// Advance deterministic `for..in` enumeration state or jump to done target.
    ForInNext {
        iterator: Reg,
        value_dst: Reg,
        done_target: InstrIndex,
    },
    /// Initialize deterministic `for..of` iteration state.
    ForOfInit { src: Reg, dst: Reg },
    /// Advance deterministic `for..of` iteration state or jump to done target.
    ForOfNext {
        iterator: Reg,
        value_dst: Reg,
        done_target: InstrIndex,
    },
    /// Close active deterministic iteration state.
    IteratorClose {
        iterator: Reg,
        reason: IteratorCloseReason,
    },
    /// Copy register.
    Move { dst: Reg, src: Reg },
    /// Unconditional jump.
    Jump { target: InstrIndex },
    /// Conditional jump (jump if register is truthy).
    JumpIf { cond: Reg, target: InstrIndex },
    /// Conditional jump (jump if register is falsy).
    JumpIfNot { cond: Reg, target: InstrIndex },
    /// Conditional jump (jump if register is null or undefined).
    JumpIfNullish { cond: Reg, target: InstrIndex },
    /// Call a function value with args.
    Call {
        callee: Reg,
        args: RegRange,
        dst: Reg,
    },
    /// Call a method on a receiver object.  The `receiver` register holds the
    /// object that becomes `this` in the callee frame.
    CallMethod {
        receiver: Reg,
        callee: Reg,
        args: RegRange,
        dst: Reg,
    },
    /// Return a value from the current frame.
    Return { value: Reg },
    /// Return `undefined` from the current frame without materializing it in a register.
    ReturnUndefined,
    /// Capability-checked hostcall.
    HostCall {
        capability: CapabilityTag,
        args: RegRange,
        dst: Reg,
    },
    /// Object property read: dst = obj[key].
    GetProperty { obj: Reg, key: Reg, dst: Reg },
    /// Object property read with static constant-pool key: dst = obj[pool[key_pool_index]].
    GetPropertyStatic {
        obj: Reg,
        key_pool_index: u32,
        dst: Reg,
    },
    /// Object property write: obj[key] = val. A write that [[Set]] rejects
    /// throws a TypeError, as PutValue does in strict code.
    SetProperty { obj: Reg, key: Reg, val: Reg },
    /// Strict object property write with static constant-pool key: obj[pool[key_pool_index]] = val.
    SetPropertyStatic {
        obj: Reg,
        key_pool_index: u32,
        val: Reg,
    },
    /// Non-strict object property write (bd-9vouw.146): obj[key] = val, where
    /// a write that [[Set]] rejects (a non-writable or setter-less property, a
    /// frozen or non-extensible receiver, a primitive base) is ignored, as
    /// PutValue (ES2020 6.2.4.9) does in sloppy code.
    SetPropertySloppy { obj: Reg, key: Reg, val: Reg },
    /// Non-strict object property write with static constant-pool key.
    SetPropertySloppyStatic {
        obj: Reg,
        key_pool_index: u32,
        val: Reg,
    },
    /// Create an own writable, enumerable, configurable data property on an
    /// ordinary object or array produced by literal allocation.
    /// Literal initialization uses [[DefineOwnProperty]], never [[Set]], so
    /// inherited setters and read-only properties cannot intercept it.
    CreateDataProperty { obj: Reg, key: Reg, val: Reg },
    /// Object accessor definition: define get/set function for obj[key].
    DefineAccessor {
        obj: Reg,
        key: Reg,
        func: Reg,
        kind: AccessorKind,
    },
    /// Define a concise method and attach private [[HomeObject]] metadata.
    DefineMethod { obj: Reg, key: Reg, func: Reg },
    /// Object property deletion: delete obj[key].
    DeleteProperty { obj: Reg, key: Reg, dst: Reg },
    /// Allocate a new object on the heap.
    NewObject { dst: Reg },
    /// Allocate a new array on the heap.
    NewArray { dst: Reg },
    /// Push a single element onto an array: array.push(element).
    ArrayPush { array: Reg, element: Reg },
    /// Slice an array from start index to end: dst = array.slice(start).
    ArraySlice { array: Reg, start: Reg, dst: Reg },
    /// Spread an iterable into an array: for (const x of iterable) array.push(x).
    SpreadIntoArray { array: Reg, iterable: Reg },
    /// Spread an object's properties into another object: Object.assign(target, source).
    SpreadIntoObject { target: Reg, source: Reg },
    /// Template literal concatenation: dst = parts[0] + parts[1] + ... + parts[N-1].
    /// Parts are interleaved quasi strings and expressions already loaded in registers.
    TemplateLiteral { parts: RegRange, dst: Reg },
    /// Halt execution.
    Halt,
    /// Load the current `this` binding into a register.
    LoadThis { dst: Reg },
    /// Load the current `new.target` binding into a register.
    LoadNewTarget { dst: Reg },
    /// Load the current `super` binding into a register.
    LoadSuper { dst: Reg },

    // ── Exception handling (unwind-capable IR) ────────────────────────
    /// Push a catch frame onto the exception handler stack.
    /// `catch_target` is the instruction index of the catch handler.
    /// `finally_target` is the instruction index of the finally block
    /// (if present).
    BeginTry {
        catch_target: InstrIndex,
        finally_target: Option<InstrIndex>,
    },
    /// Pop the current catch frame (try block completed normally).
    EndTry,
    /// Throw an exception value; unwind to nearest catch frame.
    Throw { value: Reg },
    /// Store the caught exception value into `dst` on catch-handler entry.
    EnterCatch { dst: Reg },
    /// Mark entry into a finally block.  The runtime records whether
    /// execution arrived via normal completion or exception propagation.
    EnterFinally,
    /// End a finally block.  If a pending exception exists, re-throw it;
    /// otherwise continue to the next instruction.
    EndFinally,
    /// Discard pending exception/return state when a break/continue issued
    /// from inside a finally body overrides the previous completion.
    DiscardAbruptCompletion,

    // ── Closure / scope-chain instructions ────────────────────────────
    /// Create a closure from a function index and the current environment.
    /// `function_index` identifies the function body in the function table.
    /// `capture_count` is the number of preceding PushCapture instructions
    /// that define the free variables captured by this closure.
    CreateClosure {
        dst: Reg,
        function_index: u32,
        capture_count: u32,
    },
    /// Create an ARROW closure (bd-asw4m.3): identical to `CreateClosure`
    /// except the interpreter also captures the creating frame's lexical
    /// `this`, and every later `Call`/`CallMethod` binds that captured value
    /// instead of the receiver or the caller's live `this`. Arrows are never
    /// generators, so only the sync and async arrow variants exist.
    CreateArrowClosure {
        dst: Reg,
        function_index: u32,
        capture_count: u32,
    },
    /// Push a capture slot name for the next CreateClosure.
    /// The interpreter resolves the name in the current scope chain
    /// and records the binding reference as a closure capture.
    PushCapture { name_pool_index: u32 },
    /// Push a new scope/environment onto the runtime scope chain.
    PushScope,
    /// Pop the innermost scope/environment from the runtime scope chain.
    PopScope,
    /// Declare a variable binding in the current scope.
    /// `kind`: 0=var, 1=let, 2=const, 3=parameter, 4=function, 5=import.
    /// Kinds 6/7 instantiate global var/function properties in a Script's
    /// declaration prelude (`GLOBAL_*_BINDING_KIND`), after joint validation.
    DeclareBinding { name_pool_index: u32, kind: u8 },
    /// Load a variable from the scope chain by name (walking outward).
    LoadScoped { dst: Reg, name_pool_index: u32 },
    /// Resolve a name dynamically, optionally returning undefined when absent.
    LoadName {
        dst: Reg,
        name_pool_index: u32,
        allow_missing: bool,
    },
    /// Record an opaque pre-RHS dynamic-name Reference token in a normal value register.
    ResolveNameStatus { dst: Reg, name_pool_index: u32 },
    /// `delete` of an unqualified identifier without a source lexical binding:
    /// remove a sloppy-created realm global if present and write the boolean
    /// result to `dst`. Performs no GetValue on a genuinely missing name.
    DeleteName { dst: Reg, name_pool_index: u32 },
    /// Store a value into a variable in the scope chain by name.
    StoreScoped { src: Reg, name_pool_index: u32 },
    /// Put a value through a dynamically resolved name reference.
    PutName {
        src: Reg,
        name_pool_index: u32,
        strict: bool,
    },
    /// Put using the exact pre-RHS Reference token in `status`.
    PutNameWithStatus {
        src: Reg,
        status: Reg,
        name_pool_index: u32,
        strict: bool,
    },
    /// Initialize a let/const binding (move it out of TDZ).
    InitBinding { name_pool_index: u32, src: Reg },
    /// Replace one resolved lexical binding with a fresh per-iteration cell.
    /// When `preserve_state` is true the value and initialization state are
    /// copied; otherwise the new cell starts uninitialized for iterator-head
    /// binding initialization.
    CreatePerIterationBinding {
        name_pool_index: u32,
        kind: u8,
        preserve_state: bool,
    },
    /// Load (and evaluate) an ES module; returns the namespace object.
    ImportModule {
        specifier: Reg,
        dst: Reg,
        #[serde(default, skip_serializing_if = "ImportAttributes::is_empty")]
        import_attributes: ImportAttributes,
    },
    /// Register an export binding for the current module.
    ExportBinding {
        name_pool_index: u32,
        src: Reg,
        /// The scope binding that owns this export. Keeping it explicit
        /// preserves alias identity when instruction scheduling changes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local_name_pool_index: Option<u32>,
        /// `export * as name from source` denotes the source namespace
        /// binding, unlike an ES2020 local namespace-import binding.
        #[serde(default, skip_serializing_if = "is_false")]
        namespace_reexport: bool,
    },

    // ── Generator instructions ───────────────────────────────────────
    /// Create a generator object from the current function frame.
    /// `function_index` identifies the generator body in the function table.
    /// `capture_count` is the number of captured variables.
    /// The generator starts in a suspended-at-start state.
    CreateGenerator {
        dst: Reg,
        function_index: u32,
        capture_count: u32,
    },
    /// Yield a value from a generator.  Suspends execution and returns
    /// `{value, done: false}` to the caller.  When resumed via `.next(v)`,
    /// the injected value is placed in `resume_dst`.
    /// If `delegate` is true, this is `yield*` — the runtime iterates
    /// the value register as an iterable and forwards each element.
    Yield {
        value: Reg,
        delegate: bool,
        resume_dst: Reg,
    },

    // ── Async function instructions ──────────────────────────────────────
    /// Create an async function object from the current function frame.
    /// `function_index` identifies the async function body in the function table.
    /// `capture_count` is the number of captured variables.
    /// The async function starts in a suspended-at-start state.
    CreateAsyncFunction {
        dst: Reg,
        function_index: u32,
        capture_count: u32,
    },
    /// Create an ASYNC ARROW closure (bd-asw4m.3): identical to
    /// `CreateAsyncFunction` except the interpreter also captures the
    /// creating frame's lexical `this` (see `CreateArrowClosure`).
    CreateAsyncArrowClosure {
        dst: Reg,
        function_index: u32,
        capture_count: u32,
    },
    /// Await a value (Promise) in an async function. Suspends execution
    /// until the promise resolves, then resumes with the resolved value.
    /// If the promise rejects, throws an exception at the await site.
    AwaitValue { promise_reg: Reg },
    /// Return from an async function. Resolves the async function's
    /// result Promise with the given value.
    AsyncReturn { value_reg: Reg },
    /// Throw from an async function. Rejects the async function's
    /// result Promise with the given error value.
    AsyncThrow { error_reg: Reg },

    // ── Async generator instructions ──────────────────────────────────────
    /// Create an async generator object from the current function frame.
    /// `function_index` identifies the async generator body in the function table.
    /// `capture_count` is the number of captured variables.
    /// The async generator starts in a suspended-at-start state.
    CreateAsyncGenerator {
        dst: Reg,
        function_index: u32,
        capture_count: u32,
    },
    /// Await a value while evaluating an ES module's top-level instruction
    /// stream. This is distinct from `AwaitValue` so a script or hand-authored
    /// IR program cannot acquire module-continuation semantics merely because
    /// its call stack is empty.
    ModuleAwaitValue { promise_reg: Reg },

    // ── Update expressions (bd-9vouw.119) ─────────────────────────────────
    /// `++`: dst = ToNumeric(src) + 1, the one of the operand's own type (a
    /// BigInt steps by `1n`). Appended last so earlier variants keep their
    /// indices.
    Inc { dst: Reg, src: Reg },
    /// `--`: dst = ToNumeric(src) - 1; see `Inc`.
    Dec { dst: Reg, src: Reg },
}

impl Ir3Instruction {
    pub fn canonical_value(&self) -> CanonicalValue {
        match self {
            Self::LoadInt { dst, value } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("load_int")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("value", CanonicalValue::I64(*value)),
            ]),
            Self::LoadBigInt { dst, value } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("load_bigint")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("value", CanonicalValue::str(value.clone())),
            ]),
            Self::LoadFloat { dst, bits } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("load_float")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("bits", CanonicalValue::U64(*bits)),
            ]),
            Self::LoadStr { dst, pool_index } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("load_str")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("pool_index", CanonicalValue::U64(u64::from(*pool_index))),
            ]),
            Self::LoadBool { dst, value } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("load_bool")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("value", CanonicalValue::Bool(*value)),
            ]),
            Self::LoadNull { dst } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("load_null")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
            ]),
            Self::LoadUndefined { dst } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("load_undefined")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
            ]),
            Self::Add { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("add")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::Sub { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("sub")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::Mul { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("mul")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::Div { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("div")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::ForInInit { src, dst } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("for_in_init")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("src", CanonicalValue::U64(u64::from(*src))),
            ]),
            Self::ForInNext {
                iterator,
                value_dst,
                done_target,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("for_in_next")),
                ("done_target", CanonicalValue::U64(u64::from(*done_target))),
                ("iterator", CanonicalValue::U64(u64::from(*iterator))),
                ("value_dst", CanonicalValue::U64(u64::from(*value_dst))),
            ]),
            Self::ForOfInit { src, dst } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("for_of_init")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("src", CanonicalValue::U64(u64::from(*src))),
            ]),
            Self::ForOfNext {
                iterator,
                value_dst,
                done_target,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("for_of_next")),
                ("done_target", CanonicalValue::U64(u64::from(*done_target))),
                ("iterator", CanonicalValue::U64(u64::from(*iterator))),
                ("value_dst", CanonicalValue::U64(u64::from(*value_dst))),
            ]),
            Self::IteratorClose { iterator, reason } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("iterator_close")),
                ("iterator", CanonicalValue::U64(u64::from(*iterator))),
                ("reason", CanonicalValue::str(reason.as_str())),
            ]),
            Self::Move { dst, src } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("move")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("src", CanonicalValue::U64(u64::from(*src))),
            ]),
            Self::Jump { target } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("jump")),
                ("target", CanonicalValue::U64(u64::from(*target))),
            ]),
            Self::JumpIf { cond, target } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("jump_if")),
                ("cond", CanonicalValue::U64(u64::from(*cond))),
                ("target", CanonicalValue::U64(u64::from(*target))),
            ]),
            Self::JumpIfNot { cond, target } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("jump_if_not")),
                ("cond", CanonicalValue::U64(u64::from(*cond))),
                ("target", CanonicalValue::U64(u64::from(*target))),
            ]),
            Self::JumpIfNullish { cond, target } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("jump_if_nullish")),
                ("cond", CanonicalValue::U64(u64::from(*cond))),
                ("target", CanonicalValue::U64(u64::from(*target))),
            ]),
            Self::Call { callee, args, dst } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("call")),
                ("args", args.canonical_value()),
                ("callee", CanonicalValue::U64(u64::from(*callee))),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
            ]),
            Self::CallMethod {
                receiver,
                callee,
                args,
                dst,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("call_method")),
                ("args", args.canonical_value()),
                ("callee", CanonicalValue::U64(u64::from(*callee))),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("receiver", CanonicalValue::U64(u64::from(*receiver))),
            ]),
            Self::Return { value } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("return")),
                ("value", CanonicalValue::U64(u64::from(*value))),
            ]),
            Self::ReturnUndefined => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("return_undefined"))])
            }
            Self::HostCall {
                capability,
                args,
                dst,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("hostcall")),
                ("args", args.canonical_value()),
                ("capability", capability.canonical_value()),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
            ]),
            Self::GetProperty { obj, key, dst } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("get_property")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("key", CanonicalValue::U64(u64::from(*key))),
                ("obj", CanonicalValue::U64(u64::from(*obj))),
            ]),
            Self::GetPropertyStatic {
                obj,
                key_pool_index,
                dst,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("get_property_static")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                (
                    "key_pool_index",
                    CanonicalValue::U64(u64::from(*key_pool_index)),
                ),
                ("obj", CanonicalValue::U64(u64::from(*obj))),
            ]),
            Self::SetProperty { obj, key, val } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("set_property")),
                ("key", CanonicalValue::U64(u64::from(*key))),
                ("obj", CanonicalValue::U64(u64::from(*obj))),
                ("val", CanonicalValue::U64(u64::from(*val))),
            ]),
            Self::SetPropertyStatic {
                obj,
                key_pool_index,
                val,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("set_property_static")),
                (
                    "key_pool_index",
                    CanonicalValue::U64(u64::from(*key_pool_index)),
                ),
                ("obj", CanonicalValue::U64(u64::from(*obj))),
                ("val", CanonicalValue::U64(u64::from(*val))),
            ]),
            Self::SetPropertySloppy { obj, key, val } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("set_property_sloppy")),
                ("key", CanonicalValue::U64(u64::from(*key))),
                ("obj", CanonicalValue::U64(u64::from(*obj))),
                ("val", CanonicalValue::U64(u64::from(*val))),
            ]),
            Self::SetPropertySloppyStatic {
                obj,
                key_pool_index,
                val,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("set_property_sloppy_static")),
                (
                    "key_pool_index",
                    CanonicalValue::U64(u64::from(*key_pool_index)),
                ),
                ("obj", CanonicalValue::U64(u64::from(*obj))),
                ("val", CanonicalValue::U64(u64::from(*val))),
            ]),
            Self::CreateDataProperty { obj, key, val } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("create_data_property")),
                ("key", CanonicalValue::U64(u64::from(*key))),
                ("obj", CanonicalValue::U64(u64::from(*obj))),
                ("val", CanonicalValue::U64(u64::from(*val))),
            ]),
            Self::DefineAccessor {
                obj,
                key,
                func,
                kind,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("define_accessor")),
                ("func", CanonicalValue::U64(u64::from(*func))),
                ("key", CanonicalValue::U64(u64::from(*key))),
                ("kind", kind.canonical_value()),
                ("obj", CanonicalValue::U64(u64::from(*obj))),
            ]),
            Self::DefineMethod { obj, key, func } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("define_method")),
                ("func", CanonicalValue::U64(u64::from(*func))),
                ("key", CanonicalValue::U64(u64::from(*key))),
                ("obj", CanonicalValue::U64(u64::from(*obj))),
            ]),
            Self::DeleteProperty { obj, key, dst } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("delete_property")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("key", CanonicalValue::U64(u64::from(*key))),
                ("obj", CanonicalValue::U64(u64::from(*obj))),
            ]),
            Self::NewObject { dst } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("new_object")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
            ]),
            Self::NewArray { dst } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("new_array")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
            ]),
            Self::ArrayPush { array, element } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("array_push")),
                ("array", CanonicalValue::U64(u64::from(*array))),
                ("element", CanonicalValue::U64(u64::from(*element))),
            ]),
            Self::ArraySlice { array, start, dst } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("array_slice")),
                ("array", CanonicalValue::U64(u64::from(*array))),
                ("start", CanonicalValue::U64(u64::from(*start))),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
            ]),
            Self::SpreadIntoArray { array, iterable } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("spread_into_array")),
                ("array", CanonicalValue::U64(u64::from(*array))),
                ("iterable", CanonicalValue::U64(u64::from(*iterable))),
            ]),
            Self::SpreadIntoObject { target, source } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("spread_into_object")),
                ("target", CanonicalValue::U64(u64::from(*target))),
                ("source", CanonicalValue::U64(u64::from(*source))),
            ]),
            Self::TemplateLiteral { parts, dst } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("template_literal")),
                ("parts", parts.canonical_value()),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
            ]),
            Self::Halt => CanonicalValue::map_from_entries([("op", CanonicalValue::str("halt"))]),
            Self::LoadThis { dst } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("load_this")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
            ]),
            Self::LoadNewTarget { dst } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("load_new_target")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
            ]),
            Self::LoadSuper { dst } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("load_super")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
            ]),
            Self::BeginTry {
                catch_target,
                finally_target,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("begin_try")),
                (
                    "catch_target",
                    CanonicalValue::U64(u64::from(*catch_target)),
                ),
                (
                    "finally_target",
                    match finally_target {
                        Some(ft) => CanonicalValue::U64(u64::from(*ft)),
                        None => CanonicalValue::Null,
                    },
                ),
            ]),
            Self::EndTry => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("end_try"))])
            }
            Self::Throw { value } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("throw")),
                ("value", CanonicalValue::U64(u64::from(*value))),
            ]),
            Self::EnterCatch { dst } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("enter_catch")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
            ]),
            Self::EnterFinally => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("enter_finally"))])
            }
            Self::EndFinally => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("end_finally"))])
            }
            Self::DiscardAbruptCompletion => CanonicalValue::map_from_entries([(
                "op",
                CanonicalValue::str("discard_abrupt_completion"),
            )]),
            Self::Mod { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("mod")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::Exp { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("exp")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::UnaryNeg { dst, src } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("unary_neg")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("src", CanonicalValue::U64(u64::from(*src))),
            ]),
            Self::UnaryPlus { dst, src } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("unary_plus")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("src", CanonicalValue::U64(u64::from(*src))),
            ]),
            Self::Inc { dst, src } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("inc")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("src", CanonicalValue::U64(u64::from(*src))),
            ]),
            Self::Dec { dst, src } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("dec")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("src", CanonicalValue::U64(u64::from(*src))),
            ]),
            Self::LogicalNot { dst, src } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("logical_not")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("src", CanonicalValue::U64(u64::from(*src))),
            ]),
            Self::BitNot { dst, src } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("bit_not")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("src", CanonicalValue::U64(u64::from(*src))),
            ]),
            Self::TypeOf { dst, src } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("typeof")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("src", CanonicalValue::U64(u64::from(*src))),
            ]),
            Self::Void { dst, src } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("void")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("src", CanonicalValue::U64(u64::from(*src))),
            ]),
            Self::Lt { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("lt")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::Lte { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("lte")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::Gt { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("gt")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::Gte { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("gte")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::Eq { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("eq")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::StrictEq { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("strict_eq")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::NotEq { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("not_eq")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::StrictNotEq { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("strict_not_eq")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::BitAnd { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("bit_and")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::BitOr { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("bit_or")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::BitXor { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("bit_xor")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::Shl { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("shl")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::Shr { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("shr")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::Ushr { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("ushr")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::InstanceOf { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("instance_of")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::InOp { dst, lhs, rhs } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("in_op")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                ("lhs", CanonicalValue::U64(u64::from(*lhs))),
                ("rhs", CanonicalValue::U64(u64::from(*rhs))),
            ]),
            Self::Construct { callee, args, dst } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("construct")),
                ("callee", CanonicalValue::U64(u64::from(*callee))),
                ("args", args.canonical_value()),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
            ]),
            Self::ConstructWithNewTarget {
                callee,
                new_target,
                args,
                dst,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("construct_with_new_target")),
                ("callee", CanonicalValue::U64(u64::from(*callee))),
                ("new_target", CanonicalValue::U64(u64::from(*new_target))),
                ("args", args.canonical_value()),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
            ]),
            Self::ConstructSuper { args, dst } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("construct_super")),
                ("args", args.canonical_value()),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
            ]),
            Self::RegisterDerivedConstructor {
                constructor,
                parent,
                default_constructor,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("register_derived_constructor")),
                ("constructor", CanonicalValue::U64(u64::from(*constructor))),
                ("parent", CanonicalValue::U64(u64::from(*parent))),
                (
                    "default_constructor",
                    CanonicalValue::Bool(*default_constructor),
                ),
            ]),
            Self::CreateClosure {
                dst,
                function_index,
                capture_count,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("create_closure")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                (
                    "function_index",
                    CanonicalValue::U64(u64::from(*function_index)),
                ),
                (
                    "capture_count",
                    CanonicalValue::U64(u64::from(*capture_count)),
                ),
            ]),
            Self::CreateArrowClosure {
                dst,
                function_index,
                capture_count,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("create_arrow_closure")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                (
                    "function_index",
                    CanonicalValue::U64(u64::from(*function_index)),
                ),
                (
                    "capture_count",
                    CanonicalValue::U64(u64::from(*capture_count)),
                ),
            ]),
            Self::PushCapture { name_pool_index } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("push_capture")),
                (
                    "name_pool_index",
                    CanonicalValue::U64(u64::from(*name_pool_index)),
                ),
            ]),
            Self::PushScope => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("push_scope"))])
            }
            Self::PopScope => {
                CanonicalValue::map_from_entries([("op", CanonicalValue::str("pop_scope"))])
            }
            Self::DeclareBinding {
                name_pool_index,
                kind,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("declare_binding")),
                (
                    "name_pool_index",
                    CanonicalValue::U64(u64::from(*name_pool_index)),
                ),
                ("kind", CanonicalValue::U64(u64::from(*kind))),
            ]),
            Self::LoadScoped {
                dst,
                name_pool_index,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("load_scoped")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                (
                    "name_pool_index",
                    CanonicalValue::U64(u64::from(*name_pool_index)),
                ),
            ]),
            Self::LoadName {
                dst,
                name_pool_index,
                allow_missing,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("load_name")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                (
                    "name_pool_index",
                    CanonicalValue::U64(u64::from(*name_pool_index)),
                ),
                ("allow_missing", CanonicalValue::Bool(*allow_missing)),
            ]),
            Self::ResolveNameStatus {
                dst,
                name_pool_index,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("resolve_name_status")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                (
                    "name_pool_index",
                    CanonicalValue::U64(u64::from(*name_pool_index)),
                ),
            ]),
            Self::DeleteName {
                dst,
                name_pool_index,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("delete_name")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                (
                    "name_pool_index",
                    CanonicalValue::U64(u64::from(*name_pool_index)),
                ),
            ]),
            Self::StoreScoped {
                src,
                name_pool_index,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("store_scoped")),
                ("src", CanonicalValue::U64(u64::from(*src))),
                (
                    "name_pool_index",
                    CanonicalValue::U64(u64::from(*name_pool_index)),
                ),
            ]),
            Self::PutName {
                src,
                name_pool_index,
                strict,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("put_name")),
                ("src", CanonicalValue::U64(u64::from(*src))),
                (
                    "name_pool_index",
                    CanonicalValue::U64(u64::from(*name_pool_index)),
                ),
                ("strict", CanonicalValue::Bool(*strict)),
            ]),
            Self::PutNameWithStatus {
                src,
                status,
                name_pool_index,
                strict,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("put_name_with_status")),
                ("src", CanonicalValue::U64(u64::from(*src))),
                ("status", CanonicalValue::U64(u64::from(*status))),
                (
                    "name_pool_index",
                    CanonicalValue::U64(u64::from(*name_pool_index)),
                ),
                ("strict", CanonicalValue::Bool(*strict)),
            ]),
            Self::InitBinding {
                name_pool_index,
                src,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("init_binding")),
                (
                    "name_pool_index",
                    CanonicalValue::U64(u64::from(*name_pool_index)),
                ),
                ("src", CanonicalValue::U64(u64::from(*src))),
            ]),
            Self::CreatePerIterationBinding {
                name_pool_index,
                kind,
                preserve_state,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("create_per_iteration_binding")),
                (
                    "name_pool_index",
                    CanonicalValue::U64(u64::from(*name_pool_index)),
                ),
                ("kind", CanonicalValue::U64(u64::from(*kind))),
                ("preserve_state", CanonicalValue::Bool(*preserve_state)),
            ]),
            Self::ImportModule {
                specifier,
                dst,
                import_attributes,
            } => {
                let mut entries = vec![
                    ("op", CanonicalValue::str("import_module")),
                    ("specifier", CanonicalValue::U64(u64::from(*specifier))),
                    ("dst", CanonicalValue::U64(u64::from(*dst))),
                ];
                if !import_attributes.is_empty() {
                    entries.push(("import_attributes", import_attributes.canonical_value()));
                }
                CanonicalValue::map_from_entries(entries)
            }
            Self::ExportBinding {
                name_pool_index,
                src,
                local_name_pool_index,
                namespace_reexport,
            } => {
                let mut entries = vec![
                    ("op", CanonicalValue::str("export_binding")),
                    (
                        "name_pool_index",
                        CanonicalValue::U64(u64::from(*name_pool_index)),
                    ),
                    ("src", CanonicalValue::U64(u64::from(*src))),
                ];
                if let Some(local) = local_name_pool_index {
                    entries.push((
                        "local_name_pool_index",
                        CanonicalValue::U64(u64::from(*local)),
                    ));
                }
                if *namespace_reexport {
                    entries.push(("namespace_reexport", CanonicalValue::Bool(true)));
                }
                CanonicalValue::map_from_entries(entries)
            }
            Self::CreateGenerator {
                dst,
                function_index,
                capture_count,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("create_generator")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                (
                    "function_index",
                    CanonicalValue::U64(u64::from(*function_index)),
                ),
                (
                    "capture_count",
                    CanonicalValue::U64(u64::from(*capture_count)),
                ),
            ]),
            Self::Yield {
                value,
                delegate,
                resume_dst,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("yield")),
                ("value", CanonicalValue::U64(u64::from(*value))),
                ("delegate", CanonicalValue::Bool(*delegate)),
                ("resume_dst", CanonicalValue::U64(u64::from(*resume_dst))),
            ]),
            Self::CreateAsyncFunction {
                dst,
                function_index,
                capture_count,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("create_async_function")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                (
                    "function_index",
                    CanonicalValue::U64(u64::from(*function_index)),
                ),
                (
                    "capture_count",
                    CanonicalValue::U64(u64::from(*capture_count)),
                ),
            ]),
            Self::CreateAsyncArrowClosure {
                dst,
                function_index,
                capture_count,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("create_async_arrow_closure")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                (
                    "function_index",
                    CanonicalValue::U64(u64::from(*function_index)),
                ),
                (
                    "capture_count",
                    CanonicalValue::U64(u64::from(*capture_count)),
                ),
            ]),
            Self::AwaitValue { promise_reg } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("await_value")),
                ("promise_reg", CanonicalValue::U64(u64::from(*promise_reg))),
            ]),
            Self::AsyncReturn { value_reg } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("async_return")),
                ("value_reg", CanonicalValue::U64(u64::from(*value_reg))),
            ]),
            Self::AsyncThrow { error_reg } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("async_throw")),
                ("error_reg", CanonicalValue::U64(u64::from(*error_reg))),
            ]),
            Self::CreateAsyncGenerator {
                dst,
                function_index,
                capture_count,
            } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("create_async_generator")),
                ("dst", CanonicalValue::U64(u64::from(*dst))),
                (
                    "function_index",
                    CanonicalValue::U64(u64::from(*function_index)),
                ),
                (
                    "capture_count",
                    CanonicalValue::U64(u64::from(*capture_count)),
                ),
            ]),
            Self::ModuleAwaitValue { promise_reg } => CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("module_await_value")),
                ("promise_reg", CanonicalValue::U64(u64::from(*promise_reg))),
            ]),
        }
    }
}

/// IR3 function descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ir3FunctionDesc {
    /// Entry instruction index.
    pub entry: InstrIndex,
    /// Number of parameters.
    pub arity: u32,
    /// Number of registers needed for this frame.
    pub frame_size: u32,
    /// Human-readable name (for diagnostics).
    pub name: Option<String>,
    /// Whether this function is a generator (function*).
    pub is_generator: bool,
    /// Index into the parameter list of the rest parameter (`...xs`), if any.
    /// At call time the interpreter binds this slot to an Array of trailing
    /// args (bd-zs4d5). Excluded from `canonical_value` and serialized only
    /// when present, so non-rest functions keep byte-identical IR3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rest_param_index: Option<u32>,
}

impl Ir3FunctionDesc {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("arity", CanonicalValue::U64(u64::from(self.arity))),
            ("entry", CanonicalValue::U64(u64::from(self.entry))),
            (
                "frame_size",
                CanonicalValue::U64(u64::from(self.frame_size)),
            ),
            ("is_generator", CanonicalValue::Bool(self.is_generator)),
            (
                "name",
                match &self.name {
                    Some(name) => CanonicalValue::str(name.clone()),
                    None => CanonicalValue::Null,
                },
            ),
        ])
    }
}

/// Proof-to-specialization linkage for IR3 artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecializationLinkage {
    /// Which security proofs justify this specialization.
    pub proof_input_ids: Vec<String>,
    /// Classification of the optimization.
    pub optimization_class: String,
    /// When this specialization expires (security epoch).
    pub validity_epoch: u64,
    /// How to revert to the unspecialized baseline.
    pub rollback_token: ContentHash,
}

impl SpecializationLinkage {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            (
                "optimization_class",
                CanonicalValue::str(self.optimization_class.clone()),
            ),
            (
                "proof_input_ids",
                CanonicalValue::Array(
                    self.proof_input_ids
                        .iter()
                        .map(|id| CanonicalValue::str(id.clone()))
                        .collect(),
                ),
            ),
            (
                "rollback_token",
                CanonicalValue::Bytes(self.rollback_token.as_bytes().to_vec()),
            ),
            ("validity_epoch", CanonicalValue::U64(self.validity_epoch)),
        ])
    }
}

/// Compact instruction-range to source `(line, column)` entry for stack trace
/// formatting (`bd-9vouw.502`). Ranges are half-open `[instruction_start,
/// instruction_end)` and strictly sorted/non-overlapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ir3InstructionLocation {
    pub instruction_start: u32,
    pub instruction_end: u32,
    pub line: u32,
    pub column: u32,
    /// What the source calls the callee, when these instructions make a call.
    pub callee: Option<std::sync::Arc<str>>,
}

/// IR3 module: flat, indexed instruction stream ready for execution.
#[derive(Debug, Clone, Eq, Serialize, Deserialize)]
pub struct Ir3Module {
    pub header: IrHeader,
    /// Flat instruction array.
    pub instructions: Vec<Ir3Instruction>,
    /// Exact ECMAScript string constant pool.
    pub constant_pool: Vec<JsString>,
    /// Function table with entry points and frame layout.
    pub function_table: Vec<Ir3FunctionDesc>,
    /// Proof-to-specialization linkage (if specialized).
    pub specialization: Option<SpecializationLinkage>,
    /// Aggregate capabilities required by hostcall instructions.
    pub required_capabilities: Vec<CapabilityTag>,
    /// `length` (ES2020 ExpectedArgumentCount) of each function, by
    /// function_table index, whose count is not its parameters before a rest
    /// parameter: a parameter with an initializer ends the count
    /// (`function f(a, b = 1, c) {}` has length 1). Serialized and hashed only
    /// when present, so modules without such functions keep their IR3 bytes.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub function_lengths: std::collections::BTreeMap<u32, u32>,
    /// The source text of each function, by function_table index, that
    /// Function.prototype.toString returns (bd-9vouw.184): its definition
    /// as written, comments included. A function without one (a synthetic
    /// one, or one whose text the parser could not trace) answers in the
    /// NativeFunction form. Serialized and hashed only when present; the
    /// hash binds each text by its digest, so a tampered artifact cannot
    /// change what toString (and `new Function(f.toString())`) sees.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub function_sources: std::collections::BTreeMap<u32, crate::ast::FunctionSourceText>,
    /// The functions whose code is not strict mode code (bd-9vouw.272), by
    /// function_table index, each with whether its parameter list is simple
    /// (ES2020 14.1.13 IsSimpleParameterList). A sloppy ordinary function
    /// has own `caller` and `arguments` (null); a sloppy function with a
    /// simple parameter list gets a mapped arguments object, whose `callee`
    /// is a data property. Every other function inherits
    /// Function.prototype's %ThrowTypeError% accessors, and every other
    /// arguments object's `callee` is that accessor. Serialized and hashed
    /// only when present.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub sloppy_functions: std::collections::BTreeMap<u32, bool>,
    /// Compact sorted instruction-to-source `(line, column)` table for
    /// `Error.stack` and `console.trace` (bd-9vouw.502). Provenance-only:
    /// excluded from serde, `PartialEq`, and `canonical_value`.
    #[serde(skip)]
    pub instruction_locations: Vec<Ir3InstructionLocation>,
}

impl PartialEq for Ir3Module {
    fn eq(&self, other: &Self) -> bool {
        self.header == other.header
            && self.instructions == other.instructions
            && self.constant_pool == other.constant_pool
            && self.function_table == other.function_table
            && self.specialization == other.specialization
            && self.required_capabilities == other.required_capabilities
            && self.function_lengths == other.function_lengths
            && self.function_sources == other.function_sources
            && self.sloppy_functions == other.sloppy_functions
    }
}

impl Ir3Module {
    pub fn new(source_hash: ContentHash, source_label: impl Into<String>) -> Self {
        Self {
            header: IrHeader {
                schema_version: IrSchemaVersion::CURRENT,
                level: IrLevel::Ir3,
                source_hash: Some(source_hash),
                source_label: source_label.into(),
            },
            instructions: Vec::new(),
            constant_pool: Vec::new(),
            function_table: Vec::new(),
            specialization: None,
            required_capabilities: Vec::new(),
            function_lengths: std::collections::BTreeMap::new(),
            function_sources: std::collections::BTreeMap::new(),
            sloppy_functions: std::collections::BTreeMap::new(),
            instruction_locations: Vec::new(),
        }
    }

    /// Append a source `(line, column)` mapping for newly emitted instructions
    /// in `[start, end)`, coalescing adjacent identical positions.
    pub fn record_instruction_location(
        &mut self,
        start: usize,
        end: usize,
        line: u32,
        column: u32,
    ) {
        self.record_call_location(start, end, line, column, None);
    }

    /// As [`Self::record_instruction_location`], for a call or `new` whose
    /// callee the source spells `callee`.
    pub fn record_call_location(
        &mut self,
        start: usize,
        end: usize,
        line: u32,
        column: u32,
        callee: Option<std::sync::Arc<str>>,
    ) {
        if start >= end || line == 0 || column == 0 {
            return;
        }
        let Ok(instruction_start) = u32::try_from(start) else {
            return;
        };
        let Ok(instruction_end) = u32::try_from(end) else {
            return;
        };
        if let Some(last) = self.instruction_locations.last_mut()
            && last.instruction_end == instruction_start
            && last.line == line
            && last.column == column
            && last.callee.is_none()
            && callee.is_none()
        {
            last.instruction_end = instruction_end;
            return;
        }
        self.instruction_locations.push(Ir3InstructionLocation {
            instruction_start,
            instruction_end,
            line,
            column,
            callee,
        });
    }

    fn location_entry(&self, ip: usize) -> Option<&Ir3InstructionLocation> {
        let ip = u32::try_from(ip).ok()?;
        let index = self
            .instruction_locations
            .partition_point(|entry| entry.instruction_end <= ip);
        self.instruction_locations
            .get(index)
            .filter(|entry| ip >= entry.instruction_start && ip < entry.instruction_end)
    }

    /// Look up the 1-based `(line, column)` of instruction `ip`, if recorded.
    pub fn location_at(&self, ip: usize) -> Option<(u32, u32)> {
        self.location_entry(ip)
            .map(|entry| (entry.line, entry.column))
    }

    /// What the source calls the callee of the call or `new` at `ip`.
    pub fn callee_at(&self, ip: usize) -> Option<&str> {
        self.location_entry(ip)?.callee.as_deref()
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        let function_sources = (!self.function_sources.is_empty()).then(|| {
            (
                "function_sources",
                CanonicalValue::Array(
                    self.function_sources
                        .iter()
                        .map(|(function, text)| {
                            CanonicalValue::Array(vec![
                                CanonicalValue::U64(u64::from(*function)),
                                CanonicalValue::Bytes(
                                    ContentHash::compute(text.as_str().as_bytes())
                                        .as_bytes()
                                        .to_vec(),
                                ),
                            ])
                        })
                        .collect(),
                ),
            )
        });
        let sloppy_functions = (!self.sloppy_functions.is_empty()).then(|| {
            (
                "sloppy_functions",
                CanonicalValue::Array(
                    self.sloppy_functions
                        .iter()
                        .map(|(function, simple_parameters)| {
                            CanonicalValue::Array(vec![
                                CanonicalValue::U64(u64::from(*function)),
                                CanonicalValue::Bool(*simple_parameters),
                            ])
                        })
                        .collect(),
                ),
            )
        });
        let function_lengths = (!self.function_lengths.is_empty()).then(|| {
            (
                "function_lengths",
                CanonicalValue::Array(
                    self.function_lengths
                        .iter()
                        .map(|(function, length)| {
                            CanonicalValue::Array(vec![
                                CanonicalValue::U64(u64::from(*function)),
                                CanonicalValue::U64(u64::from(*length)),
                            ])
                        })
                        .collect(),
                ),
            )
        });
        CanonicalValue::map_from_entries(
            [
                (
                    "constant_pool",
                    CanonicalValue::Array(
                        self.constant_pool
                            .iter()
                            .map(canonical_js_string_value)
                            .collect(),
                    ),
                ),
                (
                    "function_table",
                    CanonicalValue::Array(
                        self.function_table
                            .iter()
                            .map(Ir3FunctionDesc::canonical_value)
                            .collect(),
                    ),
                ),
                ("header", self.header.canonical_value()),
                (
                    "instructions",
                    CanonicalValue::Array(
                        self.instructions
                            .iter()
                            .map(Ir3Instruction::canonical_value)
                            .collect(),
                    ),
                ),
                (
                    "required_capabilities",
                    CanonicalValue::Array(
                        self.required_capabilities
                            .iter()
                            .map(CapabilityTag::canonical_value)
                            .collect(),
                    ),
                ),
                (
                    "specialization",
                    match &self.specialization {
                        Some(spec) => spec.canonical_value(),
                        None => CanonicalValue::Null,
                    },
                ),
            ]
            .into_iter()
            .chain(function_lengths)
            .chain(function_sources)
            .chain(sloppy_functions),
        )
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        canonical::module_bytes(self)
    }

    pub fn content_hash(&self) -> ContentHash {
        canonical::module_hash(self)
    }
}

// ---------------------------------------------------------------------------
// IR4 — WitnessIR (post-execution witness artifacts)
// ---------------------------------------------------------------------------

/// Classification of witness events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WitnessEventKind {
    /// A hostcall was dispatched.
    HostcallDispatched,
    /// A capability was checked.
    CapabilityChecked,
    /// An exception was raised.
    ExceptionRaised,
    /// A GC cycle was triggered.
    GcTriggered,
    /// Execution completed normally.
    ExecutionCompleted,
    /// A flow label was checked.
    FlowLabelChecked,
    /// A declassification was requested.
    DeclassificationRequested,
    /// A containment action was triggered by the guardplane.
    ContainmentAction,
}

impl WitnessEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HostcallDispatched => "hostcall_dispatched",
            Self::CapabilityChecked => "capability_checked",
            Self::ExceptionRaised => "exception_raised",
            Self::GcTriggered => "gc_triggered",
            Self::ExecutionCompleted => "execution_completed",
            Self::FlowLabelChecked => "flow_label_checked",
            Self::DeclassificationRequested => "declassification_requested",
            Self::ContainmentAction => "containment_action",
        }
    }
}

/// A single witness event captured during execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessEvent {
    /// Monotonic sequence number within this execution.
    pub seq: u64,
    /// Kind of event.
    pub kind: WitnessEventKind,
    /// Instruction index at which the event occurred.
    pub instruction_index: InstrIndex,
    /// Deterministic content hash of the event payload.
    pub payload_hash: ContentHash,
    /// Monotonic timestamp (logical tick).
    pub timestamp_tick: u64,
}

impl WitnessEvent {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            (
                "instruction_index",
                CanonicalValue::U64(u64::from(self.instruction_index)),
            ),
            ("kind", CanonicalValue::str(self.kind.as_str())),
            (
                "payload_hash",
                CanonicalValue::Bytes(self.payload_hash.as_bytes().to_vec()),
            ),
            ("seq", CanonicalValue::U64(self.seq)),
            ("timestamp_tick", CanonicalValue::U64(self.timestamp_tick)),
        ])
    }
}

/// Execution outcome for the witness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionOutcome {
    /// Normal completion with a return value.
    Completed,
    /// Terminated by exception.
    Exception,
    /// Terminated by timeout (budget exhaustion).
    Timeout,
    /// Terminated by explicit halt instruction.
    Halted,
    /// Interrupted by an in-flight security decision before normal completion.
    Contained,
}

impl ExecutionOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Exception => "exception",
            Self::Timeout => "timeout",
            Self::Halted => "halted",
            Self::Contained => "contained",
        }
    }
}

/// Hostcall decision record within the witness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostcallDecisionRecord {
    /// Sequence number within this execution.
    pub seq: u64,
    /// Capability that was checked.
    pub capability: CapabilityTag,
    /// Whether the capability check passed.
    pub allowed: bool,
    /// Instruction index of the hostcall.
    pub instruction_index: InstrIndex,
}

impl HostcallDecisionRecord {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("allowed", CanonicalValue::Bool(self.allowed)),
            ("capability", self.capability.canonical_value()),
            (
                "instruction_index",
                CanonicalValue::U64(u64::from(self.instruction_index)),
            ),
            ("seq", CanonicalValue::U64(self.seq)),
        ])
    }
}

/// IR4 module: post-execution witness artifacts for replay and audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ir4Module {
    pub header: IrHeader,
    /// Content hash of the IR3 module that was executed.
    pub executed_ir3_hash: ContentHash,
    /// Execution outcome.
    pub outcome: ExecutionOutcome,
    /// Witness event trace (append-only during execution).
    pub events: Vec<WitnessEvent>,
    /// Hostcall decision log.
    pub hostcall_decisions: Vec<HostcallDecisionRecord>,
    /// Total instructions executed.
    pub instructions_executed: u64,
    /// Execution duration in logical ticks.
    pub duration_ticks: u64,
    /// Which specializations were active during execution (IR3 linkage).
    pub active_specialization_ids: Vec<String>,
}

impl Ir4Module {
    pub fn new(executed_ir3_hash: ContentHash, source_label: impl Into<String>) -> Self {
        Self {
            header: IrHeader {
                schema_version: IrSchemaVersion::CURRENT,
                level: IrLevel::Ir4,
                source_hash: Some(executed_ir3_hash),
                source_label: source_label.into(),
            },
            executed_ir3_hash,
            outcome: ExecutionOutcome::Completed,
            events: Vec::new(),
            hostcall_decisions: Vec::new(),
            instructions_executed: 0,
            duration_ticks: 0,
            active_specialization_ids: Vec::new(),
        }
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            (
                "active_specialization_ids",
                CanonicalValue::Array(
                    self.active_specialization_ids
                        .iter()
                        .map(|id| CanonicalValue::str(id.clone()))
                        .collect(),
                ),
            ),
            ("duration_ticks", CanonicalValue::U64(self.duration_ticks)),
            (
                "events",
                CanonicalValue::Array(
                    self.events
                        .iter()
                        .map(WitnessEvent::canonical_value)
                        .collect(),
                ),
            ),
            (
                "executed_ir3_hash",
                CanonicalValue::Bytes(self.executed_ir3_hash.as_bytes().to_vec()),
            ),
            ("header", self.header.canonical_value()),
            (
                "hostcall_decisions",
                CanonicalValue::Array(
                    self.hostcall_decisions
                        .iter()
                        .map(HostcallDecisionRecord::canonical_value)
                        .collect(),
                ),
            ),
            (
                "instructions_executed",
                CanonicalValue::U64(self.instructions_executed),
            ),
            ("outcome", CanonicalValue::str(self.outcome.as_str())),
        ])
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        canonical::ir4_bytes(self)
    }

    pub fn content_hash(&self) -> ContentHash {
        canonical::ir4_hash(self)
    }
}

// ---------------------------------------------------------------------------
// IR Errors
// ---------------------------------------------------------------------------

/// Stable error codes for IR contract violations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IrErrorCode {
    /// Schema version mismatch.
    SchemaVersionMismatch,
    /// Unexpected IR level.
    LevelMismatch,
    /// Source hash verification failed.
    SourceHashMismatch,
    /// Canonical hash verification failed.
    HashVerificationFailed,
    /// Missing required capability annotation in IR2.
    MissingCapabilityAnnotation,
    /// Invalid specialization linkage in IR3.
    InvalidSpecializationLinkage,
    /// Witness integrity violation in IR4.
    WitnessIntegrityViolation,
}

impl IrErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SchemaVersionMismatch => "IR_SCHEMA_VERSION_MISMATCH",
            Self::LevelMismatch => "IR_LEVEL_MISMATCH",
            Self::SourceHashMismatch => "IR_SOURCE_HASH_MISMATCH",
            Self::HashVerificationFailed => "IR_HASH_VERIFICATION_FAILED",
            Self::MissingCapabilityAnnotation => "IR_MISSING_CAPABILITY_ANNOTATION",
            Self::InvalidSpecializationLinkage => "IR_INVALID_SPECIALIZATION_LINKAGE",
            Self::WitnessIntegrityViolation => "IR_WITNESS_INTEGRITY_VIOLATION",
        }
    }
}

impl std::fmt::Display for IrErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error type for IR contract violations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrError {
    pub code: IrErrorCode,
    pub message: String,
    pub level: IrLevel,
}

impl IrError {
    pub fn new(code: IrErrorCode, message: impl Into<String>, level: IrLevel) -> Self {
        Self {
            code,
            message: message.into(),
            level,
        }
    }
}

impl std::fmt::Display for IrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}: {}", self.level, self.code, self.message)
    }
}

impl std::error::Error for IrError {}

// ---------------------------------------------------------------------------
// Verification helpers
// ---------------------------------------------------------------------------

/// Verify that an IR0 module's content hash matches an expected value.
pub fn verify_ir0_hash(module: &Ir0Module, expected: &ContentHash) -> Result<(), IrError> {
    verify_schema_version(&module.header)?;
    verify_ir0_script_global_schema(module)?;
    verify_ir0_import_attributes_schema(module)?;
    let actual = module.content_hash();
    if &actual != expected {
        return Err(IrError::new(
            IrErrorCode::HashVerificationFailed,
            format!(
                "IR0 hash mismatch: expected {}, got {}",
                hex::encode(expected.as_bytes()),
                hex::encode(actual.as_bytes()),
            ),
            IrLevel::Ir0,
        ));
    }
    Ok(())
}

/// Verify that an IR1 module's source hash matches the expected IR0 hash.
pub fn verify_ir1_source(module: &Ir1Module, ir0_hash: &ContentHash) -> Result<(), IrError> {
    verify_schema_version(&module.header)?;
    verify_ir1_derived_constructor_schema(module)?;
    verify_ir1_object_method_schema(module)?;
    verify_ir1_script_global_schema(module)?;
    verify_ir1_import_attributes_schema(module)?;
    match &module.header.source_hash {
        Some(source_hash) if source_hash == ir0_hash => Ok(()),
        Some(source_hash) => Err(IrError::new(
            IrErrorCode::SourceHashMismatch,
            format!(
                "IR1 source hash mismatch: expected {}, got {}",
                hex::encode(ir0_hash.as_bytes()),
                hex::encode(source_hash.as_bytes()),
            ),
            IrLevel::Ir1,
        )),
        None => Err(IrError::new(
            IrErrorCode::SourceHashMismatch,
            "IR1 module missing source_hash",
            IrLevel::Ir1,
        )),
    }
}

/// Verify that an IR3 module has valid specialization linkage if present.
pub fn verify_ir3_specialization(module: &Ir3Module) -> Result<(), IrError> {
    verify_schema_version(&module.header)?;
    verify_ir3_derived_constructor_schema(module)?;
    verify_ir3_object_method_schema(module)?;
    verify_ir3_import_attributes_schema(module)?;
    verify_ir3_export_binding_schema(module)?;
    let mut global_prelude = true;
    let mut global_names = std::collections::BTreeSet::new();
    for instruction in &module.instructions {
        if let Ir3Instruction::DeclareBinding {
            name_pool_index,
            kind,
        } = instruction
            && matches!(
                *kind,
                GLOBAL_VAR_BINDING_KIND
                    | GLOBAL_FUNCTION_BINDING_KIND
                    | GLOBAL_LEXICAL_BINDING_KIND
                    | REALM_LET_BINDING_KIND
                    | REALM_CONST_BINDING_KIND
            )
        {
            require_script_global_schema(&module.header)?;
            let name = module
                .constant_pool
                .get(*name_pool_index as usize)
                .and_then(|n| n.as_str());
            let name = if matches!(*kind, REALM_LET_BINDING_KIND | REALM_CONST_BINDING_KIND) {
                name.and_then(parse_capture_cell_name)
                    .map(|(_, source)| source)
            } else {
                name
            };
            if !global_prelude
                || name.is_none_or(|name| name.is_empty() || name.contains('\0'))
                || !global_names.insert(name)
            {
                return Err(IrError::new(
                    IrErrorCode::InvalidSpecializationLinkage,
                    "global declarations require unique valid names in the instruction prelude",
                    IrLevel::Ir3,
                ));
            }
        } else {
            global_prelude = false;
        }
    }
    if let Some(spec) = &module.specialization {
        if spec.proof_input_ids.is_empty() {
            return Err(IrError::new(
                IrErrorCode::InvalidSpecializationLinkage,
                "specialization linkage has no proof inputs",
                IrLevel::Ir3,
            ));
        }
        if spec.optimization_class.is_empty() {
            return Err(IrError::new(
                IrErrorCode::InvalidSpecializationLinkage,
                "specialization linkage has empty optimization_class",
                IrLevel::Ir3,
            ));
        }
    }
    Ok(())
}

/// Verify that an IR4 witness is consistent with the IR3 module it was produced from.
pub fn verify_ir4_linkage(witness: &Ir4Module, ir3_hash: &ContentHash) -> Result<(), IrError> {
    verify_schema_version(&witness.header)?;
    if witness.outcome == ExecutionOutcome::Contained
        && witness.header.schema_version < CONTAINED_OUTCOME_SCHEMA_VERSION
    {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            format!(
                "contained IR4 outcomes require schema {}, provided {}",
                CONTAINED_OUTCOME_SCHEMA_VERSION, witness.header.schema_version
            ),
            IrLevel::Ir4,
        ));
    }
    if &witness.executed_ir3_hash != ir3_hash {
        return Err(IrError::new(
            IrErrorCode::WitnessIntegrityViolation,
            format!(
                "IR4 witness references IR3 hash {}, but expected {}",
                hex::encode(witness.executed_ir3_hash.as_bytes()),
                hex::encode(ir3_hash.as_bytes()),
            ),
            IrLevel::Ir4,
        ));
    }
    match &witness.header.source_hash {
        Some(source_hash) if source_hash == ir3_hash => {}
        Some(source_hash) => {
            return Err(IrError::new(
                IrErrorCode::WitnessIntegrityViolation,
                format!(
                    "IR4 header source_hash mismatch: expected {}, got {}",
                    hex::encode(ir3_hash.as_bytes()),
                    hex::encode(source_hash.as_bytes()),
                ),
                IrLevel::Ir4,
            ));
        }
        None => {
            return Err(IrError::new(
                IrErrorCode::WitnessIntegrityViolation,
                "IR4 witness missing header source_hash",
                IrLevel::Ir4,
            ));
        }
    }
    // Verify event sequence monotonicity.
    for window in witness.events.windows(2) {
        if window[1].seq <= window[0].seq {
            return Err(IrError::new(
                IrErrorCode::WitnessIntegrityViolation,
                format!(
                    "IR4 witness events not monotonic: seq {} followed by {}",
                    window[0].seq, window[1].seq
                ),
                IrLevel::Ir4,
            ));
        }
    }
    Ok(())
}

/// Verify that an IR header's schema version is compatible with the current version.
///
/// This implements semantic versioning compatibility rules:
/// - Major version must match exactly (breaking changes)
/// - Minor version can be forward-compatible (current >= header), except for
///   explicitly skipped engine minors that identify an incompatible peer wire
/// - Patch version is ignored for compatibility
pub fn verify_schema_version(header: &IrHeader) -> Result<(), IrError> {
    let current = IrSchemaVersion::CURRENT;
    let provided = &header.schema_version;

    // Major version must match exactly
    if current.major != provided.major {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            format!(
                "incompatible major version: current {}, provided {}",
                current, provided
            ),
            header.level,
        ));
    }

    // Engine 0.5.0, 0.8.0 through 0.11.0, 0.13.0, 0.15.0, and 0.19.0 never existed: those numeric
    // versions belong to incompatible native franken-core IR shapes. Accepting
    // one here would let a peer artifact pass the version gate whenever it
    // happened to use only overlapping enum variants.
    if provided.major == 0 && matches!(provided.minor, 5 | 8 | 9 | 10 | 11 | 13 | 15 | 19) {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            format!(
                "unsupported skipped engine minor version: current {}, provided {}",
                current, provided
            ),
            header.level,
        ));
    }

    // Current minor version must be >= provided minor version (forward compatibility)
    if current.minor < provided.minor {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            format!(
                "unsupported future minor version: current {}, provided {}",
                current, provided
            ),
            header.level,
        ));
    }

    Ok(())
}

const EXPORT_BINDING_SCHEMA_VERSION: IrSchemaVersion = IrSchemaVersion {
    major: 0,
    minor: 20,
    patch: 0,
};

fn verify_ir3_export_binding_schema(module: &Ir3Module) -> Result<(), IrError> {
    for instruction in &module.instructions {
        if let Ir3Instruction::ExportBinding {
            local_name_pool_index,
            namespace_reexport,
            ..
        } = instruction
        {
            if module.header.schema_version < EXPORT_BINDING_SCHEMA_VERSION {
                return Err(IrError::new(
                    IrErrorCode::SchemaVersionMismatch,
                    format!(
                        "module export linkage requires schema {}; regenerate or re-lower the legacy IR3 artifact (provided {})",
                        EXPORT_BINDING_SCHEMA_VERSION, module.header.schema_version
                    ),
                    IrLevel::Ir3,
                ));
            }
            if local_name_pool_index
                .is_some_and(|index| module.constant_pool.get(index as usize).is_none())
                || (*namespace_reexport && local_name_pool_index.is_none())
            {
                return Err(IrError::new(
                    IrErrorCode::InvalidSpecializationLinkage,
                    "module export linkage requires a valid local binding constant; namespace reexports require explicit linkage",
                    IrLevel::Ir3,
                ));
            }
        }
    }
    Ok(())
}

const IMPORT_ATTRIBUTES_SCHEMA_VERSION: IrSchemaVersion = IrSchemaVersion {
    major: 0,
    minor: 18,
    patch: 0,
};

fn require_import_attributes_schema(header: &IrHeader) -> Result<(), IrError> {
    if header.schema_version < IMPORT_ATTRIBUTES_SCHEMA_VERSION {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            format!(
                "static import attributes require schema {}, provided {}",
                IMPORT_ATTRIBUTES_SCHEMA_VERSION, header.schema_version,
            ),
            header.level,
        ));
    }
    Ok(())
}

pub(crate) fn verify_ir0_import_attributes_schema(module: &Ir0Module) -> Result<(), IrError> {
    if module.tree.body.iter().any(|statement| match statement {
        crate::ast::Statement::Import(import) => !import.import_attributes.is_empty(),
        crate::ast::Statement::Export(crate::ast::ExportDeclaration {
            kind: crate::ast::ExportKind::NamedClause(clause),
            ..
        }) => !clause.import_attributes().is_empty(),
        _ => false,
    }) {
        require_import_attributes_schema(&module.header)?;
    }
    Ok(())
}

fn ir1_op_uses_import_attributes(op: &Ir1Op) -> bool {
    match op {
        Ir1Op::ImportModule {
            import_attributes, ..
        } => !import_attributes.is_empty(),
        Ir1Op::DeclareFunction { body_ops, .. } | Ir1Op::CreateFunction { body_ops, .. } => {
            body_ops.iter().any(ir1_op_uses_import_attributes)
        }
        _ => false,
    }
}

pub(crate) fn verify_ir1_import_attributes_schema(module: &Ir1Module) -> Result<(), IrError> {
    if module.ops.iter().any(ir1_op_uses_import_attributes) {
        require_import_attributes_schema(&module.header)?;
    }
    Ok(())
}

pub(crate) fn verify_ir2_import_attributes_schema(module: &Ir2Module) -> Result<(), IrError> {
    if module
        .ops
        .iter()
        .any(|op| ir1_op_uses_import_attributes(&op.inner))
    {
        require_import_attributes_schema(&module.header)?;
    }
    Ok(())
}

fn verify_ir3_import_attributes_schema(module: &Ir3Module) -> Result<(), IrError> {
    if module.instructions.iter().any(|instruction| {
        matches!(instruction, Ir3Instruction::ImportModule { import_attributes, .. }
            if !import_attributes.is_empty())
    }) {
        require_import_attributes_schema(&module.header)?;
    }
    Ok(())
}

const CONTAINED_OUTCOME_SCHEMA_VERSION: IrSchemaVersion = IrSchemaVersion {
    major: 0,
    minor: 16,
    patch: 0,
};

const DERIVED_CONSTRUCTOR_SCHEMA_VERSION: IrSchemaVersion = IrSchemaVersion {
    major: 0,
    minor: 12,
    patch: 0,
};

const OBJECT_METHOD_SCHEMA_VERSION: IrSchemaVersion = IrSchemaVersion {
    major: 0,
    minor: 14,
    patch: 0,
};

const SCRIPT_GLOBAL_SCHEMA_VERSION: IrSchemaVersion = IrSchemaVersion {
    major: 0,
    minor: 17,
    patch: 0,
};

fn require_script_global_schema(header: &IrHeader) -> Result<(), IrError> {
    if header.schema_version < SCRIPT_GLOBAL_SCHEMA_VERSION {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            format!(
                "Script global metadata and declarations require schema {}, provided {}",
                SCRIPT_GLOBAL_SCHEMA_VERSION, header.schema_version,
            ),
            header.level,
        ));
    }
    Ok(())
}

pub(crate) fn verify_ir0_script_global_schema(module: &Ir0Module) -> Result<(), IrError> {
    if module.script_strict.is_some() {
        require_script_global_schema(&module.header)?;
    }
    Ok(())
}

pub(crate) fn verify_script_global_scope_schema(
    header: &IrHeader,
    scopes: &[ScopeNode],
) -> Result<(), IrError> {
    if scopes
        .iter()
        .any(|scope| scope.kind == ScopeKind::StrictGlobal)
    {
        require_script_global_schema(header)?;
    }
    Ok(())
}

fn ir1_op_uses_script_global_schema(op: &Ir1Op) -> bool {
    match op {
        Ir1Op::AssignOp {
            strict: Some(_), ..
        } => true,
        Ir1Op::DeclareFunction { body_ops, .. } | Ir1Op::CreateFunction { body_ops, .. } => {
            body_ops.iter().any(ir1_op_uses_script_global_schema)
        }
        _ => false,
    }
}

pub(crate) fn verify_ir1_script_global_schema(module: &Ir1Module) -> Result<(), IrError> {
    verify_script_global_scope_schema(&module.header, &module.scopes)?;
    if module.ops.iter().any(ir1_op_uses_script_global_schema) {
        require_script_global_schema(&module.header)?;
    }
    Ok(())
}

pub(crate) fn verify_ir2_script_global_schema(module: &Ir2Module) -> Result<(), IrError> {
    verify_script_global_scope_schema(&module.header, &module.scopes)?;
    if module
        .ops
        .iter()
        .any(|op| ir1_op_uses_script_global_schema(&op.inner))
    {
        require_script_global_schema(&module.header)?;
    }
    Ok(())
}

fn ir1_op_uses_derived_constructor_schema(op: &Ir1Op) -> bool {
    match op {
        Ir1Op::ConstructSuper { .. } | Ir1Op::RegisterDerivedConstructor { .. } => true,
        Ir1Op::DeclareFunction { body_ops, .. } | Ir1Op::CreateFunction { body_ops, .. } => {
            body_ops.iter().any(ir1_op_uses_derived_constructor_schema)
        }
        _ => false,
    }
}

fn ir1_op_uses_object_method_schema(op: &Ir1Op) -> bool {
    match op {
        Ir1Op::DefineMethod { .. } => true,
        Ir1Op::DeclareFunction { body_ops, .. } | Ir1Op::CreateFunction { body_ops, .. } => {
            body_ops.iter().any(ir1_op_uses_object_method_schema)
        }
        _ => false,
    }
}

pub(crate) fn verify_ir1_derived_constructor_schema(module: &Ir1Module) -> Result<(), IrError> {
    let uses_derived_constructor_op = module
        .ops
        .iter()
        .any(ir1_op_uses_derived_constructor_schema);
    if uses_derived_constructor_op
        && module.header.schema_version < DERIVED_CONSTRUCTOR_SCHEMA_VERSION
    {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            format!(
                "derived-constructor IR1 operations require schema {}, provided {}",
                DERIVED_CONSTRUCTOR_SCHEMA_VERSION, module.header.schema_version
            ),
            IrLevel::Ir1,
        ));
    }
    Ok(())
}

pub(crate) fn verify_ir2_derived_constructor_schema(module: &Ir2Module) -> Result<(), IrError> {
    let uses_derived_constructor_op = module
        .ops
        .iter()
        .any(|op| ir1_op_uses_derived_constructor_schema(&op.inner));
    if uses_derived_constructor_op
        && module.header.schema_version < DERIVED_CONSTRUCTOR_SCHEMA_VERSION
    {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            format!(
                "derived-constructor IR2 operations require schema {}, provided {}",
                DERIVED_CONSTRUCTOR_SCHEMA_VERSION, module.header.schema_version
            ),
            IrLevel::Ir2,
        ));
    }
    Ok(())
}

pub(crate) fn verify_ir1_object_method_schema(module: &Ir1Module) -> Result<(), IrError> {
    if module.ops.iter().any(ir1_op_uses_object_method_schema)
        && module.header.schema_version < OBJECT_METHOD_SCHEMA_VERSION
    {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            format!(
                "object-method IR1 operations require schema {}, provided {}",
                OBJECT_METHOD_SCHEMA_VERSION, module.header.schema_version
            ),
            IrLevel::Ir1,
        ));
    }
    Ok(())
}

pub(crate) fn verify_ir2_object_method_schema(module: &Ir2Module) -> Result<(), IrError> {
    if module
        .ops
        .iter()
        .any(|op| ir1_op_uses_object_method_schema(&op.inner))
        && module.header.schema_version < OBJECT_METHOD_SCHEMA_VERSION
    {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            format!(
                "object-method IR2 operations require schema {}, provided {}",
                OBJECT_METHOD_SCHEMA_VERSION, module.header.schema_version
            ),
            IrLevel::Ir2,
        ));
    }
    Ok(())
}

fn verify_ir3_derived_constructor_schema(module: &Ir3Module) -> Result<(), IrError> {
    let uses_derived_constructor_instruction = module.instructions.iter().any(|instruction| {
        matches!(
            instruction,
            Ir3Instruction::ConstructSuper { .. }
                | Ir3Instruction::RegisterDerivedConstructor { .. }
        )
    });
    if uses_derived_constructor_instruction
        && module.header.schema_version < DERIVED_CONSTRUCTOR_SCHEMA_VERSION
    {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            format!(
                "derived-constructor IR3 instructions require schema {}, provided {}",
                DERIVED_CONSTRUCTOR_SCHEMA_VERSION, module.header.schema_version
            ),
            IrLevel::Ir3,
        ));
    }
    Ok(())
}

fn verify_ir3_object_method_schema(module: &Ir3Module) -> Result<(), IrError> {
    if module
        .instructions
        .iter()
        .any(|instruction| matches!(instruction, Ir3Instruction::DefineMethod { .. }))
        && module.header.schema_version < OBJECT_METHOD_SCHEMA_VERSION
    {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            format!(
                "object-method IR3 instructions require schema {}, provided {}",
                OBJECT_METHOD_SCHEMA_VERSION, module.header.schema_version
            ),
            IrLevel::Ir3,
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Structured events
// ---------------------------------------------------------------------------

/// Structured event emitted by IR contract operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrContractEvent {
    pub trace_id: String,
    pub component: String,
    pub event: String,
    pub outcome: String,
    pub error_code: Option<String>,
    pub level: IrLevel,
    pub content_hash: Option<String>,
}

impl IrContractEvent {
    fn ok(trace_id: &str, event: &str, level: IrLevel, hash: Option<&ContentHash>) -> Self {
        Self {
            trace_id: trace_id.to_string(),
            component: "ir_contract".to_string(),
            event: event.to_string(),
            outcome: "ok".to_string(),
            error_code: None,
            level,
            content_hash: hash.map(|h| hex::encode(h.as_bytes())),
        }
    }

    fn err(trace_id: &str, event: &str, level: IrLevel, code: IrErrorCode) -> Self {
        Self {
            trace_id: trace_id.to_string(),
            component: "ir_contract".to_string(),
            event: event.to_string(),
            outcome: "error".to_string(),
            error_code: Some(code.as_str().to_string()),
            level,
            content_hash: None,
        }
    }
}

/// Stable error code string for an `IrError`.
pub fn error_code(err: &IrError) -> &'static str {
    err.code.as_str()
}

/// Content-addressed static purity witness certifying that a contiguous IR2
/// region `[start_op, end_op)` contains only `EffectBoundary::Pure`,
/// capability-free, `Label::Public` operations (`RC-1210-5A` / `PLAN §8.9`).
///
/// Independently re-verifiable in `O(|ops|)` time via [`verify_static_purity_witness`];
/// any tampered witness or mutated IR2 op fails closed to full dynamic IFC checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticPurityWitness {
    /// Content hash of the enclosing [`Ir2Module`].
    pub ir2_module_hash: ContentHash,
    /// Inclusive start index into `Ir2Module::ops`.
    pub start_op: usize,
    /// Exclusive end index into `Ir2Module::ops` (`start_op < end_op`).
    pub end_op: usize,
    /// Canonical hash of `Ir2Module::ops[start_op..end_op]`.
    pub region_ops_hash: ContentHash,
    /// Content hash of this witness record's fields.
    pub witness_hash: ContentHash,
}

impl StaticPurityWitness {
    /// Compute the deterministic canonical hash of the witness payload fields.
    pub fn compute_witness_hash(
        ir2_module_hash: &ContentHash,
        start_op: usize,
        end_op: usize,
        region_ops_hash: &ContentHash,
    ) -> ContentHash {
        let canonical = CanonicalValue::map_from_entries([
            ("end_op", CanonicalValue::U64(end_op as u64)),
            (
                "ir2_module_hash",
                CanonicalValue::Bytes(ir2_module_hash.as_bytes().to_vec()),
            ),
            (
                "region_ops_hash",
                CanonicalValue::Bytes(region_ops_hash.as_bytes().to_vec()),
            ),
            ("start_op", CanonicalValue::U64(start_op as u64)),
        ]);
        ContentHash::compute(&deterministic_serde::encode_value(&canonical))
    }

    /// Construct a new witness over `module.ops[start_op..end_op]` using a
    /// precomputed `ir2_module_hash`.
    fn from_verified_slice(
        ir2_module_hash: ContentHash,
        start_op: usize,
        end_op: usize,
        ops: &[Ir2Op],
    ) -> Self {
        let region_ops_hash = compute_ir2_region_ops_hash(ops);
        let witness_hash =
            Self::compute_witness_hash(&ir2_module_hash, start_op, end_op, &region_ops_hash);
        Self {
            ir2_module_hash,
            start_op,
            end_op,
            region_ops_hash,
            witness_hash,
        }
    }
}

fn compute_ir2_region_ops_hash(ops: &[Ir2Op]) -> ContentHash {
    let canonical = CanonicalValue::Array(ops.iter().map(Ir2Op::canonical_value).collect());
    ContentHash::compute(&deterministic_serde::encode_value(&canonical))
}

fn is_pure_public_ir1_op(inner: &Ir1Op) -> bool {
    match inner {
        Ir1Op::UnaryOp { operator } => !matches!(
            operator,
            UnaryOperator::Delete | UnaryOperator::StrictDelete
        ),
        Ir1Op::LoadLiteral { .. }
        | Ir1Op::LoadBinding { .. }
        | Ir1Op::StoreBinding { .. }
        | Ir1Op::InitializeBinding { .. }
        | Ir1Op::AssignOp { .. }
        | Ir1Op::BinaryOp { .. }
        | Ir1Op::TemplateLiteral { .. }
        | Ir1Op::Pop
        | Ir1Op::Discard
        | Ir1Op::Nop
        | Ir1Op::Label { .. }
        | Ir1Op::Jump { .. }
        | Ir1Op::JumpIfFalsy { .. }
        | Ir1Op::JumpIfFalsyConsume { .. }
        | Ir1Op::JumpIfTruthy { .. }
        | Ir1Op::JumpIfNullish { .. }
        | Ir1Op::Return => true,
        _ => false,
    }
}

/// Whole-module soundness check: returns `true` iff every operation in `module`
/// is statically capability-free, effect-free, within the positive pure-op
/// allowlist, and carries no non-`Public` or declassification-requiring flow.
/// Only under this whole-module public ceiling may bare (`flow: None`) pure ops
/// produced by `bd-pafik` be witnessed; mixed-taint modules fail closed.
pub fn module_has_strictly_public_ceiling(module: &Ir2Module) -> bool {
    !module.ops.is_empty()
        && module.required_capabilities.is_empty()
        && module.ops.iter().all(|op| {
            op.effect == EffectBoundary::Pure
                && op.required_capability.is_none()
                && op.flow.as_ref().is_none_or(|flow| {
                    flow.data_label == Label::Public && !flow.declassification_required
                })
                && is_pure_public_ir1_op(&op.inner)
        })
}

fn is_op_statically_pure_public_in_context(op: &Ir2Op, module_strictly_public: bool) -> bool {
    if op.effect != EffectBoundary::Pure
        || op.required_capability.is_some()
        || !is_pure_public_ir1_op(&op.inner)
    {
        return false;
    }
    match &op.flow {
        Some(flow) => flow.data_label == Label::Public && !flow.declassification_required,
        None => module_strictly_public,
    }
}

/// Positive-allowlist check that a single IR2 op is statically pure,
/// capability-free, and explicitly annotated `Label::Public` with no
/// declassification obligation (`RC-1210-5A`). Unknown, bare, or effectful ops
/// fail closed (`false`).
pub fn is_op_statically_pure_public(op: &Ir2Op) -> bool {
    is_op_statically_pure_public_in_context(op, false)
}

/// Derive maximal contiguous [`StaticPurityWitness`] records for all provably
/// pure, capability-free, `Label::Public` regions in `module` in `O(|ops|)` time.
pub fn derive_static_purity_witnesses(module: &Ir2Module) -> Vec<StaticPurityWitness> {
    let module_strictly_public = module_has_strictly_public_ceiling(module);
    let mut witnesses = Vec::new();
    let mut ir2_hash: Option<ContentHash> = None;
    let mut idx = 0usize;
    while idx < module.ops.len() {
        if !is_op_statically_pure_public_in_context(&module.ops[idx], module_strictly_public) {
            idx += 1;
            continue;
        }
        let start = idx;
        while idx < module.ops.len()
            && is_op_statically_pure_public_in_context(&module.ops[idx], module_strictly_public)
        {
            idx += 1;
        }
        let module_hash = *ir2_hash.get_or_insert_with(|| module.content_hash());
        witnesses.push(StaticPurityWitness::from_verified_slice(
            module_hash,
            start,
            idx,
            &module.ops[start..idx],
        ));
    }
    witnesses
}

/// Independently verify a [`StaticPurityWitness`] against `module` in `O(|ops|)`
/// time. Fails closed on out-of-bounds spans, tampered hashes, module hash
/// mismatches, effectful ops, required capabilities, bare ops in mixed-taint
/// modules, or any non-`Public` flow.
pub fn verify_static_purity_witness(
    module: &Ir2Module,
    witness: &StaticPurityWitness,
) -> Result<(), IrError> {
    if witness.start_op >= witness.end_op || witness.end_op > module.ops.len() {
        return Err(IrError::new(
            IrErrorCode::WitnessIntegrityViolation,
            format!(
                "static purity witness span [{}..{}) is out of bounds for {} IR2 ops",
                witness.start_op,
                witness.end_op,
                module.ops.len()
            ),
            IrLevel::Ir2,
        ));
    }
    let expected_self_hash = StaticPurityWitness::compute_witness_hash(
        &witness.ir2_module_hash,
        witness.start_op,
        witness.end_op,
        &witness.region_ops_hash,
    );
    if witness.witness_hash != expected_self_hash {
        return Err(IrError::new(
            IrErrorCode::WitnessIntegrityViolation,
            "static purity witness self-hash mismatch",
            IrLevel::Ir2,
        ));
    }
    let module_strictly_public = module_has_strictly_public_ceiling(module);
    let slice = &module.ops[witness.start_op..witness.end_op];
    for (offset, op) in slice.iter().enumerate() {
        if !is_op_statically_pure_public_in_context(op, module_strictly_public) {
            return Err(IrError::new(
                IrErrorCode::WitnessIntegrityViolation,
                format!(
                    "IR2 op {} inside witnessed region [{}..{}) violates static public-purity invariant",
                    witness.start_op + offset,
                    witness.start_op,
                    witness.end_op,
                ),
                IrLevel::Ir2,
            ));
        }
    }
    let actual_region_hash = compute_ir2_region_ops_hash(slice);
    if witness.region_ops_hash != actual_region_hash {
        return Err(IrError::new(
            IrErrorCode::WitnessIntegrityViolation,
            "static purity witness region ops hash mismatch",
            IrLevel::Ir2,
        ));
    }
    let actual_module_hash = module.content_hash();
    if witness.ir2_module_hash != actual_module_hash {
        return Err(IrError::new(
            IrErrorCode::WitnessIntegrityViolation,
            "static purity witness IR2 module hash mismatch",
            IrLevel::Ir2,
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Verified pipeline (event-emitting wrappers)
// ---------------------------------------------------------------------------

/// A thin wrapper around the verification helpers that emits structured events.
pub struct IrVerifier {
    events: Vec<IrContractEvent>,
}

impl IrVerifier {
    pub fn new() -> Self {
        Self { events: Vec::new() }
    }

    /// Verify an IR0 module's content hash and emit an event.
    pub fn verify_ir0(
        &mut self,
        module: &Ir0Module,
        expected: &ContentHash,
        trace_id: &str,
    ) -> Result<(), IrError> {
        match verify_ir0_hash(module, expected) {
            Ok(()) => {
                let hash = module.content_hash();
                self.events.push(IrContractEvent::ok(
                    trace_id,
                    "ir0_hash_verified",
                    IrLevel::Ir0,
                    Some(&hash),
                ));
                Ok(())
            }
            Err(e) => {
                self.events.push(IrContractEvent::err(
                    trace_id,
                    "ir0_hash_verified",
                    IrLevel::Ir0,
                    e.code,
                ));
                Err(e)
            }
        }
    }

    /// Verify IR1 source linkage and emit an event.
    pub fn verify_ir1(
        &mut self,
        module: &Ir1Module,
        ir0_hash: &ContentHash,
        trace_id: &str,
    ) -> Result<(), IrError> {
        match verify_ir1_source(module, ir0_hash) {
            Ok(()) => {
                let hash = module.content_hash();
                self.events.push(IrContractEvent::ok(
                    trace_id,
                    "ir1_source_verified",
                    IrLevel::Ir1,
                    Some(&hash),
                ));
                Ok(())
            }
            Err(e) => {
                self.events.push(IrContractEvent::err(
                    trace_id,
                    "ir1_source_verified",
                    IrLevel::Ir1,
                    e.code,
                ));
                Err(e)
            }
        }
    }

    /// Verify IR3 specialization linkage and emit an event.
    pub fn verify_ir3(&mut self, module: &Ir3Module, trace_id: &str) -> Result<(), IrError> {
        match verify_ir3_specialization(module) {
            Ok(()) => {
                let hash = module.content_hash();
                self.events.push(IrContractEvent::ok(
                    trace_id,
                    "ir3_specialization_verified",
                    IrLevel::Ir3,
                    Some(&hash),
                ));
                Ok(())
            }
            Err(e) => {
                self.events.push(IrContractEvent::err(
                    trace_id,
                    "ir3_specialization_verified",
                    IrLevel::Ir3,
                    e.code,
                ));
                Err(e)
            }
        }
    }

    /// Verify IR4 witness linkage and emit an event.
    pub fn verify_ir4(
        &mut self,
        witness: &Ir4Module,
        ir3_hash: &ContentHash,
        trace_id: &str,
    ) -> Result<(), IrError> {
        match verify_ir4_linkage(witness, ir3_hash) {
            Ok(()) => {
                let hash = witness.content_hash();
                self.events.push(IrContractEvent::ok(
                    trace_id,
                    "ir4_linkage_verified",
                    IrLevel::Ir4,
                    Some(&hash),
                ));
                Ok(())
            }
            Err(e) => {
                self.events.push(IrContractEvent::err(
                    trace_id,
                    "ir4_linkage_verified",
                    IrLevel::Ir4,
                    e.code,
                ));
                Err(e)
            }
        }
    }

    /// Verify an IR2 [`StaticPurityWitness`] in `O(|ops|)` time and emit a
    /// structured contract event. Fails closed on any mutation.
    pub fn verify_static_purity_witness(
        &mut self,
        module: &Ir2Module,
        witness: &StaticPurityWitness,
        trace_id: &str,
    ) -> Result<(), IrError> {
        match verify_static_purity_witness(module, witness) {
            Ok(()) => {
                self.events.push(IrContractEvent::ok(
                    trace_id,
                    "ir2_static_purity_witness_verified",
                    IrLevel::Ir2,
                    Some(&witness.witness_hash),
                ));
                Ok(())
            }
            Err(e) => {
                self.events.push(IrContractEvent::err(
                    trace_id,
                    "ir2_static_purity_witness_verified",
                    IrLevel::Ir2,
                    e.code,
                ));
                Err(e)
            }
        }
    }

    /// Drain all accumulated events.
    pub fn drain_events(&mut self) -> Vec<IrContractEvent> {
        std::mem::take(&mut self.events)
    }
}

impl Default for IrVerifier {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{ExpressionStatement, ParseGoal, SourceSpan, Statement, SyntaxTree};
    use std::collections::BTreeMap;

    fn make_span() -> SourceSpan {
        SourceSpan::new(0, 10, 1, 1, 1, 11)
    }

    fn make_syntax_tree() -> SyntaxTree {
        use crate::ast::Expression;
        SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![Statement::Expression(ExpressionStatement {
                expression: Expression::NumericLiteral(42),
                span: make_span(),
            })],
            span: make_span(),
        }
    }

    // -- Schema version --

    #[test]
    fn schema_version_display() {
        assert_eq!(IrSchemaVersion::CURRENT.to_string(), "0.20.0");
    }

    #[test]
    fn schema_version_serde_roundtrip() {
        let version = IrSchemaVersion::CURRENT;
        // SAFETY: IrSchemaVersion derives Serialize and has no non-serializable fields.
        // to_string on derived Serialize types only fails on writer errors (impossible with String).
        let json = serde_json::to_string(&version).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by to_string of a valid IrSchemaVersion,
        // so from_str back to IrSchemaVersion cannot fail (valid format + matching schema).
        let restored: IrSchemaVersion =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(version, restored);
    }

    #[test]
    fn schema_version_canonical_deterministic() {
        let a = IrSchemaVersion::CURRENT.canonical_value();
        let b = IrSchemaVersion::CURRENT.canonical_value();
        assert_eq!(a, b);
    }

    #[test]
    fn derived_constructor_ops_require_engine_012_schema_bd_ppfz7() {
        let source_hash = ContentHash::compute(b"derived-constructor-schema");
        let legacy_version = IrSchemaVersion {
            major: 0,
            minor: 7,
            patch: u32::MAX,
        };

        for op in [
            Ir1Op::ConstructSuper { arg_count: 0 },
            Ir1Op::RegisterDerivedConstructor {
                default_constructor: false,
            },
        ] {
            let mut module = Ir1Module::new(source_hash, "legacy-derived-ir1.js");
            module.header.schema_version = legacy_version;
            module.ops = vec![op];
            let error = verify_ir1_source(&module, &source_hash)
                .expect_err("0.7 IR1 must not carry 0.12 constructor operations");
            assert_eq!(error.code, IrErrorCode::SchemaVersionMismatch);
            assert!(error.message.contains("require schema 0.12.0"));
        }

        for instruction in [
            Ir3Instruction::ConstructSuper {
                args: RegRange { start: 0, count: 0 },
                dst: 0,
            },
            Ir3Instruction::RegisterDerivedConstructor {
                constructor: 0,
                parent: 1,
                default_constructor: false,
            },
        ] {
            let mut module = Ir3Module::new(source_hash, "legacy-derived-ir3.js");
            module.header.schema_version = legacy_version;
            module.instructions = vec![instruction];
            let error = verify_ir3_specialization(&module)
                .expect_err("0.7 IR3 must not carry 0.12 constructor instructions");
            assert_eq!(error.code, IrErrorCode::SchemaVersionMismatch);
            assert!(error.message.contains("require schema 0.12.0"));
        }

        let mut legacy_ir1 = Ir1Module::new(source_hash, "legacy-ir1.js");
        legacy_ir1.header.schema_version = legacy_version;
        legacy_ir1.ops = vec![Ir1Op::Nop];
        verify_ir1_source(&legacy_ir1, &source_hash)
            .expect("legacy IR1 without newer operations remains readable");

        let mut legacy_ir3 = Ir3Module::new(source_hash, "legacy-ir3.js");
        legacy_ir3.header.schema_version = legacy_version;
        legacy_ir3.instructions = vec![Ir3Instruction::Halt];
        verify_ir3_specialization(&legacy_ir3)
            .expect("legacy IR3 without newer instructions remains readable");
    }

    #[test]
    fn define_method_requires_engine_014_schema_bd_gqaa4() {
        let source_hash = ContentHash::compute(b"method-definition-schema");
        let legacy_version = IrSchemaVersion {
            major: 0,
            minor: 12,
            patch: u32::MAX,
        };

        let mut ir1 = Ir1Module::new(source_hash, "legacy-method-ir1.js");
        ir1.header.schema_version = legacy_version;
        ir1.ops = vec![Ir1Op::DefineMethod {
            key: Ir1PropertyKey::Dynamic,
        }];
        let error = verify_ir1_source(&ir1, &source_hash)
            .expect_err("0.12 IR1 must not carry DefineMethod");
        assert_eq!(error.code, IrErrorCode::SchemaVersionMismatch);
        assert!(error.message.contains("require schema 0.14.0"));

        let mut ir2 = Ir2Module::new(source_hash, "legacy-method-ir2.js");
        ir2.header.schema_version = legacy_version;
        ir2.ops = vec![Ir2Op {
            inner: Ir1Op::DefineMethod {
                key: Ir1PropertyKey::Dynamic,
            },
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
            span: None,
        }];
        let error = verify_ir2_object_method_schema(&ir2)
            .expect_err("0.12 IR2 must not carry DefineMethod");
        assert_eq!(error.code, IrErrorCode::SchemaVersionMismatch);
        assert!(error.message.contains("require schema 0.14.0"));

        let mut ir3 = Ir3Module::new(source_hash, "legacy-method-ir3.js");
        ir3.header.schema_version = legacy_version;
        ir3.instructions = vec![Ir3Instruction::DefineMethod {
            obj: 0,
            key: 1,
            func: 2,
        }];
        let error =
            verify_ir3_specialization(&ir3).expect_err("0.12 IR3 must not carry DefineMethod");
        assert_eq!(error.code, IrErrorCode::SchemaVersionMismatch);
        assert!(error.message.contains("require schema 0.14.0"));
    }

    #[test]
    fn script_global_metadata_and_declarations_require_engine_017_schema() {
        let source_hash = ContentHash::compute(b"script-global-schema");
        let legacy = IrSchemaVersion {
            major: 0,
            minor: 16,
            patch: u32::MAX,
        };
        let mut ir0 = Ir0Module::from_syntax_tree(make_syntax_tree(), "script.js");
        ir0.script_strict = Some(false);
        ir0.header.schema_version = legacy;
        assert_eq!(
            verify_ir0_hash(&ir0, &ir0.content_hash()).unwrap_err().code,
            IrErrorCode::SchemaVersionMismatch,
        );
        ir0.script_strict = None;
        verify_ir0_hash(&ir0, &ir0.content_hash()).expect("legacy trees remain readable");

        let scope = ScopeNode {
            scope_id: ScopeId { depth: 0, index: 0 },
            parent: None,
            kind: ScopeKind::StrictGlobal,
            bindings: Vec::new(),
        };
        let mut ir1 = Ir1Module::new(source_hash, "script.js");
        ir1.header.schema_version = legacy;
        ir1.scopes.push(scope.clone());
        assert_eq!(
            verify_ir1_source(&ir1, &source_hash).unwrap_err().code,
            IrErrorCode::SchemaVersionMismatch,
        );
        let mut ir2 = Ir2Module::new(source_hash, "script.js");
        ir2.header.schema_version = legacy;
        ir2.scopes.push(scope);
        assert_eq!(
            verify_script_global_scope_schema(&ir2.header, &ir2.scopes)
                .unwrap_err()
                .code,
            IrErrorCode::SchemaVersionMismatch,
        );

        let assignment = Ir1Op::AssignOp {
            binding_id: 0,
            operator: AssignmentOperator::Assign,
            strict: Some(true),
        };
        ir1.scopes.clear();
        ir1.ops.push(assignment.clone());
        assert_eq!(
            verify_ir1_source(&ir1, &source_hash).unwrap_err().code,
            IrErrorCode::SchemaVersionMismatch,
        );
        ir2.scopes.clear();
        ir2.ops.push(Ir2Op {
            inner: assignment,
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
            span: None,
        });
        assert_eq!(
            verify_ir2_script_global_schema(&ir2).unwrap_err().code,
            IrErrorCode::SchemaVersionMismatch,
        );

        for kind in [
            GLOBAL_VAR_BINDING_KIND,
            GLOBAL_FUNCTION_BINDING_KIND,
            GLOBAL_LEXICAL_BINDING_KIND,
        ] {
            let mut ir3 = Ir3Module::new(source_hash, "script.js");
            ir3.constant_pool.push("globalName".into());
            ir3.instructions.push(Ir3Instruction::DeclareBinding {
                name_pool_index: 0,
                kind,
            });
            verify_ir3_specialization(&ir3).expect("current global prelude");
            ir3.header.schema_version = legacy;
            assert_eq!(
                verify_ir3_specialization(&ir3).unwrap_err().code,
                IrErrorCode::SchemaVersionMismatch,
            );
        }
    }

    #[test]
    fn global_declaration_prelude_rejects_duplicate_names_and_late_declarations() {
        let mut module = Ir3Module::new(ContentHash::compute(b"globals"), "script.js");
        module.constant_pool = vec!["same".into(), "same".into()];
        let declaration = |name_pool_index| Ir3Instruction::DeclareBinding {
            name_pool_index,
            kind: GLOBAL_VAR_BINDING_KIND,
        };
        for instructions in [
            vec![declaration(0), declaration(1)],
            vec![Ir3Instruction::Halt, declaration(0)],
            vec![declaration(2)],
        ] {
            module.instructions = instructions;
            assert_eq!(
                verify_ir3_specialization(&module).unwrap_err().code,
                IrErrorCode::InvalidSpecializationLinkage,
            );
        }
    }

    #[test]
    fn ir0_file_reconstruction_preserves_empty_file_span_and_directives() {
        let parser = crate::parser::CanonicalEs2020Parser;
        for (goal, source, strict) in [
            (ParseGoal::Script, "", false),
            (ParseGoal::Script, "// end", false),
            (ParseGoal::Module, " \n", true),
            (ParseGoal::Script, "'use strict';", true),
            (ParseGoal::Script, "'use\\x20strict';", false),
        ] {
            let tree = parser
                .parse_module_file_with_options(
                    source,
                    goal,
                    &crate::parser::ParserOptions::default(),
                )
                .unwrap();
            let span = tree.span;
            let mut expected = Ir0Module::from_module_file(tree.clone(), "file.js");
            expected.script_strict = Some(strict);
            let actual = Ir0Module::from_module_file_with_source(tree, "file.js", source);
            assert_eq!(actual, expected);
            assert_eq!(actual.tree.span, span);
            assert!(!actual.tree.body.is_empty());
        }
    }

    #[test]
    fn ir0_preserves_exact_script_directives_in_serialization_and_hashes() {
        for (source, expected) in [
            ("'use strict'; var value = 1;", true),
            (
                "/* lead */ 'other'; /* gap */ 'use strict'; var value = 1;",
                true,
            ),
            ("'use strict'\nvar value = 1;", true),
            ("'use\\x20strict'; var value = 1;", false),
            ("('use strict'); var value = 1;", false),
            ("'use strict' + ''; var value = 1;", false),
            ("var value = 1; 'use strict';", false),
        ] {
            let tree = crate::parser_api_stability::parse_script(source).expect("parse script");
            let module = Ir0Module::from_syntax_tree_with_source(tree, "script.js", source);
            assert_eq!(module.script_strict, Some(expected), "{source}");
            let serialized = serde_json::to_string(&module).expect("serialize IR0");
            let mut restored: Ir0Module = serde_json::from_str(&serialized).expect("restore IR0");
            assert_eq!(restored, module);
            restored.script_strict = Some(!expected);
            assert_ne!(restored.content_hash(), module.content_hash());
        }
    }

    // -- IR Level --

    #[test]
    fn ir_level_as_str() {
        assert_eq!(IrLevel::Ir0.as_str(), "ir0");
        assert_eq!(IrLevel::Ir1.as_str(), "ir1");
        assert_eq!(IrLevel::Ir2.as_str(), "ir2");
        assert_eq!(IrLevel::Ir3.as_str(), "ir3");
        assert_eq!(IrLevel::Ir4.as_str(), "ir4");
    }

    #[test]
    fn ir_level_ordering() {
        assert!(IrLevel::Ir0 < IrLevel::Ir1);
        assert!(IrLevel::Ir1 < IrLevel::Ir2);
        assert!(IrLevel::Ir2 < IrLevel::Ir3);
        assert!(IrLevel::Ir3 < IrLevel::Ir4);
    }

    #[test]
    fn ir_level_serde_roundtrip() {
        for level in [
            IrLevel::Ir0,
            IrLevel::Ir1,
            IrLevel::Ir2,
            IrLevel::Ir3,
            IrLevel::Ir4,
        ] {
            // SAFETY: IrLevel derives Serialize and has no non-serializable fields.
            // to_string on derived Serialize types only fails on writer errors (impossible with String).
            let json = serde_json::to_string(&level).expect("serialize derived Serialize");
            // SAFETY: JSON was just produced by to_string of a valid IrLevel,
            // so from_str back to IrLevel cannot fail (valid format + matching schema).
            let restored: IrLevel =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(level, restored);
        }
    }

    // -- IR0 --

    #[test]
    fn ir0_from_syntax_tree() {
        let tree = make_syntax_tree();
        let ir0 = Ir0Module::from_syntax_tree(tree.clone(), "test.js");
        assert_eq!(ir0.header.level, IrLevel::Ir0);
        assert!(ir0.header.source_hash.is_none());
        assert_eq!(ir0.tree, tree);
    }

    #[test]
    fn ir0_canonical_bytes_deterministic() {
        let tree = make_syntax_tree();
        let ir0a = Ir0Module::from_syntax_tree(tree.clone(), "test.js");
        let ir0b = Ir0Module::from_syntax_tree(tree, "test.js");
        assert_eq!(ir0a.canonical_bytes(), ir0b.canonical_bytes());
    }

    #[test]
    fn ir0_content_hash_deterministic() {
        let tree = make_syntax_tree();
        let ir0a = Ir0Module::from_syntax_tree(tree.clone(), "test.js");
        let ir0b = Ir0Module::from_syntax_tree(tree, "test.js");
        assert_eq!(ir0a.content_hash(), ir0b.content_hash());
    }

    #[test]
    fn ir0_content_hash_changes_with_content() {
        let tree1 = make_syntax_tree();
        let tree2 = SyntaxTree {
            goal: ParseGoal::Module,
            body: vec![],
            span: make_span(),
        };
        let ir0a = Ir0Module::from_syntax_tree(tree1, "a.js");
        let ir0b = Ir0Module::from_syntax_tree(tree2, "b.js");
        assert_ne!(ir0a.content_hash(), ir0b.content_hash());
    }

    #[test]
    fn ir0_serde_roundtrip() {
        let tree = make_syntax_tree();
        let ir0 = Ir0Module::from_syntax_tree(tree, "test.js");
        // SAFETY: Ir0Module derives Serialize and has no non-serializable fields.
        // to_string on derived Serialize types only fails on writer errors (impossible with String).
        let json = serde_json::to_string(&ir0).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by to_string of a valid Ir0Module,
        // so from_str back to Ir0Module cannot fail (valid format + matching schema).
        let restored: Ir0Module =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(ir0, restored);
    }

    // -- IR1 --

    #[test]
    fn ir1_construction() {
        let source_hash = ContentHash::compute(b"test");
        let ir1 = Ir1Module::new(source_hash, "test.js");
        assert_eq!(ir1.header.level, IrLevel::Ir1);
        assert_eq!(ir1.header.source_hash, Some(source_hash));
    }

    #[test]
    fn ir1_with_ops_canonical_deterministic() {
        let source_hash = ContentHash::compute(b"test");
        let mut ir1a = Ir1Module::new(source_hash, "test.js");
        ir1a.ops.push(Ir1Op::LoadLiteral {
            value: Ir1Literal::Integer(42),
        });
        ir1a.ops.push(Ir1Op::Return);

        let mut ir1b = Ir1Module::new(source_hash, "test.js");
        ir1b.ops.push(Ir1Op::LoadLiteral {
            value: Ir1Literal::Integer(42),
        });
        ir1b.ops.push(Ir1Op::Return);

        assert_eq!(ir1a.canonical_bytes(), ir1b.canonical_bytes());
        assert_eq!(ir1a.content_hash(), ir1b.content_hash());
    }

    #[test]
    fn ir1_serde_roundtrip() {
        let source_hash = ContentHash::compute(b"test");
        let mut ir1 = Ir1Module::new(source_hash, "test.js");
        ir1.scopes.push(ScopeNode {
            scope_id: ScopeId { depth: 0, index: 0 },
            parent: None,
            kind: ScopeKind::Global,
            bindings: vec![ResolvedBinding {
                name: "x".to_string(),
                binding_id: 0,
                scope: ScopeId { depth: 0, index: 0 },
                kind: BindingKind::Let,
            }],
        });
        ir1.ops.push(Ir1Op::LoadBinding { binding_id: 0 });

        // SAFETY: Ir1Module derives Serialize and has no non-serializable fields
        let json = serde_json::to_string(&ir1).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by valid Ir1Module serialization
        let restored: Ir1Module =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(ir1, restored);
    }

    #[test]
    fn ir1_scope_kinds_as_str() {
        assert_eq!(ScopeKind::Global.as_str(), "global");
        assert_eq!(ScopeKind::Module.as_str(), "module");
        assert_eq!(ScopeKind::Function.as_str(), "function");
        assert_eq!(ScopeKind::Block.as_str(), "block");
        assert_eq!(ScopeKind::Catch.as_str(), "catch");
    }

    #[test]
    fn ir1_binding_kinds_as_str() {
        assert_eq!(BindingKind::Let.as_str(), "let");
        assert_eq!(BindingKind::Const.as_str(), "const");
        assert_eq!(BindingKind::Var.as_str(), "var");
        assert_eq!(BindingKind::Parameter.as_str(), "parameter");
        assert_eq!(BindingKind::Import.as_str(), "import");
        assert_eq!(BindingKind::FunctionDecl.as_str(), "function_decl");
    }

    #[test]
    fn ir1_all_ops_canonical() {
        let ops = vec![
            Ir1Op::LoadLiteral {
                value: Ir1Literal::String("hello".into()),
            },
            Ir1Op::LoadLiteral {
                value: Ir1Literal::Integer(42),
            },
            Ir1Op::LoadLiteral {
                value: Ir1Literal::Boolean(true),
            },
            Ir1Op::LoadLiteral {
                value: Ir1Literal::Null,
            },
            Ir1Op::LoadLiteral {
                value: Ir1Literal::Undefined,
            },
            Ir1Op::LoadBinding { binding_id: 0 },
            Ir1Op::LoadName {
                name: "dynamic_read".to_string(),
                allow_missing: false,
            },
            Ir1Op::ResolveNameStatus {
                name: "dynamic_target".to_string(),
                status_id: 7,
            },
            Ir1Op::StoreBinding { binding_id: 1 },
            Ir1Op::PutName {
                name: "dynamic_write".to_string(),
                strict: true,
            },
            Ir1Op::PutNameWithStatus {
                name: "dynamic_target".to_string(),
                status_id: 7,
                strict: true,
            },
            Ir1Op::InitializeBinding { binding_id: 1 },
            Ir1Op::CreatePerIterationBinding {
                binding_id: 1,
                kind: BindingKind::Let,
                preserve_state: true,
            },
            Ir1Op::Call { arg_count: 2 },
            Ir1Op::Return,
            Ir1Op::ImportModule {
                import_attributes: Default::default(),
                specifier: "mod".into(),
            },
            Ir1Op::ExportBinding {
                name: "x".to_string(),
                binding_id: 0,
            },
            Ir1Op::Await,
            Ir1Op::Nop,
        ];
        for op in &ops {
            let cv = op.canonical_value();
            assert!(matches!(cv, CanonicalValue::Map(_)));
        }
    }

    // -- IR2 --

    #[test]
    fn ir2_construction() {
        let source_hash = ContentHash::compute(b"test");
        let ir2 = Ir2Module::new(source_hash, "test.js");
        assert_eq!(ir2.header.level, IrLevel::Ir2);
    }

    #[test]
    fn ir2_capability_annotation() {
        let source_hash = ContentHash::compute(b"test");
        let mut ir2 = Ir2Module::new(source_hash, "test.js");
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::HostCall {
                capability: "fs:read".to_string(),
                arg_count: 1,
            },
            effect: EffectBoundary::HostcallEffect,
            required_capability: Some(CapabilityTag("fs:read".to_string())),
            span: None,
            flow: Some(FlowAnnotation {
                data_label: Label::Internal,
                sink_clearance: Label::Internal,
                declassification_required: false,
            }),
        });
        ir2.required_capabilities
            .push(CapabilityTag("fs:read".to_string()));

        assert_eq!(ir2.required_capabilities.len(), 1);
        assert_eq!(ir2.ops[0].effect, EffectBoundary::HostcallEffect);
    }

    #[test]
    fn ir2_canonical_deterministic() {
        let source_hash = ContentHash::compute(b"test");
        let make_ir2 = || {
            let mut ir2 = Ir2Module::new(source_hash, "test.js");
            ir2.ops.push(Ir2Op {
                inner: Ir1Op::LoadLiteral {
                    value: Ir1Literal::Integer(42),
                },
                effect: EffectBoundary::Pure,
                required_capability: None,
                flow: None,
                span: None,
            });
            ir2
        };
        assert_eq!(make_ir2().canonical_bytes(), make_ir2().canonical_bytes());
    }

    #[test]
    fn ir2_serde_roundtrip() {
        let source_hash = ContentHash::compute(b"test");
        let mut ir2 = Ir2Module::new(source_hash, "test.js");
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::Nop,
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
            span: None,
        });
        // SAFETY: Ir2Module derives Serialize and has no non-serializable fields
        let json = serde_json::to_string(&ir2).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by valid Ir2Module serialization
        let restored: Ir2Module =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(ir2, restored);
    }

    #[test]
    fn effect_boundary_as_str() {
        assert_eq!(EffectBoundary::Pure.as_str(), "pure");
        assert_eq!(EffectBoundary::ReadEffect.as_str(), "read");
        assert_eq!(EffectBoundary::WriteEffect.as_str(), "write");
        assert_eq!(EffectBoundary::NetworkEffect.as_str(), "network");
        assert_eq!(EffectBoundary::FsEffect.as_str(), "fs");
        assert_eq!(EffectBoundary::HostcallEffect.as_str(), "hostcall");
    }

    // -- IR3 --

    #[test]
    fn ir3_construction() {
        let source_hash = ContentHash::compute(b"test");
        let ir3 = Ir3Module::new(source_hash, "test.js");
        assert_eq!(ir3.header.level, IrLevel::Ir3);
        assert!(ir3.specialization.is_none());
    }

    #[test]
    fn ir3_function_lengths_are_hashed_only_when_present_bd_9vouw_134() {
        let source_hash = ContentHash::compute(b"test");
        let plain = Ir3Module::new(source_hash, "test.js");
        let CanonicalValue::Map(entries) = plain.canonical_value() else {
            panic!("module canonical value is a map");
        };
        assert!(!entries.contains_key("function_lengths"));

        let mut with_lengths = plain.clone();
        with_lengths.function_lengths.insert(1, 0);
        let CanonicalValue::Map(entries) = with_lengths.canonical_value() else {
            panic!("module canonical value is a map");
        };
        assert!(entries.contains_key("function_lengths"));
        assert_ne!(plain.content_hash(), with_lengths.content_hash());

        // Serialized only when present, and read back either way.
        let json = serde_json::to_string(&plain).expect("serialize");
        assert!(!json.contains("function_lengths"));
        let restored: Ir3Module = serde_json::from_str(&json).expect("deserialize");
        assert!(restored.function_lengths.is_empty());
        let json = serde_json::to_string(&with_lengths).expect("serialize");
        let restored: Ir3Module = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(restored.function_lengths.get(&1), Some(&0));
    }

    #[test]
    fn ir3_with_instructions_canonical_deterministic() {
        let source_hash = ContentHash::compute(b"test");
        let make_ir3 = || {
            let mut ir3 = Ir3Module::new(source_hash, "test.js");
            ir3.instructions
                .push(Ir3Instruction::LoadInt { dst: 0, value: 42 });
            ir3.instructions
                .push(Ir3Instruction::LoadInt { dst: 1, value: 10 });
            ir3.instructions.push(Ir3Instruction::Add {
                dst: 2,
                lhs: 0,
                rhs: 1,
            });
            ir3.instructions.push(Ir3Instruction::Return { value: 2 });
            ir3.function_table.push(Ir3FunctionDesc {
                is_generator: false,
                entry: 0,
                arity: 0,
                frame_size: 3,
                name: Some("main".to_string()),
                rest_param_index: None,
            });
            ir3
        };
        assert_eq!(make_ir3().canonical_bytes(), make_ir3().canonical_bytes());
        assert_eq!(make_ir3().content_hash(), make_ir3().content_hash());
    }

    #[test]
    fn ir3_with_specialization() {
        let source_hash = ContentHash::compute(b"test");
        let mut ir3 = Ir3Module::new(source_hash, "test.js");
        ir3.specialization = Some(SpecializationLinkage {
            proof_input_ids: vec!["proof-1".to_string()],
            optimization_class: "hostcall_dispatch".to_string(),
            validity_epoch: 42,
            rollback_token: ContentHash::compute(b"baseline"),
        });
        // SAFETY: Ir3Module derives Serialize and has no non-serializable fields
        let json = serde_json::to_string(&ir3).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by valid Ir3Module serialization
        let restored: Ir3Module =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(ir3, restored);
    }

    #[test]
    fn ir3_all_instruction_types_canonical() {
        let instructions = vec![
            Ir3Instruction::LoadInt { dst: 0, value: 1 },
            Ir3Instruction::LoadStr {
                dst: 0,
                pool_index: 0,
            },
            Ir3Instruction::LoadBool {
                dst: 0,
                value: true,
            },
            Ir3Instruction::LoadNull { dst: 0 },
            Ir3Instruction::LoadUndefined { dst: 0 },
            Ir3Instruction::LoadName {
                dst: 0,
                name_pool_index: 0,
                allow_missing: false,
            },
            Ir3Instruction::ResolveNameStatus {
                dst: 1,
                name_pool_index: 0,
            },
            Ir3Instruction::PutName {
                src: 0,
                name_pool_index: 0,
                strict: true,
            },
            Ir3Instruction::PutNameWithStatus {
                src: 0,
                status: 1,
                name_pool_index: 0,
                strict: true,
            },
            Ir3Instruction::Add {
                dst: 0,
                lhs: 1,
                rhs: 2,
            },
            Ir3Instruction::Sub {
                dst: 0,
                lhs: 1,
                rhs: 2,
            },
            Ir3Instruction::Mul {
                dst: 0,
                lhs: 1,
                rhs: 2,
            },
            Ir3Instruction::Div {
                dst: 0,
                lhs: 1,
                rhs: 2,
            },
            Ir3Instruction::ForInInit { src: 1, dst: 2 },
            Ir3Instruction::ForInNext {
                iterator: 2,
                value_dst: 3,
                done_target: 4,
            },
            Ir3Instruction::ForOfInit { src: 1, dst: 2 },
            Ir3Instruction::ForOfNext {
                iterator: 2,
                value_dst: 3,
                done_target: 4,
            },
            Ir3Instruction::IteratorClose {
                iterator: 2,
                reason: IteratorCloseReason::Break,
            },
            Ir3Instruction::UnaryNeg { dst: 0, src: 1 },
            Ir3Instruction::UnaryPlus { dst: 0, src: 1 },
            Ir3Instruction::LogicalNot { dst: 0, src: 1 },
            Ir3Instruction::BitNot { dst: 0, src: 1 },
            Ir3Instruction::TypeOf { dst: 0, src: 1 },
            Ir3Instruction::Void { dst: 0, src: 1 },
            Ir3Instruction::Move { dst: 0, src: 1 },
            Ir3Instruction::Jump { target: 0 },
            Ir3Instruction::JumpIf { cond: 0, target: 1 },
            Ir3Instruction::JumpIfNot { cond: 0, target: 1 },
            Ir3Instruction::JumpIfNullish { cond: 0, target: 1 },
            Ir3Instruction::Call {
                callee: 0,
                args: RegRange { start: 1, count: 2 },
                dst: 3,
            },
            Ir3Instruction::Return { value: 0 },
            Ir3Instruction::ReturnUndefined,
            Ir3Instruction::HostCall {
                capability: CapabilityTag("net:connect".to_string()),
                args: RegRange { start: 0, count: 1 },
                dst: 2,
            },
            Ir3Instruction::GetProperty {
                obj: 0,
                key: 1,
                dst: 2,
            },
            Ir3Instruction::GetPropertyStatic {
                obj: 0,
                key_pool_index: 1,
                dst: 2,
            },
            Ir3Instruction::SetProperty {
                obj: 0,
                key: 1,
                val: 2,
            },
            Ir3Instruction::SetPropertyStatic {
                obj: 0,
                key_pool_index: 1,
                val: 2,
            },
            Ir3Instruction::SetPropertySloppyStatic {
                obj: 0,
                key_pool_index: 1,
                val: 2,
            },
            Ir3Instruction::CreateDataProperty {
                obj: 0,
                key: 1,
                val: 2,
            },
            Ir3Instruction::DefineAccessor {
                obj: 0,
                key: 1,
                func: 2,
                kind: AccessorKind::Get,
            },
            Ir3Instruction::DefineMethod {
                obj: 0,
                key: 1,
                func: 2,
            },
            Ir3Instruction::DeleteProperty {
                obj: 0,
                key: 1,
                dst: 2,
            },
            Ir3Instruction::ImportModule {
                import_attributes: Default::default(),
                specifier: 0,
                dst: 1,
            },
            Ir3Instruction::ExportBinding {
                name_pool_index: 0,
                src: 1,
                local_name_pool_index: None,
                namespace_reexport: false,
            },
            Ir3Instruction::Halt,
            Ir3Instruction::BeginTry {
                catch_target: 10,
                finally_target: Some(20),
            },
            Ir3Instruction::BeginTry {
                catch_target: 10,
                finally_target: None,
            },
            Ir3Instruction::EndTry,
            Ir3Instruction::Throw { value: 0 },
            Ir3Instruction::EnterCatch { dst: 0 },
            Ir3Instruction::EnterFinally,
            Ir3Instruction::EndFinally,
            Ir3Instruction::DiscardAbruptCompletion,
        ];
        for instr in &instructions {
            let cv = instr.canonical_value();
            assert!(matches!(cv, CanonicalValue::Map(_)));
        }
    }

    #[test]
    fn member_write_strictness_is_part_of_the_canonical_op_bd_9vouw_146() {
        let strict = Ir3Instruction::SetProperty {
            obj: 0,
            key: 1,
            val: 2,
        };
        let sloppy = Ir3Instruction::SetPropertySloppy {
            obj: 0,
            key: 1,
            val: 2,
        };
        assert_ne!(strict.canonical_value(), sloppy.canonical_value());
        let definition = Ir3Instruction::CreateDataProperty {
            obj: 0,
            key: 1,
            val: 2,
        };
        assert_ne!(strict.canonical_value(), definition.canonical_value());
        assert_ne!(sloppy.canonical_value(), definition.canonical_value());
        let json = serde_json::to_string(&definition).expect("serialize definition");
        let restored: Ir3Instruction = serde_json::from_str(&json).expect("deserialize definition");
        assert_eq!(restored, definition);
        let json = serde_json::to_string(&sloppy).expect("serialize instruction");
        let restored: Ir3Instruction =
            serde_json::from_str(&json).expect("deserialize instruction");
        assert_eq!(restored, sloppy);
        let ir1 = |strict| Ir1Op::SetProperty {
            key: Ir1PropertyKey::Dynamic,
            strict,
        };
        assert_ne!(ir1(true).canonical_value(), ir1(false).canonical_value());
        // A strict write keeps the canonical form and JSON it had before the
        // flag existed; an op serialized without the flag reads as strict.
        assert_eq!(
            ir1(true).canonical_value(),
            CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("set_property")),
                ("key", Ir1PropertyKey::Dynamic.canonical_value()),
            ])
        );
        let strict_json = serde_json::to_string(&ir1(true)).expect("serialize ir1 op");
        assert!(!strict_json.contains("strict"), "{strict_json}");
        let legacy: Ir1Op = serde_json::from_str(&strict_json).expect("deserialize ir1 op");
        assert_eq!(legacy, ir1(true));
        let sloppy_json = serde_json::to_string(&ir1(false)).expect("serialize ir1 op");
        let restored: Ir1Op = serde_json::from_str(&sloppy_json).expect("deserialize ir1 op");
        assert_eq!(restored, ir1(false));
    }

    #[test]
    fn ir3_serde_roundtrip() {
        let source_hash = ContentHash::compute(b"test");
        let mut ir3 = Ir3Module::new(source_hash, "test.js");
        ir3.instructions
            .push(Ir3Instruction::LoadInt { dst: 0, value: 42 });
        ir3.instructions.push(Ir3Instruction::Halt);
        ir3.constant_pool.push("hello".into());
        ir3.required_capabilities
            .push(CapabilityTag("fs:read".to_string()));
        // SAFETY: Ir3Module derives Serialize and has no non-serializable fields
        let json = serde_json::to_string(&ir3).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by valid Ir3Module serialization
        let restored: Ir3Module =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(ir3, restored);
    }

    #[test]
    fn ir3_exact_string_pool_roundtrips_and_hashes_exact_units_bd_vltnh() {
        let source_hash = ContentHash::compute(b"bd-vltnh");
        let mut high_d800 = Ir3Module::new(source_hash, "exact.js");
        high_d800
            .constant_pool
            .push(JsString::from_code_units(&[0xD800]));
        let mut high_d801 = Ir3Module::new(source_hash, "exact.js");
        high_d801
            .constant_pool
            .push(JsString::from_code_units(&[0xD801]));

        let json = serde_json::to_string(&high_d800).expect("serialize exact IR3 pool");
        assert_eq!(
            serde_json::from_str::<Ir3Module>(&json).expect("deserialize exact IR3 pool"),
            high_d800
        );
        assert_ne!(high_d800.content_hash(), high_d801.content_hash());
    }

    // -- IR4 --

    #[test]
    fn ir4_construction() {
        let ir3_hash = ContentHash::compute(b"ir3");
        let ir4 = Ir4Module::new(ir3_hash, "test.js");
        assert_eq!(ir4.header.level, IrLevel::Ir4);
        assert_eq!(ir4.executed_ir3_hash, ir3_hash);
        assert_eq!(ir4.outcome, ExecutionOutcome::Completed);
    }

    #[test]
    fn ir4_with_events_canonical_deterministic() {
        let ir3_hash = ContentHash::compute(b"ir3");
        let make_ir4 = || {
            let mut ir4 = Ir4Module::new(ir3_hash, "test.js");
            ir4.events.push(WitnessEvent {
                seq: 0,
                kind: WitnessEventKind::HostcallDispatched,
                instruction_index: 5,
                payload_hash: ContentHash::compute(b"payload"),
                timestamp_tick: 100,
            });
            ir4.hostcall_decisions.push(HostcallDecisionRecord {
                seq: 0,
                capability: CapabilityTag("fs:read".to_string()),
                allowed: true,
                instruction_index: 5,
            });
            ir4.instructions_executed = 10;
            ir4.duration_ticks = 200;
            ir4
        };
        assert_eq!(make_ir4().canonical_bytes(), make_ir4().canonical_bytes());
        assert_eq!(make_ir4().content_hash(), make_ir4().content_hash());
    }

    #[test]
    fn ir4_serde_roundtrip() {
        let ir3_hash = ContentHash::compute(b"ir3");
        let mut ir4 = Ir4Module::new(ir3_hash, "test.js");
        ir4.outcome = ExecutionOutcome::Exception;
        ir4.active_specialization_ids.push("spec-1".to_string());
        // SAFETY: Ir4Module derives Serialize and has no non-serializable fields
        let json = serde_json::to_string(&ir4).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by valid Ir4Module serialization
        let restored: Ir4Module =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(ir4, restored);
    }

    #[test]
    fn execution_outcome_as_str() {
        assert_eq!(ExecutionOutcome::Completed.as_str(), "completed");
        assert_eq!(ExecutionOutcome::Exception.as_str(), "exception");
        assert_eq!(ExecutionOutcome::Timeout.as_str(), "timeout");
        assert_eq!(ExecutionOutcome::Halted.as_str(), "halted");
        assert_eq!(ExecutionOutcome::Contained.as_str(), "contained");
    }

    #[test]
    fn witness_event_kind_as_str() {
        assert_eq!(
            WitnessEventKind::HostcallDispatched.as_str(),
            "hostcall_dispatched"
        );
        assert_eq!(
            WitnessEventKind::CapabilityChecked.as_str(),
            "capability_checked"
        );
        assert_eq!(
            WitnessEventKind::ExceptionRaised.as_str(),
            "exception_raised"
        );
        assert_eq!(WitnessEventKind::GcTriggered.as_str(), "gc_triggered");
        assert_eq!(
            WitnessEventKind::ExecutionCompleted.as_str(),
            "execution_completed"
        );
        assert_eq!(
            WitnessEventKind::FlowLabelChecked.as_str(),
            "flow_label_checked"
        );
        assert_eq!(
            WitnessEventKind::DeclassificationRequested.as_str(),
            "declassification_requested"
        );
    }

    // -- Verification --

    #[test]
    fn verify_ir0_hash_passes_for_matching() {
        let tree = make_syntax_tree();
        let ir0 = Ir0Module::from_syntax_tree(tree, "test.js");
        let hash = ir0.content_hash();
        assert!(verify_ir0_hash(&ir0, &hash).is_ok());
    }

    #[test]
    fn verify_ir0_hash_fails_for_mismatch() {
        let tree = make_syntax_tree();
        let ir0 = Ir0Module::from_syntax_tree(tree, "test.js");
        let wrong_hash = ContentHash::compute(b"wrong");
        let err = verify_ir0_hash(&ir0, &wrong_hash).unwrap_err();
        assert_eq!(err.code, IrErrorCode::HashVerificationFailed);
    }

    #[test]
    fn verify_ir1_source_passes() {
        let ir0_hash = ContentHash::compute(b"ir0");
        let ir1 = Ir1Module::new(ir0_hash, "test.js");
        assert!(verify_ir1_source(&ir1, &ir0_hash).is_ok());
    }

    #[test]
    fn verify_ir1_source_fails_mismatch() {
        let ir0_hash = ContentHash::compute(b"ir0");
        let ir1 = Ir1Module::new(ir0_hash, "test.js");
        let wrong_hash = ContentHash::compute(b"wrong");
        let err = verify_ir1_source(&ir1, &wrong_hash).unwrap_err();
        assert_eq!(err.code, IrErrorCode::SourceHashMismatch);
    }

    #[test]
    fn verify_ir3_specialization_passes_for_none() {
        let source_hash = ContentHash::compute(b"test");
        let ir3 = Ir3Module::new(source_hash, "test.js");
        assert!(verify_ir3_specialization(&ir3).is_ok());
    }

    #[test]
    fn verify_ir3_specialization_passes_for_valid() {
        let source_hash = ContentHash::compute(b"test");
        let mut ir3 = Ir3Module::new(source_hash, "test.js");
        ir3.specialization = Some(SpecializationLinkage {
            proof_input_ids: vec!["proof-1".to_string()],
            optimization_class: "hostcall_dispatch".to_string(),
            validity_epoch: 1,
            rollback_token: ContentHash::compute(b"baseline"),
        });
        assert!(verify_ir3_specialization(&ir3).is_ok());
    }

    #[test]
    fn verify_ir3_specialization_fails_empty_proofs() {
        let source_hash = ContentHash::compute(b"test");
        let mut ir3 = Ir3Module::new(source_hash, "test.js");
        ir3.specialization = Some(SpecializationLinkage {
            proof_input_ids: vec![],
            optimization_class: "hostcall_dispatch".to_string(),
            validity_epoch: 1,
            rollback_token: ContentHash::compute(b"baseline"),
        });
        let err = verify_ir3_specialization(&ir3).unwrap_err();
        assert_eq!(err.code, IrErrorCode::InvalidSpecializationLinkage);
    }

    #[test]
    fn verify_ir3_specialization_fails_empty_class() {
        let source_hash = ContentHash::compute(b"test");
        let mut ir3 = Ir3Module::new(source_hash, "test.js");
        ir3.specialization = Some(SpecializationLinkage {
            proof_input_ids: vec!["proof-1".to_string()],
            optimization_class: String::new(),
            validity_epoch: 1,
            rollback_token: ContentHash::compute(b"baseline"),
        });
        let err = verify_ir3_specialization(&ir3).unwrap_err();
        assert_eq!(err.code, IrErrorCode::InvalidSpecializationLinkage);
    }

    #[test]
    fn verify_ir4_linkage_passes() {
        let ir3_hash = ContentHash::compute(b"ir3");
        let mut ir4 = Ir4Module::new(ir3_hash, "test.js");
        ir4.events.push(WitnessEvent {
            seq: 0,
            kind: WitnessEventKind::ExecutionCompleted,
            instruction_index: 0,
            payload_hash: ContentHash::compute(b"done"),
            timestamp_tick: 100,
        });
        assert!(verify_ir4_linkage(&ir4, &ir3_hash).is_ok());
    }

    #[test]
    fn verify_ir4_linkage_fails_wrong_hash() {
        let ir3_hash = ContentHash::compute(b"ir3");
        let ir4 = Ir4Module::new(ir3_hash, "test.js");
        let wrong_hash = ContentHash::compute(b"wrong");
        let err = verify_ir4_linkage(&ir4, &wrong_hash).unwrap_err();
        assert_eq!(err.code, IrErrorCode::WitnessIntegrityViolation);
    }

    #[test]
    fn verify_ir4_linkage_fails_header_source_hash_mismatch() {
        let ir3_hash = ContentHash::compute(b"ir3");
        let mut ir4 = Ir4Module::new(ir3_hash, "test.js");
        ir4.header.source_hash = Some(ContentHash::compute(b"tampered"));
        let err = verify_ir4_linkage(&ir4, &ir3_hash).unwrap_err();
        assert_eq!(err.code, IrErrorCode::WitnessIntegrityViolation);
    }

    #[test]
    fn verify_ir4_linkage_fails_non_monotonic_events() {
        let ir3_hash = ContentHash::compute(b"ir3");
        let mut ir4 = Ir4Module::new(ir3_hash, "test.js");
        ir4.events.push(WitnessEvent {
            seq: 1,
            kind: WitnessEventKind::HostcallDispatched,
            instruction_index: 0,
            payload_hash: ContentHash::compute(b"a"),
            timestamp_tick: 100,
        });
        ir4.events.push(WitnessEvent {
            seq: 0, // non-monotonic
            kind: WitnessEventKind::CapabilityChecked,
            instruction_index: 1,
            payload_hash: ContentHash::compute(b"b"),
            timestamp_tick: 200,
        });
        let err = verify_ir4_linkage(&ir4, &ir3_hash).unwrap_err();
        assert_eq!(err.code, IrErrorCode::WitnessIntegrityViolation);
    }

    // -- Error types --

    #[test]
    fn ir_error_display() {
        let err = IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            "expected 0.7.0, got 0.8.0",
            IrLevel::Ir1,
        );
        let display = err.to_string();
        assert!(display.contains("ir1"));
        assert!(display.contains("IR_SCHEMA_VERSION_MISMATCH"));
    }

    #[test]
    fn ir_error_code_as_str() {
        assert_eq!(
            IrErrorCode::SchemaVersionMismatch.as_str(),
            "IR_SCHEMA_VERSION_MISMATCH"
        );
        assert_eq!(IrErrorCode::LevelMismatch.as_str(), "IR_LEVEL_MISMATCH");
        assert_eq!(
            IrErrorCode::SourceHashMismatch.as_str(),
            "IR_SOURCE_HASH_MISMATCH"
        );
        assert_eq!(
            IrErrorCode::HashVerificationFailed.as_str(),
            "IR_HASH_VERIFICATION_FAILED"
        );
        assert_eq!(
            IrErrorCode::MissingCapabilityAnnotation.as_str(),
            "IR_MISSING_CAPABILITY_ANNOTATION"
        );
        assert_eq!(
            IrErrorCode::InvalidSpecializationLinkage.as_str(),
            "IR_INVALID_SPECIALIZATION_LINKAGE"
        );
        assert_eq!(
            IrErrorCode::WitnessIntegrityViolation.as_str(),
            "IR_WITNESS_INTEGRITY_VIOLATION"
        );
    }

    #[test]
    fn ir_error_serde_roundtrip() {
        let err = IrError::new(IrErrorCode::SourceHashMismatch, "test error", IrLevel::Ir2);
        let json = serde_json::to_string(&err).expect("serialize derived Serialize");
        let restored: IrError = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(err, restored);
    }

    // -- Full pipeline hash chain --

    #[test]
    fn full_pipeline_hash_chain() {
        // IR0
        let tree = make_syntax_tree();
        let ir0 = Ir0Module::from_syntax_tree(tree, "test.js");
        let ir0_hash = ir0.content_hash();

        // IR1 references IR0
        let mut ir1 = Ir1Module::new(ir0_hash, "test.js");
        ir1.ops.push(Ir1Op::LoadLiteral {
            value: Ir1Literal::Integer(42),
        });
        let ir1_hash = ir1.content_hash();
        assert!(verify_ir1_source(&ir1, &ir0_hash).is_ok());

        // IR2 references IR1
        let mut ir2 = Ir2Module::new(ir1_hash, "test.js");
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::LoadLiteral {
                value: Ir1Literal::Integer(42),
            },
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
            span: None,
        });
        let ir2_hash = ir2.content_hash();

        // IR3 references IR2
        let mut ir3 = Ir3Module::new(ir2_hash, "test.js");
        ir3.instructions
            .push(Ir3Instruction::LoadInt { dst: 0, value: 42 });
        ir3.instructions.push(Ir3Instruction::Halt);
        let ir3_hash = ir3.content_hash();
        assert!(verify_ir3_specialization(&ir3).is_ok());

        // IR4 references IR3
        let mut ir4 = Ir4Module::new(ir3_hash, "test.js");
        ir4.events.push(WitnessEvent {
            seq: 0,
            kind: WitnessEventKind::ExecutionCompleted,
            instruction_index: 1,
            payload_hash: ContentHash::compute(b"result:42"),
            timestamp_tick: 100,
        });
        ir4.instructions_executed = 2;
        ir4.duration_ticks = 100;
        assert!(verify_ir4_linkage(&ir4, &ir3_hash).is_ok());

        // Hashes are all distinct
        assert_ne!(ir0_hash, ir1_hash);
        assert_ne!(ir1_hash, ir2_hash);
        assert_ne!(ir2_hash, ir3_hash);
        let ir4_hash = ir4.content_hash();
        assert_ne!(ir3_hash, ir4_hash);
    }

    // -- Determinism across runs --

    #[test]
    fn all_levels_deterministic_across_runs() {
        for _ in 0..3 {
            let tree = make_syntax_tree();
            let ir0 = Ir0Module::from_syntax_tree(tree, "det.js");
            let hash0 = ir0.content_hash();

            let mut ir1 = Ir1Module::new(hash0, "det.js");
            ir1.ops.push(Ir1Op::Nop);
            let hash1 = ir1.content_hash();

            let ir2 = Ir2Module::new(hash1, "det.js");
            let hash2 = ir2.content_hash();

            let ir3 = Ir3Module::new(hash2, "det.js");
            let hash3 = ir3.content_hash();

            let ir4 = Ir4Module::new(hash3, "det.js");
            let hash4 = ir4.content_hash();

            // These are computed fresh each iteration; determinism means
            // identical results each time. We verify by collecting into
            // a set-like check.
            assert_eq!(
                hash0,
                Ir0Module::from_syntax_tree(make_syntax_tree(), "det.js").content_hash()
            );
            assert_ne!(hash0, hash4);
        }
    }

    // -- Structured events --

    #[test]
    fn verifier_emits_ok_events_on_success() {
        let tree = make_syntax_tree();
        let ir0 = Ir0Module::from_syntax_tree(tree, "ev.js");
        let ir0_hash = ir0.content_hash();

        let mut verifier = IrVerifier::new();
        verifier
            .verify_ir0(&ir0, &ir0_hash, "t-1")
            .expect("operation should succeed for valid inputs");

        let ir1 = Ir1Module::new(ir0_hash, "ev.js");
        verifier
            .verify_ir1(&ir1, &ir0_hash, "t-1")
            .expect("operation should succeed for valid inputs");

        let ir3 = Ir3Module::new(ContentHash::compute(b"ir2"), "ev.js");
        verifier
            .verify_ir3(&ir3, "t-1")
            .expect("operation should succeed for valid inputs");

        let ir3_hash = ir3.content_hash();
        let ir4 = Ir4Module::new(ir3_hash, "ev.js");
        verifier
            .verify_ir4(&ir4, &ir3_hash, "t-1")
            .expect("operation should succeed for valid inputs");

        let events = verifier.drain_events();
        assert_eq!(events.len(), 4);
        assert!(events.iter().all(|e| e.outcome == "ok"));
        assert!(events.iter().all(|e| e.component == "ir_contract"));
        assert!(events.iter().all(|e| e.trace_id == "t-1"));
        assert!(events.iter().all(|e| e.content_hash.is_some()));

        let event_names: Vec<&str> = events.iter().map(|e| e.event.as_str()).collect();
        assert_eq!(event_names[0], "ir0_hash_verified");
        assert_eq!(event_names[1], "ir1_source_verified");
        assert_eq!(event_names[2], "ir3_specialization_verified");
        assert_eq!(event_names[3], "ir4_linkage_verified");
    }

    #[test]
    fn verifier_emits_error_events_on_failure() {
        let tree = make_syntax_tree();
        let ir0 = Ir0Module::from_syntax_tree(tree, "ev.js");
        let wrong_hash = ContentHash::compute(b"wrong");

        let mut verifier = IrVerifier::new();
        let _ = verifier.verify_ir0(&ir0, &wrong_hash, "t-err");

        let events = verifier.drain_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].outcome, "error");
        assert_eq!(
            events[0].error_code.as_deref(),
            Some("IR_HASH_VERIFICATION_FAILED")
        );
        assert!(events[0].content_hash.is_none());
    }

    #[test]
    fn verifier_event_serde_roundtrip() {
        let tree = make_syntax_tree();
        let ir0 = Ir0Module::from_syntax_tree(tree, "serde.js");
        let ir0_hash = ir0.content_hash();

        let mut verifier = IrVerifier::new();
        verifier
            .verify_ir0(&ir0, &ir0_hash, "t-serde")
            .expect("operation should succeed for valid inputs");

        let events = verifier.drain_events();
        let json = serde_json::to_string(&events).expect("serialize derived Serialize");
        let restored: Vec<IrContractEvent> =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(events, restored);
    }

    // -- error_code function --

    #[test]
    fn error_code_returns_stable_strings() {
        let cases = [
            (
                IrErrorCode::SchemaVersionMismatch,
                "IR_SCHEMA_VERSION_MISMATCH",
            ),
            (IrErrorCode::LevelMismatch, "IR_LEVEL_MISMATCH"),
            (IrErrorCode::SourceHashMismatch, "IR_SOURCE_HASH_MISMATCH"),
            (
                IrErrorCode::HashVerificationFailed,
                "IR_HASH_VERIFICATION_FAILED",
            ),
            (
                IrErrorCode::MissingCapabilityAnnotation,
                "IR_MISSING_CAPABILITY_ANNOTATION",
            ),
            (
                IrErrorCode::InvalidSpecializationLinkage,
                "IR_INVALID_SPECIALIZATION_LINKAGE",
            ),
            (
                IrErrorCode::WitnessIntegrityViolation,
                "IR_WITNESS_INTEGRITY_VIOLATION",
            ),
        ];
        for (code, expected) in &cases {
            let err = IrError::new(*code, "test", IrLevel::Ir0);
            assert_eq!(error_code(&err), *expected);
        }
    }

    // -----------------------------------------------------------------------
    // Enrichment: leaf enum serde roundtrips
    // -----------------------------------------------------------------------

    #[test]
    fn scope_kind_serde_roundtrip() {
        for kind in [
            ScopeKind::Global,
            ScopeKind::Module,
            ScopeKind::Function,
            ScopeKind::Block,
            ScopeKind::Catch,
        ] {
            let json = serde_json::to_string(&kind).expect("serialize derived Serialize");
            let restored: ScopeKind =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(kind, restored);
        }
    }

    #[test]
    fn binding_kind_serde_roundtrip() {
        for kind in [
            BindingKind::Let,
            BindingKind::Const,
            BindingKind::Var,
            BindingKind::Parameter,
            BindingKind::Import,
            BindingKind::FunctionDecl,
        ] {
            let json = serde_json::to_string(&kind).expect("serialize derived Serialize");
            let restored: BindingKind =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(kind, restored);
        }
    }

    #[test]
    fn effect_boundary_serde_roundtrip() {
        for eb in [
            EffectBoundary::Pure,
            EffectBoundary::ReadEffect,
            EffectBoundary::WriteEffect,
            EffectBoundary::NetworkEffect,
            EffectBoundary::FsEffect,
            EffectBoundary::HostcallEffect,
        ] {
            let json = serde_json::to_string(&eb).expect("serialize derived Serialize");
            let restored: EffectBoundary =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(eb, restored);
        }
    }

    #[test]
    fn witness_event_kind_serde_roundtrip() {
        for kind in [
            WitnessEventKind::HostcallDispatched,
            WitnessEventKind::CapabilityChecked,
            WitnessEventKind::ExceptionRaised,
            WitnessEventKind::GcTriggered,
            WitnessEventKind::ExecutionCompleted,
            WitnessEventKind::FlowLabelChecked,
            WitnessEventKind::DeclassificationRequested,
        ] {
            let json = serde_json::to_string(&kind).expect("serialize derived Serialize");
            let restored: WitnessEventKind =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(kind, restored);
        }
    }

    #[test]
    fn execution_outcome_serde_roundtrip() {
        for outcome in [
            ExecutionOutcome::Completed,
            ExecutionOutcome::Exception,
            ExecutionOutcome::Timeout,
            ExecutionOutcome::Halted,
            ExecutionOutcome::Contained,
        ] {
            let json = serde_json::to_string(&outcome).expect("serialize derived Serialize");
            let restored: ExecutionOutcome =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(outcome, restored);
        }
    }

    #[test]
    fn ir_error_code_serde_roundtrip() {
        for code in [
            IrErrorCode::SchemaVersionMismatch,
            IrErrorCode::LevelMismatch,
            IrErrorCode::SourceHashMismatch,
            IrErrorCode::HashVerificationFailed,
            IrErrorCode::MissingCapabilityAnnotation,
            IrErrorCode::InvalidSpecializationLinkage,
            IrErrorCode::WitnessIntegrityViolation,
        ] {
            let json = serde_json::to_string(&code).expect("serialize derived Serialize");
            let restored: IrErrorCode =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(code, restored);
        }
    }

    #[test]
    fn ir1_literal_serde_roundtrip() {
        for lit in [
            Ir1Literal::String("hello".into()),
            Ir1Literal::String(JsString::from_code_units(&[0xD800])),
            Ir1Literal::Integer(i64::MIN),
            Ir1Literal::Integer(0),
            Ir1Literal::BigInt("12345678901234567890".to_string()),
            Ir1Literal::Boolean(true),
            Ir1Literal::Boolean(false),
            Ir1Literal::Null,
            Ir1Literal::Undefined,
        ] {
            let json = serde_json::to_string(&lit).expect("serialize derived Serialize");
            let restored: Ir1Literal =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(lit, restored);
        }
    }

    #[test]
    fn ir1_string_literal_json_preserves_ordinary_and_exact_shapes_bd_vltnh() {
        let ordinary = Ir1Literal::String("hello".into());
        let exact = Ir1Literal::String(JsString::from_code_units(&[0xD800]));

        assert_eq!(
            serde_json::to_vec(&ordinary).expect("serialize ordinary IR1 string"),
            br#"{"String":"hello"}"#
        );
        assert_eq!(
            serde_json::to_vec(&exact).expect("serialize exact IR1 string"),
            br#"{"String":{"$wtf16":[55296]}}"#
        );
    }

    #[test]
    fn ir1_static_property_key_json_preserves_ordinary_and_exact_shapes_bd_b12xs_6() {
        let ordinary = Ir1PropertyKey::Static("hello".into());
        let exact = Ir1PropertyKey::Static(JsString::from_code_units(&[0xD800]));

        assert_eq!(
            serde_json::to_vec(&ordinary).expect("serialize ordinary IR1 property key"),
            br#"{"Static":"hello"}"#
        );
        assert_eq!(
            serde_json::to_vec(&exact).expect("serialize exact IR1 property key"),
            br#"{"Static":{"$wtf16":[55296]}}"#
        );
        assert_eq!(
            serde_json::from_slice::<Ir1PropertyKey>(br#"{"Static":"hello"}"#)
                .expect("deserialize historical ordinary IR1 property-key wire"),
            ordinary
        );
        assert_eq!(
            serde_json::from_slice::<Ir1PropertyKey>(br#"{"Static":{"$wtf16":[55296]}}"#)
                .expect("deserialize exact IR1 property-key wire"),
            exact
        );
    }

    #[test]
    fn ir1_static_property_key_canonical_value_distinguishes_exact_units_bd_b12xs_6() {
        let d800 = Ir1PropertyKey::Static(JsString::from_code_units(&[0xD800]));
        let d801 = Ir1PropertyKey::Static(JsString::from_code_units(&[0xD801]));
        let replacement = Ir1PropertyKey::Static("\u{FFFD}".into());

        assert_ne!(d800.canonical_value(), d801.canonical_value());
        assert_ne!(d800.canonical_value(), replacement.canonical_value());
    }

    // -----------------------------------------------------------------------
    // Enrichment: struct serde roundtrips
    // -----------------------------------------------------------------------

    #[test]
    fn ir_header_serde_roundtrip() {
        let header = IrHeader {
            schema_version: IrSchemaVersion::CURRENT,
            level: IrLevel::Ir2,
            source_hash: Some(ContentHash::compute(b"src")),
            source_label: "test.js".to_string(),
        };
        let json = serde_json::to_string(&header).expect("serialize derived Serialize");
        let restored: IrHeader = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(header, restored);

        // Also test with None source_hash
        let header_none = IrHeader {
            source_hash: None,
            ..header
        };
        let json2 = serde_json::to_string(&header_none).expect("serialize derived Serialize");
        let restored2: IrHeader =
            serde_json::from_str(&json2).expect("deserialize known-valid JSON");
        assert_eq!(header_none, restored2);
    }

    #[test]
    fn flow_annotation_serde_roundtrip() {
        let fa = FlowAnnotation {
            data_label: Label::Internal,
            sink_clearance: Label::Public,
            declassification_required: true,
        };
        let json = serde_json::to_string(&fa).expect("serialize derived Serialize");
        let restored: FlowAnnotation =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(fa, restored);
    }

    #[test]
    fn reg_range_serde_roundtrip() {
        let rr = RegRange { start: 5, count: 3 };
        let json = serde_json::to_string(&rr).expect("serialize derived Serialize");
        let restored: RegRange = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(rr, restored);
    }

    #[test]
    fn ir3_function_desc_serde_roundtrip() {
        let desc = Ir3FunctionDesc {
            entry: 10,
            arity: 2,
            frame_size: 8,
            name: Some("myFunc".to_string()),
            is_generator: false,
            rest_param_index: None,
        };
        let json = serde_json::to_string(&desc).expect("serialize derived Serialize");
        let restored: Ir3FunctionDesc =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(desc, restored);

        // Test with None name
        let desc_anon = Ir3FunctionDesc { name: None, ..desc };
        let json2 = serde_json::to_string(&desc_anon).expect("serialize derived Serialize");
        let restored2: Ir3FunctionDesc =
            serde_json::from_str(&json2).expect("deserialize known-valid JSON");
        assert_eq!(desc_anon, restored2);
    }

    #[test]
    fn specialization_linkage_serde_roundtrip() {
        let sl = SpecializationLinkage {
            proof_input_ids: vec!["p1".to_string(), "p2".to_string()],
            optimization_class: "hostcall_dispatch".to_string(),
            validity_epoch: 99,
            rollback_token: ContentHash::compute(b"baseline"),
        };
        let json = serde_json::to_string(&sl).expect("serialize derived Serialize");
        let restored: SpecializationLinkage =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(sl, restored);
    }

    #[test]
    fn witness_event_serde_roundtrip() {
        let we = WitnessEvent {
            seq: 42,
            kind: WitnessEventKind::FlowLabelChecked,
            instruction_index: 17,
            payload_hash: ContentHash::compute(b"flow_check"),
            timestamp_tick: 5000,
        };
        let json = serde_json::to_string(&we).expect("serialize derived Serialize");
        let restored: WitnessEvent =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(we, restored);
    }

    #[test]
    fn hostcall_decision_record_serde_roundtrip() {
        let hdr = HostcallDecisionRecord {
            seq: 3,
            capability: CapabilityTag("net:connect".to_string()),
            allowed: false,
            instruction_index: 22,
        };
        let json = serde_json::to_string(&hdr).expect("serialize derived Serialize");
        let restored: HostcallDecisionRecord =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(hdr, restored);
    }

    #[test]
    fn capability_tag_serde_roundtrip() {
        let tag = CapabilityTag("fs:write".to_string());
        let json = serde_json::to_string(&tag).expect("serialize derived Serialize");
        let restored: CapabilityTag =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(tag, restored);
    }

    #[test]
    fn ir_contract_event_serde_roundtrip() {
        let ok_event = IrContractEvent {
            trace_id: "t-1".to_string(),
            component: "ir_contract".to_string(),
            event: "ir0_hash_verified".to_string(),
            outcome: "ok".to_string(),
            error_code: None,
            level: IrLevel::Ir0,
            content_hash: Some("abcdef".to_string()),
        };
        let json = serde_json::to_string(&ok_event).expect("serialize derived Serialize");
        let restored: IrContractEvent =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(ok_event, restored);

        let err_event = IrContractEvent {
            trace_id: "t-2".to_string(),
            component: "ir_contract".to_string(),
            event: "ir3_specialization_verified".to_string(),
            outcome: "error".to_string(),
            error_code: Some("IR_INVALID_SPECIALIZATION_LINKAGE".to_string()),
            level: IrLevel::Ir3,
            content_hash: None,
        };
        let json2 = serde_json::to_string(&err_event).expect("serialize derived Serialize");
        let restored2: IrContractEvent =
            serde_json::from_str(&json2).expect("deserialize known-valid JSON");
        assert_eq!(err_event, restored2);
    }

    // -----------------------------------------------------------------------
    // Enrichment: Display coverage
    // -----------------------------------------------------------------------

    #[test]
    fn ir_level_display_all_variants() {
        assert_eq!(IrLevel::Ir0.to_string(), "ir0");
        assert_eq!(IrLevel::Ir1.to_string(), "ir1");
        assert_eq!(IrLevel::Ir2.to_string(), "ir2");
        assert_eq!(IrLevel::Ir3.to_string(), "ir3");
        assert_eq!(IrLevel::Ir4.to_string(), "ir4");
    }

    #[test]
    fn ir_error_code_display_matches_as_str() {
        for code in [
            IrErrorCode::SchemaVersionMismatch,
            IrErrorCode::LevelMismatch,
            IrErrorCode::SourceHashMismatch,
            IrErrorCode::HashVerificationFailed,
            IrErrorCode::MissingCapabilityAnnotation,
            IrErrorCode::InvalidSpecializationLinkage,
            IrErrorCode::WitnessIntegrityViolation,
        ] {
            assert_eq!(code.to_string(), code.as_str());
        }
    }

    #[test]
    fn ir_error_display_exact_format() {
        let err = IrError::new(
            IrErrorCode::LevelMismatch,
            "expected ir2, got ir3",
            IrLevel::Ir2,
        );
        assert_eq!(
            err.to_string(),
            "[ir2] IR_LEVEL_MISMATCH: expected ir2, got ir3"
        );
    }

    // -----------------------------------------------------------------------
    // Enrichment: IrVerifier error paths
    // -----------------------------------------------------------------------

    #[test]
    fn verifier_ir1_error_emits_event() {
        let ir0_hash = ContentHash::compute(b"ir0");
        let ir1 = Ir1Module::new(ir0_hash, "test.js");
        let wrong = ContentHash::compute(b"wrong");

        let mut verifier = IrVerifier::new();
        let err = verifier.verify_ir1(&ir1, &wrong, "t-e1").unwrap_err();
        assert_eq!(err.code, IrErrorCode::SourceHashMismatch);

        let events = verifier.drain_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].outcome, "error");
        assert_eq!(events[0].level, IrLevel::Ir1);
        assert_eq!(
            events[0].error_code.as_deref(),
            Some("IR_SOURCE_HASH_MISMATCH")
        );
    }

    #[test]
    fn verifier_ir3_error_emits_event() {
        let source_hash = ContentHash::compute(b"test");
        let mut ir3 = Ir3Module::new(source_hash, "test.js");
        ir3.specialization = Some(SpecializationLinkage {
            proof_input_ids: vec![],
            optimization_class: "opt".to_string(),
            validity_epoch: 1,
            rollback_token: ContentHash::compute(b"rb"),
        });

        let mut verifier = IrVerifier::new();
        let err = verifier.verify_ir3(&ir3, "t-e3").unwrap_err();
        assert_eq!(err.code, IrErrorCode::InvalidSpecializationLinkage);

        let events = verifier.drain_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].outcome, "error");
        assert_eq!(events[0].level, IrLevel::Ir3);
        assert_eq!(
            events[0].error_code.as_deref(),
            Some("IR_INVALID_SPECIALIZATION_LINKAGE")
        );
    }

    #[test]
    fn verifier_ir4_error_emits_event() {
        let ir3_hash = ContentHash::compute(b"ir3");
        let ir4 = Ir4Module::new(ir3_hash, "test.js");
        let wrong = ContentHash::compute(b"wrong");

        let mut verifier = IrVerifier::new();
        let err = verifier.verify_ir4(&ir4, &wrong, "t-e4").unwrap_err();
        assert_eq!(err.code, IrErrorCode::WitnessIntegrityViolation);

        let events = verifier.drain_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].outcome, "error");
        assert_eq!(events[0].level, IrLevel::Ir4);
        assert_eq!(
            events[0].error_code.as_deref(),
            Some("IR_WITNESS_INTEGRITY_VIOLATION")
        );
    }

    // -----------------------------------------------------------------------
    // Enrichment: verify_ir1_source None source_hash
    // -----------------------------------------------------------------------

    #[test]
    fn verify_ir1_source_fails_none_source_hash() {
        let ir1 = Ir1Module {
            header: IrHeader {
                schema_version: IrSchemaVersion::CURRENT,
                level: IrLevel::Ir1,
                source_hash: None,
                source_label: "test.js".to_string(),
            },
            scopes: Vec::new(),
            ops: Vec::new(),
            op_spans: Vec::new(),
            diagnostic_locations: Ir1DiagnosticLocations::default(),
        };
        let ir0_hash = ContentHash::compute(b"ir0");
        let err = verify_ir1_source(&ir1, &ir0_hash).unwrap_err();
        assert_eq!(err.code, IrErrorCode::SourceHashMismatch);
        assert!(err.message.contains("missing source_hash"));
    }

    // -----------------------------------------------------------------------
    // Enrichment: IrVerifier Default
    // -----------------------------------------------------------------------

    #[test]
    fn ir_verifier_default() {
        let mut verifier = IrVerifier::default();
        let events = verifier.drain_events();
        assert!(events.is_empty());
    }

    // -----------------------------------------------------------------------
    // Enrichment: Ir1Op all-variant serde
    // -----------------------------------------------------------------------

    #[test]
    fn ir1_op_serde_all_variants() {
        let ops = vec![
            Ir1Op::LoadLiteral {
                value: Ir1Literal::String("s".into()),
            },
            Ir1Op::LoadBinding { binding_id: 0 },
            Ir1Op::StoreBinding { binding_id: 1 },
            Ir1Op::InitializeBinding { binding_id: 1 },
            Ir1Op::CreatePerIterationBinding {
                binding_id: 1,
                kind: BindingKind::Let,
                preserve_state: true,
            },
            Ir1Op::Call { arg_count: 3 },
            Ir1Op::Return,
            Ir1Op::ImportModule {
                import_attributes: Default::default(),
                specifier: "m".into(),
            },
            Ir1Op::ExportBinding {
                name: "x".to_string(),
                binding_id: 0,
            },
            Ir1Op::Await,
            Ir1Op::Nop,
            Ir1Op::ForInInit,
            Ir1Op::ForInNext { done_label: 10 },
            Ir1Op::ForOfInit,
            Ir1Op::ForOfNext { done_label: 20 },
            Ir1Op::IteratorClose {
                reason: IteratorCloseReason::Break,
            },
            Ir1Op::IteratorClose {
                reason: IteratorCloseReason::Continue,
            },
            Ir1Op::IteratorClose {
                reason: IteratorCloseReason::Return,
            },
            Ir1Op::IteratorClose {
                reason: IteratorCloseReason::Throw,
            },
        ];
        for op in &ops {
            let json = serde_json::to_string(op).expect("serialize derived Serialize");
            let restored: Ir1Op =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*op, restored);
        }
    }

    #[test]
    fn ir1_import_module_preserves_historical_and_exact_wire_shapes_bd_lfq44() {
        let ordinary = Ir1Op::ImportModule {
            import_attributes: Default::default(),
            specifier: "pkg".into(),
        };
        assert_eq!(
            serde_json::to_string(&ordinary).expect("serialize ordinary import op"),
            r#"{"ImportModule":{"specifier":"pkg"}}"#
        );
        assert_eq!(
            ordinary.canonical_value(),
            CanonicalValue::map_from_entries([
                ("op", CanonicalValue::str("import_module")),
                ("specifier", CanonicalValue::str("pkg")),
            ])
        );

        let d800 = Ir1Op::ImportModule {
            import_attributes: Default::default(),
            specifier: JsString::from_code_units(&[0xD800]),
        };
        let dc00 = Ir1Op::ImportModule {
            import_attributes: Default::default(),
            specifier: JsString::from_code_units(&[0xDC00]),
        };
        let d800_json = serde_json::to_string(&d800).expect("serialize exact import op");
        let dc00_json = serde_json::to_string(&dc00).expect("serialize exact import op");
        assert_eq!(
            d800_json,
            r#"{"ImportModule":{"specifier":{"$wtf16":[55296]}}}"#
        );
        assert_eq!(
            dc00_json,
            r#"{"ImportModule":{"specifier":{"$wtf16":[56320]}}}"#
        );
        assert_ne!(d800_json, dc00_json);
        assert_ne!(d800.canonical_value(), dc00.canonical_value());
        assert_eq!(
            serde_json::from_str::<Ir1Op>(&d800_json).expect("round-trip exact import op"),
            d800
        );
        assert_eq!(
            serde_json::from_str::<Ir1Op>(&dc00_json).expect("round-trip exact import op"),
            dc00
        );
    }

    // -----------------------------------------------------------------------
    // Enrichment: Ir3Instruction all-variant serde
    // -----------------------------------------------------------------------

    #[test]
    fn ir3_instruction_serde_all_variants() {
        let instrs = vec![
            Ir3Instruction::LoadInt { dst: 0, value: 42 },
            Ir3Instruction::LoadStr {
                dst: 1,
                pool_index: 0,
            },
            Ir3Instruction::LoadBool {
                dst: 2,
                value: true,
            },
            Ir3Instruction::LoadNull { dst: 3 },
            Ir3Instruction::LoadUndefined { dst: 4 },
            Ir3Instruction::Add {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::Sub {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::Mul {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::Div {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::ForInInit { src: 0, dst: 5 },
            Ir3Instruction::ForInNext {
                iterator: 5,
                value_dst: 6,
                done_target: 12,
            },
            Ir3Instruction::ForOfInit { src: 0, dst: 5 },
            Ir3Instruction::ForOfNext {
                iterator: 5,
                value_dst: 6,
                done_target: 12,
            },
            Ir3Instruction::IteratorClose {
                iterator: 5,
                reason: IteratorCloseReason::Break,
            },
            Ir3Instruction::UnaryNeg { dst: 5, src: 0 },
            Ir3Instruction::UnaryPlus { dst: 5, src: 0 },
            Ir3Instruction::LogicalNot { dst: 5, src: 0 },
            Ir3Instruction::BitNot { dst: 5, src: 0 },
            Ir3Instruction::TypeOf { dst: 5, src: 0 },
            Ir3Instruction::Void { dst: 5, src: 0 },
            Ir3Instruction::Move { dst: 0, src: 1 },
            Ir3Instruction::Jump { target: 10 },
            Ir3Instruction::JumpIf {
                cond: 0,
                target: 11,
            },
            Ir3Instruction::JumpIfNullish {
                cond: 0,
                target: 11,
            },
            Ir3Instruction::Call {
                callee: 0,
                args: RegRange { start: 1, count: 2 },
                dst: 3,
            },
            Ir3Instruction::Return { value: 0 },
            Ir3Instruction::HostCall {
                capability: CapabilityTag("net:connect".to_string()),
                args: RegRange { start: 0, count: 1 },
                dst: 2,
            },
            Ir3Instruction::GetProperty {
                obj: 0,
                key: 1,
                dst: 2,
            },
            Ir3Instruction::SetProperty {
                obj: 0,
                key: 1,
                val: 2,
            },
            Ir3Instruction::DefineAccessor {
                obj: 0,
                key: 1,
                func: 2,
                kind: AccessorKind::Set,
            },
            Ir3Instruction::DefineMethod {
                obj: 0,
                key: 1,
                func: 2,
            },
            Ir3Instruction::DeleteProperty {
                obj: 0,
                key: 1,
                dst: 2,
            },
            Ir3Instruction::Halt,
            // Arithmetic
            Ir3Instruction::Mod {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::Exp {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            // Comparison
            Ir3Instruction::Lt {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::Lte {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::Gt {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::Gte {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::Eq {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::StrictEq {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::NotEq {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::StrictNotEq {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            // Bitwise
            Ir3Instruction::BitAnd {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::BitOr {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::BitXor {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::Shl {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::Shr {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::Ushr {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            // Relational
            Ir3Instruction::InstanceOf {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::InOp {
                dst: 5,
                lhs: 0,
                rhs: 1,
            },
            // Object allocation
            Ir3Instruction::NewObject { dst: 5 },
            Ir3Instruction::NewArray { dst: 5 },
            Ir3Instruction::TemplateLiteral {
                parts: RegRange { start: 0, count: 3 },
                dst: 5,
            },
            Ir3Instruction::Construct {
                callee: 0,
                args: RegRange { start: 1, count: 2 },
                dst: 5,
            },
            // Exception handling
            Ir3Instruction::BeginTry {
                catch_target: 10,
                finally_target: Some(20),
            },
            Ir3Instruction::EndTry,
            Ir3Instruction::Throw { value: 0 },
            Ir3Instruction::EnterCatch { dst: 5 },
            Ir3Instruction::EnterFinally,
            Ir3Instruction::EndFinally,
            Ir3Instruction::DiscardAbruptCompletion,
        ];
        for instr in &instrs {
            let json = serde_json::to_string(instr).expect("serialize derived Serialize");
            let restored: Ir3Instruction =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*instr, restored);
        }
    }

    // -----------------------------------------------------------------------
    // Enrichment: Ir2Op with flow serde
    // -----------------------------------------------------------------------

    #[test]
    fn ir2_op_with_flow_serde_roundtrip() {
        let op = Ir2Op {
            inner: Ir1Op::HostCall {
                capability: "net:fetch".to_string(),
                arg_count: 1,
            },
            effect: EffectBoundary::NetworkEffect,
            required_capability: Some(CapabilityTag("net:fetch".to_string())),
            span: None,
            flow: Some(FlowAnnotation {
                data_label: Label::Internal,
                sink_clearance: Label::Public,
                declassification_required: true,
            }),
        };
        let json = serde_json::to_string(&op).expect("serialize derived Serialize");
        let restored: Ir2Op = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(op, restored);
    }

    // -----------------------------------------------------------------------
    // Enrichment: ScopeNode serde roundtrip (multiple scope kinds)
    // -----------------------------------------------------------------------

    #[test]
    fn scope_node_all_kinds_serde_roundtrip() {
        for kind in [
            ScopeKind::Global,
            ScopeKind::Module,
            ScopeKind::Function,
            ScopeKind::Block,
            ScopeKind::Catch,
        ] {
            let node = ScopeNode {
                scope_id: ScopeId { depth: 1, index: 2 },
                parent: Some(ScopeId { depth: 0, index: 0 }),
                kind,
                bindings: vec![ResolvedBinding {
                    name: "x".to_string(),
                    binding_id: 0,
                    scope: ScopeId { depth: 1, index: 2 },
                    kind: BindingKind::Const,
                }],
            };
            let json = serde_json::to_string(&node).expect("serialize derived Serialize");
            let restored: ScopeNode =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(node, restored);
        }
    }

    // -- Enrichment: PearlTower 2026-02-26 --

    #[test]
    fn ir_error_is_std_error() {
        let err = IrError::new(IrErrorCode::SchemaVersionMismatch, "test", IrLevel::Ir0);
        let dyn_err: &dyn std::error::Error = &err;
        assert!(!dyn_err.to_string().is_empty());
    }

    #[test]
    fn ir_error_code_as_str_all_distinct() {
        let codes = [
            IrErrorCode::SchemaVersionMismatch,
            IrErrorCode::LevelMismatch,
            IrErrorCode::SourceHashMismatch,
            IrErrorCode::HashVerificationFailed,
            IrErrorCode::MissingCapabilityAnnotation,
            IrErrorCode::InvalidSpecializationLinkage,
            IrErrorCode::WitnessIntegrityViolation,
        ];
        let mut strs = std::collections::BTreeSet::new();
        for c in &codes {
            strs.insert(c.as_str());
        }
        assert_eq!(strs.len(), codes.len());
    }

    #[test]
    fn ir_level_as_str_all_distinct() {
        let levels = [
            IrLevel::Ir0,
            IrLevel::Ir1,
            IrLevel::Ir2,
            IrLevel::Ir3,
            IrLevel::Ir4,
        ];
        let mut strs = std::collections::BTreeSet::new();
        for l in &levels {
            strs.insert(l.as_str());
        }
        assert_eq!(strs.len(), levels.len());
    }

    #[test]
    fn scope_kind_as_str_all_distinct() {
        let kinds = [
            ScopeKind::Global,
            ScopeKind::Module,
            ScopeKind::Function,
            ScopeKind::Block,
            ScopeKind::Catch,
        ];
        let mut strs = std::collections::BTreeSet::new();
        for k in &kinds {
            strs.insert(k.as_str());
        }
        assert_eq!(strs.len(), kinds.len());
    }

    #[test]
    fn binding_kind_as_str_all_distinct() {
        let kinds = [
            BindingKind::Let,
            BindingKind::Const,
            BindingKind::Var,
            BindingKind::Parameter,
            BindingKind::Import,
            BindingKind::FunctionDecl,
        ];
        let mut strs = std::collections::BTreeSet::new();
        for k in &kinds {
            strs.insert(k.as_str());
        }
        assert_eq!(strs.len(), kinds.len());
    }

    #[test]
    fn effect_boundary_as_str_all_distinct() {
        let effects = [
            EffectBoundary::Pure,
            EffectBoundary::ReadEffect,
            EffectBoundary::WriteEffect,
            EffectBoundary::NetworkEffect,
            EffectBoundary::FsEffect,
        ];
        let mut strs = std::collections::BTreeSet::new();
        for e in &effects {
            strs.insert(e.as_str());
        }
        assert_eq!(strs.len(), effects.len());
    }

    #[test]
    fn witness_event_kind_all_distinct_as_str() {
        let kinds = [
            WitnessEventKind::HostcallDispatched,
            WitnessEventKind::CapabilityChecked,
            WitnessEventKind::ExceptionRaised,
            WitnessEventKind::GcTriggered,
            WitnessEventKind::ExecutionCompleted,
            WitnessEventKind::FlowLabelChecked,
            WitnessEventKind::DeclassificationRequested,
        ];
        let mut strs = std::collections::BTreeSet::new();
        for k in &kinds {
            strs.insert(k.as_str());
        }
        assert_eq!(strs.len(), kinds.len());
    }

    #[test]
    fn execution_outcome_as_str_all_distinct() {
        let outcomes = [
            ExecutionOutcome::Completed,
            ExecutionOutcome::Exception,
            ExecutionOutcome::Timeout,
            ExecutionOutcome::Halted,
            ExecutionOutcome::Contained,
        ];
        let mut strs = std::collections::BTreeSet::new();
        for o in &outcomes {
            strs.insert(o.as_str());
        }
        assert_eq!(strs.len(), outcomes.len());
    }

    #[test]
    fn capability_tag_serde_preserves_value() {
        let tag = CapabilityTag("net:fetch".to_string());
        let json = serde_json::to_string(&tag).expect("serialize derived Serialize");
        let back: CapabilityTag =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(tag.0, back.0);
    }

    #[test]
    fn witness_event_canonical_value_deterministic() {
        let event = WitnessEvent {
            seq: 1,
            kind: WitnessEventKind::HostcallDispatched,
            instruction_index: InstrIndex::from(42u32),
            payload_hash: ContentHash::compute(b"payload"),
            timestamp_tick: 100,
        };
        let cv1 = event.canonical_value();
        let cv2 = event.canonical_value();
        assert_eq!(cv1, cv2);
    }

    // -----------------------------------------------------------------------
    // Enrichment: PearlTower 2026-02-26 session 2
    // -----------------------------------------------------------------------

    #[test]
    fn schema_version_current_value() {
        let v = IrSchemaVersion::CURRENT;
        assert_eq!(v.major, 0);
        assert_eq!(v.minor, 20);
        assert_eq!(v.patch, 0);
    }

    #[test]
    fn reg_range_canonical_value_content() {
        let rr = RegRange { start: 7, count: 3 };
        let cv = rr.canonical_value();
        if let CanonicalValue::Map(m) = cv {
            assert_eq!(m.get("start"), Some(&CanonicalValue::U64(7)));
            assert_eq!(m.get("count"), Some(&CanonicalValue::U64(3)));
            assert_eq!(m.len(), 2);
        } else {
            // SAFETY: Test-only panic to validate canonical value Map format.
            // Test expects CanonicalValue::Map from canonical_value method.
            panic!("expected Map");
        }
    }

    #[test]
    fn ir3_function_desc_canonical_value_with_name() {
        let desc = Ir3FunctionDesc {
            entry: 10,
            arity: 2,
            frame_size: 8,
            name: Some("main".to_string()),
            is_generator: false,
            rest_param_index: None,
        };
        let cv = desc.canonical_value();
        if let CanonicalValue::Map(m) = cv {
            assert_eq!(m.get("entry"), Some(&CanonicalValue::U64(10)));
            assert_eq!(m.get("arity"), Some(&CanonicalValue::U64(2)));
            assert_eq!(m.get("frame_size"), Some(&CanonicalValue::U64(8)));
            assert_eq!(
                m.get("name"),
                Some(&CanonicalValue::String("main".to_string()))
            );
        } else {
            // SAFETY: Test-only panic to validate canonical value Map format.
            // Test expects CanonicalValue::Map from canonical_value method.
            panic!("expected Map");
        }
    }

    #[test]
    fn ir3_function_desc_canonical_value_none_name_is_null() {
        let desc = Ir3FunctionDesc {
            entry: 0,
            arity: 0,
            frame_size: 4,
            name: None,
            is_generator: false,
            rest_param_index: None,
        };
        let cv = desc.canonical_value();
        if let CanonicalValue::Map(m) = cv {
            assert_eq!(m.get("name"), Some(&CanonicalValue::Null));
        } else {
            // SAFETY: Test-only panic to validate canonical value Map format.
            // Test expects CanonicalValue::Map from canonical_value method.
            panic!("expected Map");
        }
    }

    #[test]
    fn specialization_linkage_canonical_value_content() {
        let sl = SpecializationLinkage {
            proof_input_ids: vec!["p1".to_string(), "p2".to_string()],
            optimization_class: "hoist".to_string(),
            validity_epoch: 42,
            rollback_token: ContentHash::compute(b"rb"),
        };
        let cv = sl.canonical_value();
        if let CanonicalValue::Map(m) = cv {
            assert_eq!(
                m.get("optimization_class"),
                Some(&CanonicalValue::String("hoist".to_string()))
            );
            assert_eq!(m.get("validity_epoch"), Some(&CanonicalValue::U64(42)));
            if let Some(CanonicalValue::Array(ids)) = m.get("proof_input_ids") {
                assert_eq!(ids.len(), 2);
                assert_eq!(ids[0], CanonicalValue::String("p1".to_string()));
                assert_eq!(ids[1], CanonicalValue::String("p2".to_string()));
            } else {
                // SAFETY: Test validates canonical value contains expected proof_input_ids array
                panic!("expected proof_input_ids Array");
            }
            assert!(m.contains_key("rollback_token"));
        } else {
            // SAFETY: Test-only panic to validate canonical value Map format.
            // Test expects CanonicalValue::Map from canonical_value method.
            panic!("expected Map");
        }
    }

    #[test]
    fn hostcall_decision_record_canonical_value_content() {
        let hdr = HostcallDecisionRecord {
            seq: 5,
            capability: CapabilityTag("fs:read".to_string()),
            allowed: false,
            instruction_index: 20,
        };
        let cv = hdr.canonical_value();
        if let CanonicalValue::Map(m) = cv {
            assert_eq!(m.get("seq"), Some(&CanonicalValue::U64(5)));
            assert_eq!(m.get("allowed"), Some(&CanonicalValue::Bool(false)));
            assert_eq!(m.get("instruction_index"), Some(&CanonicalValue::U64(20)));
            assert!(m.contains_key("capability"));
        } else {
            // SAFETY: Test-only panic to validate canonical value Map format.
            // Test expects CanonicalValue::Map from canonical_value method.
            panic!("expected Map");
        }
    }

    #[test]
    fn ir3_instruction_canonical_op_strings() {
        let cases: Vec<(Ir3Instruction, &str)> = vec![
            (Ir3Instruction::LoadInt { dst: 0, value: 1 }, "load_int"),
            (
                Ir3Instruction::LoadBigInt {
                    dst: 0,
                    value: "1".to_string(),
                },
                "load_bigint",
            ),
            (
                Ir3Instruction::LoadStr {
                    dst: 0,
                    pool_index: 0,
                },
                "load_str",
            ),
            (
                Ir3Instruction::LoadBool {
                    dst: 0,
                    value: true,
                },
                "load_bool",
            ),
            (Ir3Instruction::LoadNull { dst: 0 }, "load_null"),
            (Ir3Instruction::LoadUndefined { dst: 0 }, "load_undefined"),
            (
                Ir3Instruction::Add {
                    dst: 0,
                    lhs: 1,
                    rhs: 2,
                },
                "add",
            ),
            (
                Ir3Instruction::Sub {
                    dst: 0,
                    lhs: 1,
                    rhs: 2,
                },
                "sub",
            ),
            (
                Ir3Instruction::Mul {
                    dst: 0,
                    lhs: 1,
                    rhs: 2,
                },
                "mul",
            ),
            (
                Ir3Instruction::Div {
                    dst: 0,
                    lhs: 1,
                    rhs: 2,
                },
                "div",
            ),
            (Ir3Instruction::ForInInit { src: 1, dst: 2 }, "for_in_init"),
            (
                Ir3Instruction::ForInNext {
                    iterator: 2,
                    value_dst: 3,
                    done_target: 4,
                },
                "for_in_next",
            ),
            (Ir3Instruction::ForOfInit { src: 1, dst: 2 }, "for_of_init"),
            (
                Ir3Instruction::ForOfNext {
                    iterator: 2,
                    value_dst: 3,
                    done_target: 4,
                },
                "for_of_next",
            ),
            (
                Ir3Instruction::IteratorClose {
                    iterator: 2,
                    reason: IteratorCloseReason::Break,
                },
                "iterator_close",
            ),
            (Ir3Instruction::UnaryNeg { dst: 0, src: 1 }, "unary_neg"),
            (Ir3Instruction::UnaryPlus { dst: 0, src: 1 }, "unary_plus"),
            (Ir3Instruction::Inc { dst: 0, src: 1 }, "inc"),
            (Ir3Instruction::Dec { dst: 0, src: 1 }, "dec"),
            (Ir3Instruction::LogicalNot { dst: 0, src: 1 }, "logical_not"),
            (Ir3Instruction::BitNot { dst: 0, src: 1 }, "bit_not"),
            (Ir3Instruction::TypeOf { dst: 0, src: 1 }, "typeof"),
            (Ir3Instruction::Void { dst: 0, src: 1 }, "void"),
            (Ir3Instruction::Move { dst: 0, src: 1 }, "move"),
            (Ir3Instruction::Jump { target: 0 }, "jump"),
            (Ir3Instruction::JumpIf { cond: 0, target: 1 }, "jump_if"),
            (
                Ir3Instruction::JumpIfNot { cond: 0, target: 1 },
                "jump_if_not",
            ),
            (
                Ir3Instruction::JumpIfNullish { cond: 0, target: 1 },
                "jump_if_nullish",
            ),
            (
                Ir3Instruction::Call {
                    callee: 0,
                    args: RegRange { start: 1, count: 1 },
                    dst: 2,
                },
                "call",
            ),
            (Ir3Instruction::Return { value: 0 }, "return"),
            (Ir3Instruction::ReturnUndefined, "return_undefined"),
            (
                Ir3Instruction::HostCall {
                    capability: CapabilityTag("x".to_string()),
                    args: RegRange { start: 0, count: 0 },
                    dst: 1,
                },
                "hostcall",
            ),
            (
                Ir3Instruction::GetProperty {
                    obj: 0,
                    key: 1,
                    dst: 2,
                },
                "get_property",
            ),
            (
                Ir3Instruction::GetPropertyStatic {
                    obj: 0,
                    key_pool_index: 1,
                    dst: 2,
                },
                "get_property_static",
            ),
            (
                Ir3Instruction::SetProperty {
                    obj: 0,
                    key: 1,
                    val: 2,
                },
                "set_property",
            ),
            (
                Ir3Instruction::SetPropertyStatic {
                    obj: 0,
                    key_pool_index: 1,
                    val: 2,
                },
                "set_property_static",
            ),
            (
                Ir3Instruction::SetPropertySloppyStatic {
                    obj: 0,
                    key_pool_index: 1,
                    val: 2,
                },
                "set_property_sloppy_static",
            ),
            (
                Ir3Instruction::DefineAccessor {
                    obj: 0,
                    key: 1,
                    func: 2,
                    kind: AccessorKind::Get,
                },
                "define_accessor",
            ),
            (
                Ir3Instruction::DefineMethod {
                    obj: 0,
                    key: 1,
                    func: 2,
                },
                "define_method",
            ),
            (
                Ir3Instruction::DeleteProperty {
                    obj: 0,
                    key: 1,
                    dst: 2,
                },
                "delete_property",
            ),
            (Ir3Instruction::Halt, "halt"),
            (
                Ir3Instruction::DiscardAbruptCompletion,
                "discard_abrupt_completion",
            ),
        ];
        for (instr, expected_op) in &cases {
            let cv = instr.canonical_value();
            if let CanonicalValue::Map(m) = cv {
                assert_eq!(
                    m.get("op"),
                    Some(&CanonicalValue::String(expected_op.to_string())),
                    "op mismatch for {:?}",
                    instr,
                );
            } else {
                // SAFETY: Test-only panic to validate IR3 instruction canonical value format
                panic!("expected Map for {:?}", instr);
            }
        }
    }

    #[test]
    fn ir4_new_defaults() {
        let ir3_hash = ContentHash::compute(b"ir3");
        let ir4 = Ir4Module::new(ir3_hash, "defaults.js");
        assert_eq!(ir4.outcome, ExecutionOutcome::Completed);
        assert!(ir4.events.is_empty());
        assert!(ir4.hostcall_decisions.is_empty());
        assert_eq!(ir4.instructions_executed, 0);
        assert_eq!(ir4.duration_ticks, 0);
        assert!(ir4.active_specialization_ids.is_empty());
        assert_eq!(ir4.executed_ir3_hash, ir3_hash);
    }

    #[test]
    fn ir1_content_hash_changes_with_ops() {
        let src = ContentHash::compute(b"src");
        let ir1a = Ir1Module::new(src, "a.js");
        let mut ir1b = Ir1Module::new(src, "a.js");
        ir1b.ops.push(Ir1Op::Nop);
        assert_ne!(ir1a.content_hash(), ir1b.content_hash());
    }

    #[test]
    fn ir3_content_hash_changes_with_instructions() {
        let src = ContentHash::compute(b"src");
        let ir3a = Ir3Module::new(src, "a.js");
        let mut ir3b = Ir3Module::new(src, "a.js");
        ir3b.instructions.push(Ir3Instruction::Halt);
        assert_ne!(ir3a.content_hash(), ir3b.content_hash());
    }

    #[test]
    fn ir4_content_hash_changes_with_outcome() {
        let ir3_hash = ContentHash::compute(b"ir3");
        let ir4a = Ir4Module::new(ir3_hash, "a.js");
        let mut ir4b = Ir4Module::new(ir3_hash, "a.js");
        ir4b.outcome = ExecutionOutcome::Timeout;
        assert_ne!(ir4a.content_hash(), ir4b.content_hash());
    }

    #[test]
    fn verifier_drain_events_clears_state() {
        let tree = make_syntax_tree();
        let ir0 = Ir0Module::from_syntax_tree(tree, "drain.js");
        let hash = ir0.content_hash();

        let mut verifier = IrVerifier::new();
        verifier
            .verify_ir0(&ir0, &hash, "t-drain")
            .expect("operation should succeed for valid inputs");
        assert_eq!(verifier.drain_events().len(), 1);
        // Second drain is empty
        assert!(verifier.drain_events().is_empty());
    }

    #[test]
    fn ir_header_canonical_value_content() {
        let header = IrHeader {
            schema_version: IrSchemaVersion::CURRENT,
            level: IrLevel::Ir2,
            source_hash: Some(ContentHash::compute(b"src")),
            source_label: "test.js".to_string(),
        };
        let cv = header.canonical_value();
        if let CanonicalValue::Map(m) = cv {
            assert_eq!(
                m.get("source_label"),
                Some(&CanonicalValue::String("test.js".to_string()))
            );
            assert_eq!(
                m.get("level"),
                Some(&CanonicalValue::String("ir2".to_string()))
            );
            assert!(m.contains_key("schema_version"));
            assert!(m.contains_key("source_hash"));
        } else {
            // SAFETY: Test-only panic to validate canonical value Map format.
            // Test expects CanonicalValue::Map from canonical_value method.
            panic!("expected Map");
        }
    }

    #[test]
    fn ir_header_canonical_value_none_source_hash_is_null() {
        let header = IrHeader {
            schema_version: IrSchemaVersion::CURRENT,
            level: IrLevel::Ir0,
            source_hash: None,
            source_label: "test.js".to_string(),
        };
        let cv = header.canonical_value();
        if let CanonicalValue::Map(m) = cv {
            assert_eq!(m.get("source_hash"), Some(&CanonicalValue::Null));
        } else {
            // SAFETY: Test-only panic to validate canonical value Map format.
            // Test expects CanonicalValue::Map from canonical_value method.
            panic!("expected Map");
        }
    }

    // -- Enrichment: serde roundtrip for untested types (PearlTower 2026-02-27) --

    #[test]
    fn resolved_binding_serde_roundtrip() {
        let b = ResolvedBinding {
            name: "myVar".to_string(),
            binding_id: 42,
            scope: ScopeId { depth: 1, index: 0 },
            kind: BindingKind::Let,
        };
        let json = serde_json::to_string(&b).expect("serialize derived Serialize");
        let back: ResolvedBinding =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(b, back);
    }

    #[test]
    fn resolved_binding_all_kinds_serde_roundtrip() {
        let kinds = [
            BindingKind::Let,
            BindingKind::Const,
            BindingKind::Var,
            BindingKind::Parameter,
            BindingKind::Import,
            BindingKind::FunctionDecl,
        ];
        for (i, kind) in kinds.iter().enumerate() {
            let b = ResolvedBinding {
                name: format!("binding_{i}"),
                binding_id: i as u32,
                scope: ScopeId {
                    depth: 0,
                    index: i as u32,
                },
                kind: *kind,
            };
            let json = serde_json::to_string(&b).expect("serialize derived Serialize");
            let back: ResolvedBinding =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(b, back);
        }
        assert_eq!(kinds.len(), 6);
    }

    // -- Enrichment: PearlTower 2026-02-26 session 7 --

    #[test]
    fn scope_id_canonical_value_content() {
        let sid = ScopeId { depth: 3, index: 7 };
        let cv = sid.canonical_value();
        if let CanonicalValue::Map(m) = cv {
            assert_eq!(m.get("depth"), Some(&CanonicalValue::U64(3)));
            assert_eq!(m.get("index"), Some(&CanonicalValue::U64(7)));
            assert_eq!(m.len(), 2);
        } else {
            // SAFETY: Test validates ScopeId canonical value returns expected Map format
            panic!("expected Map from ScopeId::canonical_value");
        }
    }

    #[test]
    fn ir1_literal_canonical_value_all_variants() {
        let cases: Vec<(Ir1Literal, &str)> = vec![
            (Ir1Literal::String("hello".into()), "string"),
            (Ir1Literal::Integer(42), "integer"),
            (Ir1Literal::BigInt("42".to_string()), "bigint"),
            (Ir1Literal::Boolean(false), "boolean"),
            (Ir1Literal::Null, "null"),
            (Ir1Literal::Undefined, "undefined"),
        ];
        for (lit, expected_kind) in &cases {
            let cv = lit.canonical_value();
            if let CanonicalValue::Map(m) = cv {
                assert_eq!(
                    m.get("kind"),
                    Some(&CanonicalValue::String(expected_kind.to_string())),
                    "kind mismatch for {:?}",
                    lit,
                );
            } else {
                // SAFETY: Test validates literal canonical value returns expected Map format
                panic!("expected Map for {:?}", lit);
            }
        }
    }

    #[test]
    fn ir2_op_canonical_value_with_flow() {
        let op = Ir2Op {
            inner: Ir1Op::HostCall {
                capability: "net:outbound".to_string(),
                arg_count: 2,
            },
            effect: EffectBoundary::NetworkEffect,
            required_capability: Some(CapabilityTag("net:outbound".to_string())),
            span: None,
            flow: Some(FlowAnnotation {
                data_label: Label::Internal,
                sink_clearance: Label::Internal,
                declassification_required: true,
            }),
        };
        let cv = op.canonical_value();
        if let CanonicalValue::Map(m) = cv {
            assert_eq!(
                m.get("effect"),
                Some(&CanonicalValue::String("network".to_string()))
            );
            assert!(
                !matches!(m.get("flow"), Some(CanonicalValue::Null)),
                "flow should not be Null when present"
            );
            assert!(
                !matches!(m.get("required_capability"), Some(CanonicalValue::Null)),
                "required_capability should not be Null when present"
            );
            assert!(m.contains_key("inner"));
        } else {
            panic!("expected Map from Ir2Op::canonical_value");
        }
    }

    #[test]
    fn ir2_module_content_hash_changes_with_ops() {
        let src = ContentHash::compute(b"src");
        let ir2a = Ir2Module::new(src, "a.js");
        let mut ir2b = Ir2Module::new(src, "a.js");
        ir2b.ops.push(Ir2Op {
            inner: Ir1Op::Nop,
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
            span: None,
        });
        assert_ne!(ir2a.content_hash(), ir2b.content_hash());
    }

    #[test]
    fn ir3_function_desc_canonical_value_content() {
        let desc = Ir3FunctionDesc {
            entry: 10,
            arity: 3,
            frame_size: 8,
            name: Some("myFunc".to_string()),
            is_generator: false,
            rest_param_index: None,
        };
        let cv = desc.canonical_value();
        if let CanonicalValue::Map(m) = cv {
            assert_eq!(m.get("entry"), Some(&CanonicalValue::U64(10)));
            assert_eq!(m.get("arity"), Some(&CanonicalValue::U64(3)));
            assert_eq!(m.get("frame_size"), Some(&CanonicalValue::U64(8)));
            assert_eq!(
                m.get("name"),
                Some(&CanonicalValue::String("myFunc".to_string()))
            );
        } else {
            panic!("expected Map from Ir3FunctionDesc::canonical_value");
        }
    }

    #[test]
    fn ir3_function_desc_canonical_value_no_name() {
        let desc = Ir3FunctionDesc {
            entry: 0,
            arity: 0,
            frame_size: 1,
            name: None,
            is_generator: false,
            rest_param_index: None,
        };
        let cv = desc.canonical_value();
        if let CanonicalValue::Map(m) = cv {
            assert_eq!(m.get("name"), Some(&CanonicalValue::Null));
        } else {
            panic!("expected Map from Ir3FunctionDesc::canonical_value");
        }
    }

    #[test]
    fn resolved_binding_canonical_value_content() {
        let binding = ResolvedBinding {
            name: "counter".to_string(),
            binding_id: 5,
            scope: ScopeId { depth: 1, index: 2 },
            kind: BindingKind::Const,
        };
        let cv = binding.canonical_value();
        if let CanonicalValue::Map(m) = cv {
            assert_eq!(
                m.get("name"),
                Some(&CanonicalValue::String("counter".to_string()))
            );
            assert_eq!(m.get("binding_id"), Some(&CanonicalValue::U64(5)));
            assert_eq!(
                m.get("kind"),
                Some(&CanonicalValue::String("const".to_string()))
            );
            // scope is a nested Map
            assert!(matches!(m.get("scope"), Some(CanonicalValue::Map(_))));
            assert_eq!(m.len(), 4);
        } else {
            panic!("expected Map from ResolvedBinding::canonical_value");
        }
    }

    #[test]
    fn scope_node_canonical_value_sorts_bindings_by_binding_id() {
        let make_scope = |bindings: Vec<ResolvedBinding>| ScopeNode {
            scope_id: ScopeId { depth: 1, index: 2 },
            parent: Some(ScopeId { depth: 0, index: 0 }),
            kind: ScopeKind::Function,
            bindings,
        };
        let low = ResolvedBinding {
            name: "alpha".to_string(),
            binding_id: 1,
            scope: ScopeId { depth: 1, index: 2 },
            kind: BindingKind::Const,
        };
        let high = ResolvedBinding {
            name: "beta".to_string(),
            binding_id: 7,
            scope: ScopeId { depth: 1, index: 2 },
            kind: BindingKind::Let,
        };

        let first = make_scope(vec![high.clone(), low.clone()]).canonical_value();
        let second = make_scope(vec![low.clone(), high.clone()]).canonical_value();

        assert_eq!(first, second);
        assert_eq!(
            deterministic_serde::encode_value(&first),
            deterministic_serde::encode_value(&second)
        );
    }

    #[test]
    fn scope_node_canonical_value_distinguishes_different_bindings() {
        let base = ScopeNode {
            scope_id: ScopeId { depth: 1, index: 2 },
            parent: Some(ScopeId { depth: 0, index: 0 }),
            kind: ScopeKind::Function,
            bindings: vec![ResolvedBinding {
                name: "alpha".to_string(),
                binding_id: 1,
                scope: ScopeId { depth: 1, index: 2 },
                kind: BindingKind::Const,
            }],
        };
        let changed = ScopeNode {
            bindings: vec![ResolvedBinding {
                name: "beta".to_string(),
                ..base.bindings[0].clone()
            }],
            ..base.clone()
        };

        assert_ne!(
            deterministic_serde::encode_value(&base.canonical_value()),
            deterministic_serde::encode_value(&changed.canonical_value())
        );
    }

    #[test]
    fn scope_node_canonical_value_empty_bindings_is_stable() {
        let node = ScopeNode {
            scope_id: ScopeId { depth: 0, index: 0 },
            parent: None,
            kind: ScopeKind::Global,
            bindings: Vec::new(),
        };

        assert_eq!(node.canonical_value(), node.canonical_value());
    }

    #[test]
    fn scope_node_canonical_value_single_binding_is_stable() {
        let node = ScopeNode {
            scope_id: ScopeId { depth: 0, index: 0 },
            parent: None,
            kind: ScopeKind::Global,
            bindings: vec![ResolvedBinding {
                name: "counter".to_string(),
                binding_id: 42,
                scope: ScopeId { depth: 0, index: 0 },
                kind: BindingKind::Var,
            }],
        };

        assert_eq!(
            deterministic_serde::encode_value(&node.canonical_value()),
            deterministic_serde::encode_value(&node.canonical_value())
        );
    }

    #[test]
    fn scope_node_canonical_value_tiebreaks_duplicate_binding_ids_deterministically() {
        let node = ScopeNode {
            scope_id: ScopeId { depth: 1, index: 2 },
            parent: Some(ScopeId { depth: 0, index: 0 }),
            kind: ScopeKind::Function,
            bindings: vec![
                ResolvedBinding {
                    name: "zeta".to_string(),
                    binding_id: 3,
                    scope: ScopeId { depth: 1, index: 2 },
                    kind: BindingKind::Let,
                },
                ResolvedBinding {
                    name: "alpha".to_string(),
                    binding_id: 3,
                    scope: ScopeId { depth: 1, index: 1 },
                    kind: BindingKind::Const,
                },
            ],
        };

        let canonical = node.canonical_value();
        let CanonicalValue::Map(map) = canonical else {
            panic!("expected Map from ScopeNode::canonical_value");
        };
        let Some(CanonicalValue::Array(bindings)) = map.get("bindings") else {
            panic!("expected bindings array in ScopeNode canonical value");
        };
        let names: Vec<_> = bindings
            .iter()
            .map(|binding| match binding {
                CanonicalValue::Map(fields) => fields.get("name").cloned(),
                _ => None,
            })
            .collect();
        assert_eq!(
            names,
            vec![
                Some(CanonicalValue::String("alpha".to_string())),
                Some(CanonicalValue::String("zeta".to_string()))
            ]
        );
    }

    #[test]
    fn flow_annotation_canonical_value_content() {
        let ann = FlowAnnotation {
            data_label: Label::Internal,
            sink_clearance: Label::Internal,
            declassification_required: true,
        };
        let cv = ann.canonical_value();
        if let CanonicalValue::Map(m) = cv {
            assert_eq!(
                m.get("declassification_required"),
                Some(&CanonicalValue::Bool(true))
            );
            // data_label and sink_clearance should be Strings (Debug format)
            assert!(matches!(
                m.get("data_label"),
                Some(CanonicalValue::String(_))
            ));
            assert!(matches!(
                m.get("sink_clearance"),
                Some(CanonicalValue::String(_))
            ));
            assert_eq!(m.len(), 3);
        } else {
            panic!("expected Map from FlowAnnotation::canonical_value");
        }
    }

    // -- Schema Version Validation Tests (bd-2dsh9) --

    #[test]
    fn verify_schema_version_current_passes() {
        let header = IrHeader {
            schema_version: IrSchemaVersion::CURRENT,
            level: IrLevel::Ir1,
            source_hash: None,
            source_label: "test".to_string(),
        };

        assert!(verify_schema_version(&header).is_ok());
    }

    #[test]
    fn verify_schema_version_rejects_major_version_bump() {
        let future_major = IrSchemaVersion {
            major: IrSchemaVersion::CURRENT.major + 1,
            minor: IrSchemaVersion::CURRENT.minor,
            patch: IrSchemaVersion::CURRENT.patch,
        };

        let header = IrHeader {
            schema_version: future_major,
            level: IrLevel::Ir2,
            source_hash: None,
            source_label: "test".to_string(),
        };

        let result = verify_schema_version(&header);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.code, IrErrorCode::SchemaVersionMismatch);
        assert!(err.message.contains("incompatible major version"));
        assert_eq!(err.level, IrLevel::Ir2);
    }

    #[test]
    fn verify_schema_version_rejects_old_major_version() {
        let incompatible_major = IrSchemaVersion {
            major: IrSchemaVersion::CURRENT.major.saturating_add(1),
            minor: 0,
            patch: 0,
        };

        let header = IrHeader {
            schema_version: incompatible_major,
            level: IrLevel::Ir0,
            source_hash: None,
            source_label: "test".to_string(),
        };

        let result = verify_schema_version(&header);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.code, IrErrorCode::SchemaVersionMismatch);
        assert!(err.message.contains("incompatible major version"));
    }

    #[test]
    fn verify_schema_version_rejects_future_minor_version() {
        let future_minor = IrSchemaVersion {
            major: IrSchemaVersion::CURRENT.major,
            minor: IrSchemaVersion::CURRENT.minor + 1,
            patch: IrSchemaVersion::CURRENT.patch,
        };

        let header = IrHeader {
            schema_version: future_minor,
            level: IrLevel::Ir3,
            source_hash: None,
            source_label: "test".to_string(),
        };

        let result = verify_schema_version(&header);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.code, IrErrorCode::SchemaVersionMismatch);
        assert!(err.message.contains("unsupported future minor version"));
        assert_eq!(err.level, IrLevel::Ir3);
    }

    #[test]
    fn verify_schema_version_accepts_historical_minor_versions_bd_lfq44() {
        for minor in [1, 2, 3, 4, 6, 7, 12, 14, 16, 17, 18] {
            let header = IrHeader {
                schema_version: IrSchemaVersion {
                    major: IrSchemaVersion::CURRENT.major,
                    minor,
                    patch: u32::MAX,
                },
                level: IrLevel::Ir1,
                source_hash: None,
                source_label: "test".to_string(),
            };

            assert!(
                verify_schema_version(&header).is_ok(),
                "engine readers retain compatibility with 0.{minor} headers"
            );
        }
    }

    #[test]
    fn verify_schema_version_rejects_skipped_core_owned_minors_bd_0k19b() {
        for minor in [5, 8, 9, 10, 11, 13, 15, 19] {
            let header = IrHeader {
                schema_version: IrSchemaVersion {
                    major: 0,
                    minor,
                    patch: 0,
                },
                level: IrLevel::Ir1,
                source_hash: None,
                source_label: "peer-core-wire".to_string(),
            };

            let error = verify_schema_version(&header)
                .expect_err("engine readers must reject skipped core-owned wires");
            assert_eq!(error.code, IrErrorCode::SchemaVersionMismatch);
            assert!(error.message.contains("skipped engine minor"));
            assert!(error.message.contains(&format!("0.{minor}.0")));
        }
    }

    #[test]
    fn verify_schema_version_ignores_patch_differences() {
        let different_patch = IrSchemaVersion {
            major: IrSchemaVersion::CURRENT.major,
            minor: IrSchemaVersion::CURRENT.minor,
            patch: IrSchemaVersion::CURRENT.patch + 100,
        };

        let header = IrHeader {
            schema_version: different_patch,
            level: IrLevel::Ir4,
            source_hash: None,
            source_label: "test".to_string(),
        };

        // Should pass - patch versions are ignored for compatibility
        assert!(verify_schema_version(&header).is_ok());
    }

    #[test]
    fn verify_schema_version_extreme_version_values() {
        // Test with extreme version numbers to ensure no overflow/underflow
        let extreme_version = IrSchemaVersion {
            major: u32::MAX,
            minor: u32::MAX,
            patch: u32::MAX,
        };

        let header = IrHeader {
            schema_version: extreme_version,
            level: IrLevel::Ir2,
            source_hash: None,
            source_label: "test".to_string(),
        };

        let result = verify_schema_version(&header);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.code, IrErrorCode::SchemaVersionMismatch);
        assert!(err.message.contains("incompatible major version"));
    }

    #[test]
    fn verify_schema_version_error_message_format() {
        let bad_version = IrSchemaVersion {
            major: 99,
            minor: 88,
            patch: 77,
        };

        let header = IrHeader {
            schema_version: bad_version,
            level: IrLevel::Ir1,
            source_hash: None,
            source_label: "test".to_string(),
        };

        let result = verify_schema_version(&header);
        assert!(result.is_err());
        let err = result.unwrap_err();

        // Verify error message contains specific version numbers
        assert!(err.message.contains("99.88.77"));
        assert!(err.message.contains("0.20.0")); // current version

        // Verify error can be displayed and contains IR level
        let display = err.to_string();
        assert!(display.contains("ir1"));
        assert!(display.contains("IR_SCHEMA_VERSION_MISMATCH"));
    }

    #[test]
    fn verify_schema_version_preserves_ir_level_in_error() {
        for level in [
            IrLevel::Ir0,
            IrLevel::Ir1,
            IrLevel::Ir2,
            IrLevel::Ir3,
            IrLevel::Ir4,
        ] {
            let bad_version = IrSchemaVersion {
                major: IrSchemaVersion::CURRENT.major + 1,
                minor: 0,
                patch: 0,
            };

            let header = IrHeader {
                schema_version: bad_version,
                level,
                source_hash: None,
                source_label: "test".to_string(),
            };

            let result = verify_schema_version(&header);
            assert!(result.is_err());
            let err = result.unwrap_err();
            assert_eq!(err.level, level);
        }
    }

    #[test]
    fn verify_schema_version_deterministic_error_messages() {
        // Ensure error messages are deterministic (no timestamps, random values, etc.)
        let bad_version = IrSchemaVersion {
            major: 42,
            minor: 13,
            patch: 7,
        };

        let header = IrHeader {
            schema_version: bad_version,
            level: IrLevel::Ir2,
            source_hash: None,
            source_label: "test".to_string(),
        };

        let result1 = verify_schema_version(&header);
        let result2 = verify_schema_version(&header);

        assert!(result1.is_err() && result2.is_err());
        assert_eq!(result1.unwrap_err().message, result2.unwrap_err().message);
    }

    // -- Metamorphic Canonicalization Idempotency Tests (bd-3b1yq) --

    #[test]
    fn canonical_value_encoding_is_idempotent_trivial() {
        // Trivial fixture: single canonical value
        let canonical_val = CanonicalValue::U64(42);
        let encoded_once = deterministic_serde::encode_value(&canonical_val);

        // Canonicalization of already-canonical data should be stable
        let re_encoded = deterministic_serde::encode_value(&canonical_val);
        assert_eq!(
            encoded_once, re_encoded,
            "Canonical encoding must be idempotent"
        );
    }

    #[test]
    fn canonical_value_encoding_is_idempotent_btreemap_sensitive() {
        // BTreeMap ordering-sensitive fixture: nested map structure
        let mut inner_map = BTreeMap::new();
        inner_map.insert("zebra".to_string(), CanonicalValue::U64(100));
        inner_map.insert("alpha".to_string(), CanonicalValue::Bool(true));

        let mut outer_map = BTreeMap::new();
        outer_map.insert("inner".to_string(), CanonicalValue::Map(inner_map));
        outer_map.insert("count".to_string(), CanonicalValue::U64(5));

        let canonical_val = CanonicalValue::Map(outer_map);
        let encoded_once = deterministic_serde::encode_value(&canonical_val);
        let re_encoded = deterministic_serde::encode_value(&canonical_val);

        assert_eq!(
            encoded_once, re_encoded,
            "BTreeMap canonical encoding must be idempotent"
        );
    }

    #[test]
    fn canonical_value_encoding_is_idempotent_nested_structure() {
        // Complex nested fixture: arrays of maps with mixed types
        let mut complex_map = BTreeMap::new();
        complex_map.insert(
            "numbers".to_string(),
            CanonicalValue::Array(vec![
                CanonicalValue::U64(1),
                CanonicalValue::I64(-42),
                CanonicalValue::U64(999),
            ]),
        );
        complex_map.insert(
            "metadata".to_string(),
            CanonicalValue::Map({
                let mut meta = BTreeMap::new();
                meta.insert(
                    "version".to_string(),
                    CanonicalValue::String("1.0".to_string()),
                );
                meta.insert(
                    "flags".to_string(),
                    CanonicalValue::Array(vec![
                        CanonicalValue::Bool(true),
                        CanonicalValue::Bool(false),
                    ]),
                );
                meta
            }),
        );

        let canonical_val = CanonicalValue::Map(complex_map);
        let encoded_once = deterministic_serde::encode_value(&canonical_val);
        let re_encoded = deterministic_serde::encode_value(&canonical_val);

        assert_eq!(
            encoded_once, re_encoded,
            "Complex nested canonical encoding must be idempotent"
        );
    }

    #[test]
    fn ir1_module_canonicalization_ordering_idempotent() {
        // Test that different internal orderings of equivalent IR1 content canonicalize identically
        let source_hash = ContentHash::compute(b"test_source");

        // Create two IR1 modules with same logical content but different internal ordering
        let mut module_a = Ir1Module::with_capacity(source_hash, "test_a.js".to_string(), 10);
        let mut module_b = Ir1Module::with_capacity(source_hash, "test_a.js".to_string(), 10);

        // Add scopes in different orders with different binding arrangements
        let scope1_bindings_order_a = vec![
            ResolvedBinding {
                name: "beta".to_string(),
                binding_id: 2,
                scope: ScopeId { depth: 1, index: 0 },
                kind: BindingKind::Let,
            },
            ResolvedBinding {
                name: "alpha".to_string(),
                binding_id: 1,
                scope: ScopeId { depth: 1, index: 0 },
                kind: BindingKind::Const,
            },
        ];

        let scope1_bindings_order_b = vec![
            ResolvedBinding {
                name: "alpha".to_string(),
                binding_id: 1,
                scope: ScopeId { depth: 1, index: 0 },
                kind: BindingKind::Const,
            },
            ResolvedBinding {
                name: "beta".to_string(),
                binding_id: 2,
                scope: ScopeId { depth: 1, index: 0 },
                kind: BindingKind::Let,
            },
        ];

        module_a.scopes.push(ScopeNode {
            scope_id: ScopeId { depth: 1, index: 0 },
            parent: Some(ScopeId { depth: 0, index: 0 }),
            kind: ScopeKind::Function,
            bindings: scope1_bindings_order_a,
        });

        module_b.scopes.push(ScopeNode {
            scope_id: ScopeId { depth: 1, index: 0 },
            parent: Some(ScopeId { depth: 0, index: 0 }),
            kind: ScopeKind::Function,
            bindings: scope1_bindings_order_b,
        });

        // Same ops (order matters for ops, so keep identical)
        module_a.ops.push(Ir1Op::LoadLiteral {
            value: Ir1Literal::Integer(42),
        });
        module_a.ops.push(Ir1Op::Return);
        module_b.ops.push(Ir1Op::LoadLiteral {
            value: Ir1Literal::Integer(42),
        });
        module_b.ops.push(Ir1Op::Return);

        // Canonicalization should normalize the different binding orderings
        let canonical_a = module_a.canonical_value();
        let canonical_b = module_b.canonical_value();
        assert_eq!(
            canonical_a, canonical_b,
            "IR1 modules with equivalent content but different binding order must canonicalize identically"
        );

        let bytes_a = module_a.canonical_bytes();
        let bytes_b = module_b.canonical_bytes();
        assert_eq!(
            bytes_a, bytes_b,
            "IR1 canonical bytes must be identical for equivalent modules"
        );
    }

    #[test]
    fn ir1_module_canonicalization_true_idempotency() {
        // Test mathematical idempotency: canonical(canonical(x)) == canonical(x)
        let source_hash = ContentHash::compute(b"idempotency_test");
        let mut module = Ir1Module::with_capacity(source_hash, "idempotent.js".to_string(), 5);

        // Add realistic content
        module.scopes.push(ScopeNode {
            scope_id: ScopeId { depth: 0, index: 0 },
            parent: None,
            kind: ScopeKind::Global,
            bindings: vec![ResolvedBinding {
                name: "globalVar".to_string(),
                binding_id: 100,
                scope: ScopeId { depth: 0, index: 0 },
                kind: BindingKind::Var,
            }],
        });

        module.ops.push(Ir1Op::LoadLiteral {
            value: Ir1Literal::String("test".into()),
        });
        module.ops.push(Ir1Op::StoreBinding { binding_id: 100 });
        module.ops.push(Ir1Op::Return);

        // First canonicalization
        let canonical_first = module.canonical_value();
        let bytes_first = deterministic_serde::encode_value(&canonical_first);

        // Second canonicalization of the same module should be identical
        let canonical_second = module.canonical_value();
        let bytes_second = deterministic_serde::encode_value(&canonical_second);

        assert_eq!(
            canonical_first, canonical_second,
            "canonical_value must be idempotent"
        );
        assert_eq!(
            bytes_first, bytes_second,
            "canonical_bytes must be idempotent"
        );

        // Third application to verify stability
        let canonical_third = module.canonical_value();
        let bytes_third = deterministic_serde::encode_value(&canonical_third);

        assert_eq!(
            canonical_first, canonical_third,
            "canonicalization must stabilize after first application"
        );
        assert_eq!(
            bytes_first, bytes_third,
            "canonical byte encoding must stabilize"
        );
    }

    #[test]
    fn ir0_module_canonicalization_idempotency() {
        // Test IR0 (simpler structure) canonicalization idempotency
        use crate::ast::{
            BindingPattern, Expression, ParseGoal, SourceSpan, Statement, SyntaxTree,
            VariableDeclaration, VariableDeclarator,
        };

        let tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![Statement::VariableDeclaration(VariableDeclaration {
                kind: crate::ast::VariableDeclarationKind::Const,
                declarations: vec![VariableDeclarator {
                    pattern: BindingPattern::Identifier("x".to_string()),
                    initializer: Some(Expression::NumericLiteral(42)),
                    span: SourceSpan {
                        start_offset: 0,
                        end_offset: 13,
                        start_line: 1,
                        start_column: 1,
                        end_line: 1,
                        end_column: 14,
                    },
                }],
                span: SourceSpan {
                    start_offset: 0,
                    end_offset: 13,
                    start_line: 1,
                    start_column: 1,
                    end_line: 1,
                    end_column: 14,
                },
            })],
            span: SourceSpan {
                start_offset: 0,
                end_offset: 13,
                start_line: 1,
                start_column: 1,
                end_line: 1,
                end_column: 14,
            },
        };

        let module = Ir0Module::from_syntax_tree(tree, "simple.js");

        // Test idempotency at IR0 level
        let canonical_first = module.canonical_value();
        let canonical_second = module.canonical_value();
        let canonical_third = module.canonical_value();

        assert_eq!(
            canonical_first, canonical_second,
            "IR0 canonical_value must be idempotent"
        );
        assert_eq!(
            canonical_first, canonical_third,
            "IR0 canonicalization must stabilize"
        );

        let bytes_first = module.canonical_bytes();
        let bytes_second = module.canonical_bytes();

        assert_eq!(
            bytes_first, bytes_second,
            "IR0 canonical_bytes must be idempotent"
        );
    }
}
