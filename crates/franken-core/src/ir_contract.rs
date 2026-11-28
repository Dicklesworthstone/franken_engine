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

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::ast::{AssignmentOperator, BinaryOperator, SyntaxTree, UnaryOperator};
use crate::deterministic_serde::{self, CanonicalValue};
use crate::hash_tiers::ContentHash;
use crate::ifc_artifacts::Label;
use crate::js_string::JsString;

fn is_false(value: &bool) -> bool {
    !*value
}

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
    /// `0.21.0` preserves strict property-write/delete semantics and separates
    /// own-property initialization from ordinary assignment. Core minor
    /// `0.20.0` is skipped because it identifies an incompatible engine wire.
    /// `0.19.0` adds typed object-literal accessor definition operations to
    /// IR1, IR2, and IR3. Core minors `0.16.0` through `0.18.0` are skipped
    /// because they identify incompatible `franken-engine` IR wires.
    /// `0.15.0` adds the explicit `Contained` execution outcome to serialized
    /// IR4 witnesses. Core minor `0.14.0` is intentionally skipped because it
    /// identifies an incompatible `franken-engine` IR wire.
    /// `0.13.0` adds explicit concise-object-method definition operations to
    /// serialized IR1, IR2, and IR3. Core minor `0.12.0` is intentionally
    /// skipped because that numeric version identifies an incompatible
    /// `franken-engine` IR wire. `0.11.0` adds explicit derived-constructor
    /// registration and `super()` construction operations to serialized IR1,
    /// IR2, and IR3. `0.10.0` adds
    /// the explicit `GeneratorBodyStart` boundary to serialized
    /// IR1, IR2, and IR3 so generator invocation can initialize parameters before
    /// suspending ahead of the body. `0.9.0` adds optional exact body-local
    /// lexical metadata to serialized IR1 function operations so deferred
    /// lowering preserves captured `let`/`const` semantics. `0.8.0` adds the
    /// boundary-crossing `Continue`
    /// reason to serialized IR1, IR2, and IR3 `IteratorClose` operations. Core
    /// minors `0.6.0` and `0.7.0` are intentionally skipped because those
    /// numeric versions identify incompatible `franken-engine` IR wires.
    /// `0.5.0` widened IR1 static property keys to exact UTF-16 [`JsString`]
    /// values. `0.4.0` widened IR1 module specifiers to exact UTF-16
    /// [`JsString`] values. `0.3.0` adds dedicated object-rest
    /// `CopyDataProperties` operations to IR1 and IR3. `0.2.0` widened
    /// JavaScript literal carriers and the IR3 constant pool to exact UTF-16
    /// [`JsString`] values. Historical
    /// well-formed strings retain their plain-string JSON wire shape;
    /// lone-surrogate values use `$wtf16`.
    pub const CURRENT: Self = Self {
        major: 0,
        minor: 21,
        patch: 0,
    };

    pub fn canonical_value(self) -> CanonicalValue {
        let mut map = BTreeMap::new();
        map.insert(
            "major".to_string(),
            CanonicalValue::U64(u64::from(self.major)),
        );
        map.insert(
            "minor".to_string(),
            CanonicalValue::U64(u64::from(self.minor)),
        );
        map.insert(
            "patch".to_string(),
            CanonicalValue::U64(u64::from(self.patch)),
        );
        CanonicalValue::Map(map)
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
        let mut map = BTreeMap::new();
        map.insert(
            "level".to_string(),
            CanonicalValue::String(self.level.as_str().to_string()),
        );
        map.insert(
            "schema_version".to_string(),
            self.schema_version.canonical_value(),
        );
        map.insert(
            "source_hash".to_string(),
            match &self.source_hash {
                Some(hash) => CanonicalValue::Bytes(hash.as_bytes().to_vec()),
                None => CanonicalValue::Null,
            },
        );
        map.insert(
            "source_label".to_string(),
            CanonicalValue::String(self.source_label.clone()),
        );
        CanonicalValue::Map(map)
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
}

impl Ir0Module {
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
        }
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        let mut map = BTreeMap::new();
        map.insert("header".to_string(), self.header.canonical_value());
        map.insert("tree".to_string(), self.tree.canonical_value());
        CanonicalValue::Map(map)
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let value = self.canonical_value();
        let bytes = deterministic_serde::encode_value(&value);
        deterministic_serde::drop_canonical_value_iteratively(value);
        bytes
    }

    pub fn content_hash(&self) -> ContentHash {
        let value = self.canonical_value();
        let hash = deterministic_serde::hash_value(&value);
        deterministic_serde::drop_canonical_value_iteratively(value);
        hash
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
        let mut map = BTreeMap::new();
        map.insert(
            "depth".to_string(),
            CanonicalValue::U64(u64::from(self.depth)),
        );
        map.insert(
            "index".to_string(),
            CanonicalValue::U64(u64::from(self.index)),
        );
        CanonicalValue::Map(map)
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
    pub fn canonical_value(&self) -> CanonicalValue {
        let mut map = BTreeMap::new();
        map.insert(
            "binding_id".to_string(),
            CanonicalValue::U64(u64::from(self.binding_id)),
        );
        map.insert(
            "kind".to_string(),
            CanonicalValue::String(self.kind.as_str().to_string()),
        );
        map.insert(
            "name".to_string(),
            CanonicalValue::String(self.name.clone()),
        );
        map.insert("scope".to_string(), self.scope.canonical_value());
        CanonicalValue::Map(map)
    }
}

fn canonical_resolved_binding_array(bindings: &[ResolvedBinding]) -> CanonicalValue {
    let mut bindings = bindings.to_vec();
    bindings.sort_by(|left, right| {
        left.binding_id
            .cmp(&right.binding_id)
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.scope.depth.cmp(&right.scope.depth))
            .then_with(|| left.scope.index.cmp(&right.scope.index))
            .then_with(|| left.kind.as_str().cmp(right.kind.as_str()))
    });
    CanonicalValue::Array(
        bindings
            .iter()
            .map(ResolvedBinding::canonical_value)
            .collect(),
    )
}

#[allow(clippy::box_collection)] // Matches the measured stack-bounding Ir1Op carrier.
fn boxed_vec_option_is_none_or_empty<T>(values: &Option<Box<Vec<T>>>) -> bool {
    values.as_ref().is_none_or(|values| values.is_empty())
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
        let mut map = BTreeMap::new();
        let mut bindings = self.bindings.clone();
        bindings.sort_by(|left, right| {
            left.binding_id
                .cmp(&right.binding_id)
                .then_with(|| left.name.cmp(&right.name))
                .then_with(|| left.scope.depth.cmp(&right.scope.depth))
                .then_with(|| left.scope.index.cmp(&right.scope.index))
                .then_with(|| left.kind.as_str().cmp(right.kind.as_str()))
        });
        map.insert(
            "bindings".to_string(),
            CanonicalValue::Array(
                bindings
                    .iter()
                    .map(ResolvedBinding::canonical_value)
                    .collect(),
            ),
        );
        map.insert(
            "kind".to_string(),
            CanonicalValue::String(self.kind.as_str().to_string()),
        );
        map.insert(
            "parent".to_string(),
            match self.parent {
                Some(parent) => parent.canonical_value(),
                None => CanonicalValue::Null,
            },
        );
        map.insert("scope_id".to_string(), self.scope_id.canonical_value());
        CanonicalValue::Map(map)
    }
}

/// Classification of scopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScopeKind {
    Global,
    Module,
    Function,
    Block,
    Catch,
}

impl ScopeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Module => "module",
            Self::Function => "function",
            Self::Block => "block",
            Self::Catch => "catch",
        }
    }
}

/// IR1 property-key operand. Static keys can be carried directly, while
/// computed members preserve the key on the value stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ir1PropertyKey {
    Static(JsString),
    Dynamic,
}

/// Accessor half installed by a typed property definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessorKind {
    Get,
    Set,
}

impl AccessorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Set => "set",
        }
    }
}

/// Historical class-accessor encoding, rejected in legacy artifacts that use
/// property writes. Current source treats this spelling as an ordinary key.
pub const IR_ACCESSOR_GET_PREFIX: &str = "__franken_ir_accessor_get__:";
/// Historical setter counterpart of `IR_ACCESSOR_GET_PREFIX`.
pub const IR_ACCESSOR_SET_PREFIX: &str = "__franken_ir_accessor_set__:";
/// Private function-object key carrying the parent constructor for `super()`.
pub const IR_SUPER_CONSTRUCTOR_PROPERTY: &str = "__franken_ir_super_constructor__";
/// Private function-object key carrying the parent prototype for `super.method()`.
pub const IR_SUPER_PROTOTYPE_PROPERTY: &str = "__franken_ir_super_prototype__";
/// Private function-object marker distinguishing derived constructors from base constructors.
pub const IR_DERIVED_CONSTRUCTOR_PROPERTY: &str = "__franken_ir_derived_constructor__";
/// Private function-object marker for the implicit `constructor(...args) { super(...args); }`.
pub const IR_DEFAULT_DERIVED_CONSTRUCTOR_PROPERTY: &str =
    "__franken_ir_default_derived_constructor__";

impl Ir1PropertyKey {
    pub fn canonical_value(&self) -> CanonicalValue {
        let mut map = BTreeMap::new();
        match self {
            Self::Static(key) => {
                map.insert(
                    "kind".to_string(),
                    CanonicalValue::String("static".to_string()),
                );
                map.insert("value".to_string(), key.canonical_value());
            }
            Self::Dynamic => {
                map.insert(
                    "kind".to_string(),
                    CanonicalValue::String("dynamic".to_string()),
                );
            }
        }
        CanonicalValue::Map(map)
    }
}

/// Why an iterator is being closed (replay-visible).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IteratorCloseReason {
    /// Normal loop exit via `break`.
    Break,
    /// A labelled `continue` crossing this iterator's loop boundary.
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
// The optional boxed metadata vector on function variants is intentionally a
// thin pointer: storing Vec inline regressed recursive lowering's stack use.
#[allow(clippy::box_collection)]
pub enum Ir1Op {
    /// Load a literal value.
    LoadLiteral { value: Ir1Literal },
    /// Reference a resolved binding.
    LoadBinding { binding_id: BindingId },
    /// Store to a resolved binding.
    StoreBinding { binding_id: BindingId },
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
    ImportModule { specifier: JsString },
    /// Export a binding from the module.
    ExportBinding { name: String, binding_id: BindingId },
    /// Await an expression (async context).
    Await,
    /// Yield a value from a generator function.  When `delegate` is true the
    /// operand is an iterable whose values are forwarded (`yield*`).
    Yield { delegate: bool },
    /// Internal boundary between generator FunctionDeclarationInstantiation
    /// (including parameter defaults) and evaluation of the generator body.
    /// Generator invocation executes through this marker synchronously; the
    /// first `.next()` resumes immediately after it.
    GeneratorBodyStart,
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
    /// below it, while static keys are carried directly in the op.
    SetProperty { key: Ir1PropertyKey },
    /// Define a concise object method while retaining the target object.
    /// Static stack: `[..., object, function] -> [..., object]`; dynamic stack:
    /// `[..., object, key, function] -> [..., object]`.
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
    /// Copy enumerable own properties for object-rest binding semantics.
    ///
    /// Stack: `[..., target, source, excluded_0, ..., excluded_n]` ->
    /// `[..., target]`. Excluded property keys are filtered before property
    /// values are read; unlike object-literal spread, a nullish source is an
    /// error.
    CopyDataProperties { excluded_count: u32 },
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
        /// Names of variables from enclosing scopes referenced inside
        /// the function body (free variables / upvalues).  The IR3
        /// lowering uses these to emit scope-chain capture instructions.
        free_vars: Vec<String>,
        /// Body-scope binding ids paired index-wise with `free_vars`
        /// (bd-snlhk): carries the exact id->name mapping so the deferred
        /// IR3 pass never reconstructs it heuristically.
        free_var_ids: Vec<BindingId>,
        /// Enclosing-scope binding ids paired index-wise with `free_vars`.
        /// These identify the exact captured binding when multiple lexical
        /// scopes contain the same name. Legacy IR1 artifacts predate this
        /// additive field and deserialize it as empty; lowering then rejects
        /// captured functions whose parallel metadata vectors do not match.
        #[serde(default)]
        free_var_outer_ids: Vec<BindingId>,
        /// Exact body-local lexical metadata for bindings captured by an
        /// immediate child function. It survives detachment from the IR1 scope
        /// tree for deferred IR3 lowering. Empty metadata remains wire-
        /// compatible with historical IR1 artifacts.
        #[serde(default, skip_serializing_if = "boxed_vec_option_is_none_or_empty")]
        local_lexical_bindings: Option<Box<Vec<ResolvedBinding>>>,
        /// True when the source function is a generator (`function*`).
        is_generator: bool,
        /// Index into `param_names` of the rest parameter (`...xs`), if any.
        /// The interpreter binds this slot to an Array of trailing arguments.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rest_param_index: Option<u32>,
    },
    /// Create a function value (expression position — arrow functions and
    /// function expressions).  The resulting value is pushed onto the stack.
    CreateFunction {
        name: Option<String>,
        param_names: Vec<String>,
        body_ops: Vec<Ir1Op>,
        /// Free variables from enclosing scope (see DeclareFunction).
        free_vars: Vec<String>,
        /// Body-scope binding ids paired index-wise with `free_vars`
        /// (see DeclareFunction; bd-snlhk).
        free_var_ids: Vec<BindingId>,
        /// Exact enclosing-scope binding ids paired with `free_vars` (see
        /// DeclareFunction). See that variant for the legacy-artifact posture.
        #[serde(default)]
        free_var_outer_ids: Vec<BindingId>,
        /// Exact captured body-local `let`/`const` metadata (see
        /// DeclareFunction).
        #[serde(default, skip_serializing_if = "boxed_vec_option_is_none_or_empty")]
        local_lexical_bindings: Option<Box<Vec<ResolvedBinding>>>,
        /// True when the source function is a generator (`function*`).
        is_generator: bool,
        /// True when this expression is an arrow rather than an ordinary
        /// function expression. Omitted for `false` to preserve legacy
        /// artifact and canonical-hash shapes.
        #[serde(default, skip_serializing_if = "is_false")]
        is_arrow: bool,
        /// Index into `param_names` of the rest parameter (`...xs`), if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rest_param_index: Option<u32>,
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
    /// Discard the completion record owned by a finally block whose own
    /// break/continue overrides that completion.
    DiscardAbruptCompletion,
    /// Pop/discard top-of-stack value.
    Pop,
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
    /// Close an iterator (for..of abrupt completion path): pop iterator record,
    /// call `.return()` if the method exists.  `reason` is a replay-visible tag.
    IteratorClose { reason: IteratorCloseReason },
    /// Construct (new): pop callee + N args, invoke as constructor, push result.
    Construct { arg_count: u32 },
    /// Template literal: concatenate N quasis with N-1 expressions.
    /// Pops 2*N - 1 values: quasi[0], expr[0], quasi[1], ..., quasi[N-1].
    TemplateLiteral { quasi_count: u32 },
    /// Host call: invoke a runtime capability by name, consuming arg_count
    /// values from the stack and pushing the result.
    HostCall { capability: String, arg_count: u32 },
    /// Marks an async function's body before its parameter prologue. Keeping
    /// the mode inside `body_ops` preserves the public function-variant fields
    /// and every synchronous artifact's existing wire/canonical shape.
    AsyncFunctionStart,
    /// Define one accessor half, retaining the target object. Uses the same
    /// static/dynamic stack shape as `DefineMethod` and preserves Symbol keys.
    DefineAccessor {
        key: Ir1PropertyKey,
        kind: AccessorKind,
    },
    /// Property read with a distinct receiver (for `super`). The receiver is
    /// above the ordinary GetProperty operands on the value stack.
    GetPropertyWithReceiver { key: Ir1PropertyKey },
    /// Property write with a distinct receiver (for `super`). The receiver is
    /// above the ordinary SetProperty operands, including the assigned value.
    SetPropertyWithReceiver { key: Ir1PropertyKey },
    /// Strict assignment: a refused [[Set]] throws a TypeError.
    SetPropertyStrict { key: Ir1PropertyKey },
    /// Strict assignment through a distinct receiver, as for class `super`.
    SetPropertyWithReceiverStrict { key: Ir1PropertyKey },
    /// Strict deletion: a refused [[Delete]] throws a TypeError.
    DeletePropertyStrict { key: Ir1PropertyKey },
    /// Define an own writable/configurable data property without consulting
    /// inherited setters. The stack shape and completion match SetProperty.
    DefineOwnProperty {
        key: Ir1PropertyKey,
        enumerable: bool,
        /// SetFunctionName for a freshly created computed class method.
        infer_name: bool,
        /// A typed class accessor definition; raw property names never select it.
        accessor_kind: Option<AccessorKind>,
    },
}

impl Ir1Op {
    pub fn canonical_value(&self) -> CanonicalValue {
        let mut map = BTreeMap::new();
        match self {
            Self::AsyncFunctionStart => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("async_function_start".to_string()),
                );
            }
            Self::LoadLiteral { value } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("load_literal".to_string()),
                );
                map.insert("value".to_string(), value.canonical_value());
            }
            Self::LoadBinding { binding_id } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("load_binding".to_string()),
                );
                map.insert(
                    "binding_id".to_string(),
                    CanonicalValue::U64(u64::from(*binding_id)),
                );
            }
            Self::StoreBinding { binding_id } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("store_binding".to_string()),
                );
                map.insert(
                    "binding_id".to_string(),
                    CanonicalValue::U64(u64::from(*binding_id)),
                );
            }
            Self::Call { arg_count } => {
                map.insert("op".to_string(), CanonicalValue::String("call".to_string()));
                map.insert(
                    "arg_count".to_string(),
                    CanonicalValue::U64(u64::from(*arg_count)),
                );
            }
            Self::CallMethod { arg_count } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("call_method".to_string()),
                );
                map.insert(
                    "arg_count".to_string(),
                    CanonicalValue::U64(u64::from(*arg_count)),
                );
            }
            Self::Return => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("return".to_string()),
                );
            }
            Self::ImportModule { specifier } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("import_module".to_string()),
                );
                map.insert("specifier".to_string(), specifier.canonical_value());
            }
            Self::ExportBinding { name, binding_id } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("export_binding".to_string()),
                );
                map.insert(
                    "binding_id".to_string(),
                    CanonicalValue::U64(u64::from(*binding_id)),
                );
                map.insert("name".to_string(), CanonicalValue::String(name.clone()));
            }
            Self::Await => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("await".to_string()),
                );
            }
            Self::Yield { delegate } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("yield".to_string()),
                );
                map.insert("delegate".to_string(), CanonicalValue::Bool(*delegate));
            }
            Self::GeneratorBodyStart => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("generator_body_start".to_string()),
                );
            }
            Self::Nop => {
                map.insert("op".to_string(), CanonicalValue::String("nop".to_string()));
            }
            Self::BinaryOp { operator } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("binary_op".to_string()),
                );
                map.insert(
                    "operator".to_string(),
                    CanonicalValue::String(operator.as_str().to_string()),
                );
            }
            Self::UnaryOp { operator } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("unary_op".to_string()),
                );
                map.insert(
                    "operator".to_string(),
                    CanonicalValue::String(operator.as_str().to_string()),
                );
            }
            Self::AssignOp {
                binding_id,
                operator,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("assign_op".to_string()),
                );
                map.insert(
                    "binding_id".to_string(),
                    CanonicalValue::U64(u64::from(*binding_id)),
                );
                map.insert(
                    "operator".to_string(),
                    CanonicalValue::String(operator.as_str().to_string()),
                );
            }
            Self::Label { id } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("label".to_string()),
                );
                map.insert("id".to_string(), CanonicalValue::U64(u64::from(*id)));
            }
            Self::Jump { label_id } => {
                map.insert("op".to_string(), CanonicalValue::String("jump".to_string()));
                map.insert(
                    "label_id".to_string(),
                    CanonicalValue::U64(u64::from(*label_id)),
                );
            }
            Self::JumpIfFalsy { label_id } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("jump_if_falsy".to_string()),
                );
                map.insert(
                    "label_id".to_string(),
                    CanonicalValue::U64(u64::from(*label_id)),
                );
            }
            Self::JumpIfFalsyConsume { label_id } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("jump_if_falsy_consume".to_string()),
                );
                map.insert(
                    "label_id".to_string(),
                    CanonicalValue::U64(u64::from(*label_id)),
                );
            }
            Self::JumpIfTruthy { label_id } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("jump_if_truthy".to_string()),
                );
                map.insert(
                    "label_id".to_string(),
                    CanonicalValue::U64(u64::from(*label_id)),
                );
            }
            Self::JumpIfNullish { label_id } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("jump_if_nullish".to_string()),
                );
                map.insert(
                    "label_id".to_string(),
                    CanonicalValue::U64(u64::from(*label_id)),
                );
            }
            Self::GetProperty { key } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("get_property".to_string()),
                );
                map.insert("key".to_string(), key.canonical_value());
            }
            Self::SetProperty { key } | Self::SetPropertyStrict { key } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String(
                        if matches!(self, Self::SetPropertyStrict { .. }) {
                            "set_property_strict"
                        } else {
                            "set_property"
                        }
                        .to_string(),
                    ),
                );
                map.insert("key".to_string(), key.canonical_value());
            }
            Self::DefineMethod { key } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("define_method".to_string()),
                );
                map.insert("key".to_string(), key.canonical_value());
            }
            Self::DefineAccessor { key, kind } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("define_accessor".to_string()),
                );
                map.insert("key".to_string(), key.canonical_value());
                map.insert(
                    "kind".to_string(),
                    CanonicalValue::String(kind.as_str().to_string()),
                );
            }
            Self::GetPropertyWithReceiver { key }
            | Self::SetPropertyWithReceiver { key }
            | Self::SetPropertyWithReceiverStrict { key } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String(
                        match self {
                            Self::GetPropertyWithReceiver { .. } => "get_property_with_receiver",
                            Self::SetPropertyWithReceiverStrict { .. } => {
                                "set_property_with_receiver_strict"
                            }
                            _ => "set_property_with_receiver",
                        }
                        .to_string(),
                    ),
                );
                map.insert("key".to_string(), key.canonical_value());
            }
            Self::DeleteProperty { key } | Self::DeletePropertyStrict { key } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String(
                        if matches!(self, Self::DeletePropertyStrict { .. }) {
                            "delete_property_strict"
                        } else {
                            "delete_property"
                        }
                        .to_string(),
                    ),
                );
                map.insert("key".to_string(), key.canonical_value());
            }
            Self::DefineOwnProperty {
                key,
                enumerable,
                infer_name,
                accessor_kind,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("define_own_property".to_string()),
                );
                map.insert("key".to_string(), key.canonical_value());
                map.insert("enumerable".to_string(), CanonicalValue::Bool(*enumerable));
                map.insert("infer_name".to_string(), CanonicalValue::Bool(*infer_name));
                if let Some(kind) = accessor_kind {
                    map.insert(
                        "accessor_kind".to_string(),
                        CanonicalValue::String(kind.as_str().to_string()),
                    );
                }
            }
            Self::NewArray { count } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("new_array".to_string()),
                );
                map.insert("count".to_string(), CanonicalValue::U64(u64::from(*count)));
            }
            Self::NewObject { count } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("new_object".to_string()),
                );
                map.insert("count".to_string(), CanonicalValue::U64(u64::from(*count)));
            }
            Self::ArrayPush => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("array_push".to_string()),
                );
            }
            Self::ArraySlice => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("array_slice".to_string()),
                );
            }
            Self::SpreadIntoArray => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("spread_into_array".to_string()),
                );
            }
            Self::SpreadIntoObject => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("spread_into_object".to_string()),
                );
            }
            Self::CopyDataProperties { excluded_count } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("copy_data_properties".to_string()),
                );
                map.insert(
                    "excluded_count".to_string(),
                    CanonicalValue::U64(u64::from(*excluded_count)),
                );
            }
            Self::Throw => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("throw".to_string()),
                );
            }
            Self::LoadThis => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("load_this".to_string()),
                );
            }
            Self::LoadNewTarget => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("load_new_target".to_string()),
                );
            }
            Self::LoadSuper => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("load_super".to_string()),
                );
            }
            Self::DeclareFunction {
                name,
                binding_id,
                param_names,
                body_ops,
                free_vars,
                free_var_ids,
                free_var_outer_ids,
                local_lexical_bindings,
                is_generator,
                rest_param_index,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("declare_function".to_string()),
                );
                map.insert("name".to_string(), CanonicalValue::String(name.clone()));
                map.insert(
                    "binding_id".to_string(),
                    CanonicalValue::U64(u64::from(*binding_id)),
                );
                map.insert(
                    "param_names".to_string(),
                    CanonicalValue::Array(
                        param_names
                            .iter()
                            .map(|s| CanonicalValue::String(s.clone()))
                            .collect(),
                    ),
                );
                map.insert(
                    "body_ops".to_string(),
                    CanonicalValue::Array(body_ops.iter().map(Ir1Op::canonical_value).collect()),
                );
                map.insert(
                    "free_vars".to_string(),
                    CanonicalValue::Array(
                        free_vars
                            .iter()
                            .map(|s| CanonicalValue::String(s.clone()))
                            .collect(),
                    ),
                );
                map.insert(
                    "free_var_ids".to_string(),
                    CanonicalValue::Array(
                        free_var_ids
                            .iter()
                            .map(|id| CanonicalValue::U64(u64::from(*id)))
                            .collect(),
                    ),
                );
                map.insert(
                    "free_var_outer_ids".to_string(),
                    CanonicalValue::Array(
                        free_var_outer_ids
                            .iter()
                            .map(|id| CanonicalValue::U64(u64::from(*id)))
                            .collect(),
                    ),
                );
                if let Some(local_lexical_bindings) = local_lexical_bindings
                    .as_deref()
                    .filter(|bindings| !bindings.is_empty())
                {
                    map.insert(
                        "local_lexical_bindings".to_string(),
                        canonical_resolved_binding_array(local_lexical_bindings),
                    );
                }
                map.insert(
                    "is_generator".to_string(),
                    CanonicalValue::Bool(*is_generator),
                );
                if let Some(rest_param_index) = rest_param_index {
                    map.insert(
                        "rest_param_index".to_string(),
                        CanonicalValue::U64(u64::from(*rest_param_index)),
                    );
                }
            }
            Self::CreateFunction {
                name,
                param_names,
                body_ops,
                free_vars,
                free_var_ids,
                free_var_outer_ids,
                local_lexical_bindings,
                is_generator,
                is_arrow,
                rest_param_index,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("create_function".to_string()),
                );
                map.insert(
                    "name".to_string(),
                    name.as_ref()
                        .map_or(CanonicalValue::Null, |n| CanonicalValue::String(n.clone())),
                );
                map.insert(
                    "param_names".to_string(),
                    CanonicalValue::Array(
                        param_names
                            .iter()
                            .map(|s| CanonicalValue::String(s.clone()))
                            .collect(),
                    ),
                );
                map.insert(
                    "body_ops".to_string(),
                    CanonicalValue::Array(body_ops.iter().map(Ir1Op::canonical_value).collect()),
                );
                map.insert(
                    "free_vars".to_string(),
                    CanonicalValue::Array(
                        free_vars
                            .iter()
                            .map(|s| CanonicalValue::String(s.clone()))
                            .collect(),
                    ),
                );
                map.insert(
                    "free_var_ids".to_string(),
                    CanonicalValue::Array(
                        free_var_ids
                            .iter()
                            .map(|id| CanonicalValue::U64(u64::from(*id)))
                            .collect(),
                    ),
                );
                map.insert(
                    "free_var_outer_ids".to_string(),
                    CanonicalValue::Array(
                        free_var_outer_ids
                            .iter()
                            .map(|id| CanonicalValue::U64(u64::from(*id)))
                            .collect(),
                    ),
                );
                if let Some(local_lexical_bindings) = local_lexical_bindings
                    .as_deref()
                    .filter(|bindings| !bindings.is_empty())
                {
                    map.insert(
                        "local_lexical_bindings".to_string(),
                        canonical_resolved_binding_array(local_lexical_bindings),
                    );
                }
                map.insert(
                    "is_generator".to_string(),
                    CanonicalValue::Bool(*is_generator),
                );
                if *is_arrow {
                    map.insert("is_arrow".to_string(), CanonicalValue::Bool(true));
                }
                if let Some(rest_param_index) = rest_param_index {
                    map.insert(
                        "rest_param_index".to_string(),
                        CanonicalValue::U64(u64::from(*rest_param_index)),
                    );
                }
            }
            Self::BeginTry {
                catch_label,
                finally_label,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("begin_try".to_string()),
                );
                map.insert(
                    "catch_label".to_string(),
                    CanonicalValue::U64(u64::from(*catch_label)),
                );
                map.insert(
                    "finally_label".to_string(),
                    match finally_label {
                        Some(fl) => CanonicalValue::U64(u64::from(*fl)),
                        None => CanonicalValue::Null,
                    },
                );
            }
            Self::EndTry => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("end_try".to_string()),
                );
            }
            Self::EnterFinally => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("enter_finally".to_string()),
                );
            }
            Self::EndFinally => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("end_finally".to_string()),
                );
            }
            Self::DiscardAbruptCompletion => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("discard_abrupt_completion".to_string()),
                );
            }
            Self::Pop => {
                map.insert("op".to_string(), CanonicalValue::String("pop".to_string()));
            }
            Self::ForInInit => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("for_in_init".to_string()),
                );
            }
            Self::ForInNext { done_label } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("for_in_next".to_string()),
                );
                map.insert(
                    "done_label".to_string(),
                    CanonicalValue::U64(u64::from(*done_label)),
                );
            }
            Self::ForOfInit => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("for_of_init".to_string()),
                );
            }
            Self::ForOfNext { done_label } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("for_of_next".to_string()),
                );
                map.insert(
                    "done_label".to_string(),
                    CanonicalValue::U64(u64::from(*done_label)),
                );
            }
            Self::IteratorClose { reason } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("iterator_close".to_string()),
                );
                map.insert(
                    "reason".to_string(),
                    CanonicalValue::String(reason.as_str().to_string()),
                );
            }
            Self::Construct { arg_count } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("construct".to_string()),
                );
                map.insert(
                    "arg_count".to_string(),
                    CanonicalValue::U64(u64::from(*arg_count)),
                );
            }
            Self::ConstructSuper { arg_count } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("construct_super".to_string()),
                );
                map.insert(
                    "arg_count".to_string(),
                    CanonicalValue::U64(u64::from(*arg_count)),
                );
            }
            Self::RegisterDerivedConstructor {
                default_constructor,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("register_derived_constructor".to_string()),
                );
                map.insert(
                    "default_constructor".to_string(),
                    CanonicalValue::Bool(*default_constructor),
                );
            }
            Self::TemplateLiteral { quasi_count } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("template_literal".to_string()),
                );
                map.insert(
                    "quasi_count".to_string(),
                    CanonicalValue::U64(u64::from(*quasi_count)),
                );
            }
            Self::HostCall {
                capability,
                arg_count,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("host_call".to_string()),
                );
                map.insert(
                    "capability".to_string(),
                    CanonicalValue::String(capability.clone()),
                );
                map.insert(
                    "arg_count".to_string(),
                    CanonicalValue::U64(u64::from(*arg_count)),
                );
            }
        }
        CanonicalValue::Map(map)
    }
}

/// Literal values in IR1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ir1Literal {
    String(JsString),
    Integer(i64),
    /// Floating-point literal stored as IEEE 754 bits for deterministic serde.
    Float(u64),
    Boolean(bool),
    Null,
    Undefined,
}

impl Ir1Literal {
    pub fn canonical_value(&self) -> CanonicalValue {
        let mut map = BTreeMap::new();
        match self {
            Self::String(value) => {
                map.insert(
                    "kind".to_string(),
                    CanonicalValue::String("string".to_string()),
                );
                map.insert("value".to_string(), value.canonical_value());
            }
            Self::Integer(value) => {
                map.insert(
                    "kind".to_string(),
                    CanonicalValue::String("integer".to_string()),
                );
                map.insert("value".to_string(), CanonicalValue::I64(*value));
            }
            Self::Float(bits) => {
                map.insert(
                    "kind".to_string(),
                    CanonicalValue::String("float".to_string()),
                );
                map.insert("bits".to_string(), CanonicalValue::U64(*bits));
            }
            Self::Boolean(value) => {
                map.insert(
                    "kind".to_string(),
                    CanonicalValue::String("boolean".to_string()),
                );
                map.insert("value".to_string(), CanonicalValue::Bool(*value));
            }
            Self::Null => {
                map.insert(
                    "kind".to_string(),
                    CanonicalValue::String("null".to_string()),
                );
            }
            Self::Undefined => {
                map.insert(
                    "kind".to_string(),
                    CanonicalValue::String("undefined".to_string()),
                );
            }
        }
        CanonicalValue::Map(map)
    }
}

/// IR1 module: scope-resolved, position-independent spec-level representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ir1Module {
    pub header: IrHeader,
    /// Scope tree capturing all bindings.
    pub scopes: Vec<ScopeNode>,
    /// Flattened operation sequence.
    pub ops: Vec<Ir1Op>,
}

impl Ir1Module {
    pub fn new(source_hash: ContentHash, source_label: impl Into<String>) -> Self {
        Self {
            header: IrHeader {
                schema_version: IrSchemaVersion::CURRENT,
                level: IrLevel::Ir1,
                source_hash: Some(source_hash),
                source_label: source_label.into(),
            },
            scopes: Vec::new(),
            ops: Vec::new(),
        }
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        let mut map = BTreeMap::new();
        map.insert("header".to_string(), self.header.canonical_value());
        map.insert(
            "ops".to_string(),
            CanonicalValue::Array(self.ops.iter().map(Ir1Op::canonical_value).collect()),
        );
        map.insert(
            "scopes".to_string(),
            CanonicalValue::Array(self.scopes.iter().map(ScopeNode::canonical_value).collect()),
        );
        CanonicalValue::Map(map)
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let value = self.canonical_value();
        let bytes = deterministic_serde::encode_value(&value);
        deterministic_serde::drop_canonical_value_iteratively(value);
        bytes
    }

    pub fn content_hash(&self) -> ContentHash {
        let value = self.canonical_value();
        let hash = deterministic_serde::hash_value(&value);
        deterministic_serde::drop_canonical_value_iteratively(value);
        hash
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
        CanonicalValue::String(self.0.clone())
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
        let mut map = BTreeMap::new();
        map.insert(
            "data_label".to_string(),
            CanonicalValue::String(format!("{}", self.data_label)),
        );
        map.insert(
            "declassification_required".to_string(),
            CanonicalValue::Bool(self.declassification_required),
        );
        map.insert(
            "sink_clearance".to_string(),
            CanonicalValue::String(format!("{}", self.sink_clearance)),
        );
        CanonicalValue::Map(map)
    }
}

/// IR2 operation — capability-annotated and flow-labeled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ir2Op {
    /// The underlying IR1 operation.
    pub inner: Ir1Op,
    /// Effect boundary classification.
    pub effect: EffectBoundary,
    /// Required capability (if this operation needs one).
    pub required_capability: Option<CapabilityTag>,
    /// IFC flow annotation (if data flows through this operation).
    pub flow: Option<FlowAnnotation>,
}

impl Ir2Op {
    pub fn canonical_value(&self) -> CanonicalValue {
        let mut map = BTreeMap::new();
        map.insert(
            "effect".to_string(),
            CanonicalValue::String(self.effect.as_str().to_string()),
        );
        map.insert(
            "flow".to_string(),
            match &self.flow {
                Some(flow) => flow.canonical_value(),
                None => CanonicalValue::Null,
            },
        );
        map.insert("inner".to_string(), self.inner.canonical_value());
        map.insert(
            "required_capability".to_string(),
            match &self.required_capability {
                Some(cap) => cap.canonical_value(),
                None => CanonicalValue::Null,
            },
        );
        CanonicalValue::Map(map)
    }
}

/// IR2 module: capability-annotated, IFC-labeled semantic representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ir2Module {
    pub header: IrHeader,
    /// Scope tree (inherited from IR1).
    pub scopes: Vec<ScopeNode>,
    /// Capability-annotated operation sequence.
    pub ops: Vec<Ir2Op>,
    /// Aggregate set of capabilities required by this module.
    pub required_capabilities: Vec<CapabilityTag>,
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
        }
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        let mut map = BTreeMap::new();
        map.insert("header".to_string(), self.header.canonical_value());
        map.insert(
            "ops".to_string(),
            CanonicalValue::Array(self.ops.iter().map(Ir2Op::canonical_value).collect()),
        );
        map.insert(
            "required_capabilities".to_string(),
            CanonicalValue::Array(
                self.required_capabilities
                    .iter()
                    .map(CapabilityTag::canonical_value)
                    .collect(),
            ),
        );
        map.insert(
            "scopes".to_string(),
            CanonicalValue::Array(self.scopes.iter().map(ScopeNode::canonical_value).collect()),
        );
        CanonicalValue::Map(map)
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let value = self.canonical_value();
        let bytes = deterministic_serde::encode_value(&value);
        deterministic_serde::drop_canonical_value_iteratively(value);
        bytes
    }

    pub fn content_hash(&self) -> ContentHash {
        let value = self.canonical_value();
        let hash = deterministic_serde::hash_value(&value);
        deterministic_serde::drop_canonical_value_iteratively(value);
        hash
    }
}

// ---------------------------------------------------------------------------
// IR3 — ExecIR (flat instruction stream with proof linkage)
// ---------------------------------------------------------------------------

/// Register index for the flat register machine.
pub type Reg = u32;

/// Instruction index into the flat instruction array.
pub type InstrIndex = u32;

/// Register range [start, start+count).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegRange {
    pub start: Reg,
    pub count: u32,
}

impl RegRange {
    pub fn canonical_value(self) -> CanonicalValue {
        let mut map = BTreeMap::new();
        map.insert(
            "count".to_string(),
            CanonicalValue::U64(u64::from(self.count)),
        );
        map.insert(
            "start".to_string(),
            CanonicalValue::U64(u64::from(self.start)),
        );
        CanonicalValue::Map(map)
    }
}

/// IR3 instruction set — flat, indexed operations for the register machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ir3Instruction {
    /// Load an integer constant into a register.
    LoadInt { dst: Reg, value: i64 },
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
    /// Capability-checked hostcall.
    HostCall {
        capability: CapabilityTag,
        args: RegRange,
        dst: Reg,
    },
    /// Object property read: dst = obj[key].
    GetProperty { obj: Reg, key: Reg, dst: Reg },
    /// Object property write: obj[key] = val.
    SetProperty { obj: Reg, key: Reg, val: Reg },
    /// Define a concise method with `func.[[HomeObject]] = obj`, then install
    /// it as the own property `obj[key]`.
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
    /// Copy enumerable own properties from `source` to `target` for object-rest
    /// binding semantics. `excluded` names keys that must be filtered before
    /// reading values; `value_dst` is reserved for resumable property reads.
    CopyDataProperties {
        target: Reg,
        source: Reg,
        excluded: RegRange,
        value_dst: Reg,
    },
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
    /// End a finally block and propagate its owned completion record, if any.
    EndFinally,
    /// Discard the owned completion record when a break/continue issued from
    /// inside a finally body overrides it.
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
    /// Push a capture slot name for the next CreateClosure.
    /// The interpreter resolves the name in the current scope chain
    /// and records the binding reference as a closure capture.
    PushCapture { name_pool_index: u32 },
    /// Push a new scope/environment onto the runtime scope chain.
    PushScope,
    /// Pop the innermost scope/environment from the runtime scope chain.
    PopScope,
    /// Declare a variable binding in the current scope.
    /// `kind`: 0=var, 1=let, 2=const, 3=parameter, 4=function.
    DeclareBinding { name_pool_index: u32, kind: u8 },
    /// Load a variable from the scope chain by name (walking outward).
    LoadScoped { dst: Reg, name_pool_index: u32 },
    /// Store a value into a variable in the scope chain by name.
    StoreScoped { src: Reg, name_pool_index: u32 },
    /// Initialize a let/const binding (move it out of TDZ).
    InitBinding { name_pool_index: u32, src: Reg },
    /// Load (and evaluate) an ES module; returns the namespace object.
    ImportModule { specifier: Reg, dst: Reg },
    /// Register an export binding for the current module.
    ExportBinding { name_pool_index: u32, src: Reg },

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
    /// Suspend a freshly invoked generator after its parameter environment is
    /// initialized but before any source body statement is evaluated.
    GeneratorBodyStart,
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
    /// Install a getter/setter with its lexical [[HomeObject]], preserving the
    /// other accessor half when the existing own descriptor is an accessor.
    DefineAccessor {
        obj: Reg,
        key: Reg,
        func: Reg,
        kind: AccessorKind,
    },
    /// Read through `obj`'s prototype chain while invoking accessors on `receiver`.
    GetPropertyWithReceiver {
        obj: Reg,
        key: Reg,
        receiver: Reg,
        dst: Reg,
    },
    /// Look up a setter through `obj`; call it or create a data property on `receiver`.
    SetPropertyWithReceiver {
        obj: Reg,
        key: Reg,
        receiver: Reg,
        val: Reg,
    },
    /// Strict-mode [[Set]], preserving refusal as a catchable TypeError.
    SetPropertyStrict { obj: Reg, key: Reg, val: Reg },
    /// Strict-mode [[Set]] with an explicit receiver.
    SetPropertyWithReceiverStrict {
        obj: Reg,
        key: Reg,
        receiver: Reg,
        val: Reg,
    },
    /// Strict-mode [[Delete]], preserving refusal as a catchable TypeError.
    DeletePropertyStrict { obj: Reg, key: Reg, dst: Reg },
    /// Own writable/configurable property initialization, bypassing inherited
    /// setters and inherited non-writable data properties.
    DefineOwnProperty {
        obj: Reg,
        key: Reg,
        val: Reg,
        enumerable: bool,
        infer_name: bool,
        accessor_kind: Option<AccessorKind>,
    },
}

impl Ir3Instruction {
    pub fn canonical_value(&self) -> CanonicalValue {
        let mut map = BTreeMap::new();
        match self {
            Self::LoadInt { dst, value } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("load_int".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("value".to_string(), CanonicalValue::I64(*value));
            }
            Self::LoadFloat { dst, bits } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("load_float".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("bits".to_string(), CanonicalValue::U64(*bits));
            }
            Self::LoadStr { dst, pool_index } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("load_str".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert(
                    "pool_index".to_string(),
                    CanonicalValue::U64(u64::from(*pool_index)),
                );
            }
            Self::LoadBool { dst, value } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("load_bool".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("value".to_string(), CanonicalValue::Bool(*value));
            }
            Self::LoadNull { dst } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("load_null".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
            }
            Self::LoadUndefined { dst } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("load_undefined".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
            }
            Self::Add { dst, lhs, rhs } => {
                map.insert("op".to_string(), CanonicalValue::String("add".to_string()));
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::Sub { dst, lhs, rhs } => {
                map.insert("op".to_string(), CanonicalValue::String("sub".to_string()));
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::Mul { dst, lhs, rhs } => {
                map.insert("op".to_string(), CanonicalValue::String("mul".to_string()));
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::Div { dst, lhs, rhs } => {
                map.insert("op".to_string(), CanonicalValue::String("div".to_string()));
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::ForInInit { src, dst } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("for_in_init".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("src".to_string(), CanonicalValue::U64(u64::from(*src)));
            }
            Self::ForInNext {
                iterator,
                value_dst,
                done_target,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("for_in_next".to_string()),
                );
                map.insert(
                    "done_target".to_string(),
                    CanonicalValue::U64(u64::from(*done_target)),
                );
                map.insert(
                    "iterator".to_string(),
                    CanonicalValue::U64(u64::from(*iterator)),
                );
                map.insert(
                    "value_dst".to_string(),
                    CanonicalValue::U64(u64::from(*value_dst)),
                );
            }
            Self::ForOfInit { src, dst } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("for_of_init".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("src".to_string(), CanonicalValue::U64(u64::from(*src)));
            }
            Self::ForOfNext {
                iterator,
                value_dst,
                done_target,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("for_of_next".to_string()),
                );
                map.insert(
                    "done_target".to_string(),
                    CanonicalValue::U64(u64::from(*done_target)),
                );
                map.insert(
                    "iterator".to_string(),
                    CanonicalValue::U64(u64::from(*iterator)),
                );
                map.insert(
                    "value_dst".to_string(),
                    CanonicalValue::U64(u64::from(*value_dst)),
                );
            }
            Self::IteratorClose { iterator, reason } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("iterator_close".to_string()),
                );
                map.insert(
                    "iterator".to_string(),
                    CanonicalValue::U64(u64::from(*iterator)),
                );
                map.insert(
                    "reason".to_string(),
                    CanonicalValue::String(reason.as_str().to_string()),
                );
            }
            Self::Move { dst, src } => {
                map.insert("op".to_string(), CanonicalValue::String("move".to_string()));
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("src".to_string(), CanonicalValue::U64(u64::from(*src)));
            }
            Self::Jump { target } => {
                map.insert("op".to_string(), CanonicalValue::String("jump".to_string()));
                map.insert(
                    "target".to_string(),
                    CanonicalValue::U64(u64::from(*target)),
                );
            }
            Self::JumpIf { cond, target } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("jump_if".to_string()),
                );
                map.insert("cond".to_string(), CanonicalValue::U64(u64::from(*cond)));
                map.insert(
                    "target".to_string(),
                    CanonicalValue::U64(u64::from(*target)),
                );
            }
            Self::JumpIfNullish { cond, target } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("jump_if_nullish".to_string()),
                );
                map.insert("cond".to_string(), CanonicalValue::U64(u64::from(*cond)));
                map.insert(
                    "target".to_string(),
                    CanonicalValue::U64(u64::from(*target)),
                );
            }
            Self::Call { callee, args, dst } => {
                map.insert("op".to_string(), CanonicalValue::String("call".to_string()));
                map.insert("args".to_string(), args.canonical_value());
                map.insert(
                    "callee".to_string(),
                    CanonicalValue::U64(u64::from(*callee)),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
            }
            Self::CallMethod {
                receiver,
                callee,
                args,
                dst,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("call_method".to_string()),
                );
                map.insert("args".to_string(), args.canonical_value());
                map.insert(
                    "callee".to_string(),
                    CanonicalValue::U64(u64::from(*callee)),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert(
                    "receiver".to_string(),
                    CanonicalValue::U64(u64::from(*receiver)),
                );
            }
            Self::Return { value } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("return".to_string()),
                );
                map.insert("value".to_string(), CanonicalValue::U64(u64::from(*value)));
            }
            Self::HostCall {
                capability,
                args,
                dst,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("hostcall".to_string()),
                );
                map.insert("args".to_string(), args.canonical_value());
                map.insert("capability".to_string(), capability.canonical_value());
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
            }
            Self::GetProperty { obj, key, dst } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("get_property".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("key".to_string(), CanonicalValue::U64(u64::from(*key)));
                map.insert("obj".to_string(), CanonicalValue::U64(u64::from(*obj)));
            }
            Self::SetProperty { obj, key, val } | Self::SetPropertyStrict { obj, key, val } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String(
                        if matches!(self, Self::SetPropertyStrict { .. }) {
                            "set_property_strict"
                        } else {
                            "set_property"
                        }
                        .to_string(),
                    ),
                );
                map.insert("key".to_string(), CanonicalValue::U64(u64::from(*key)));
                map.insert("obj".to_string(), CanonicalValue::U64(u64::from(*obj)));
                map.insert("val".to_string(), CanonicalValue::U64(u64::from(*val)));
            }
            Self::DefineMethod { obj, key, func } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("define_method".to_string()),
                );
                map.insert("func".to_string(), CanonicalValue::U64(u64::from(*func)));
                map.insert("key".to_string(), CanonicalValue::U64(u64::from(*key)));
                map.insert("obj".to_string(), CanonicalValue::U64(u64::from(*obj)));
            }
            Self::DefineAccessor {
                obj,
                key,
                func,
                kind,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("define_accessor".to_string()),
                );
                map.insert("func".to_string(), CanonicalValue::U64(u64::from(*func)));
                map.insert("key".to_string(), CanonicalValue::U64(u64::from(*key)));
                map.insert("obj".to_string(), CanonicalValue::U64(u64::from(*obj)));
                map.insert(
                    "kind".to_string(),
                    CanonicalValue::String(kind.as_str().to_string()),
                );
            }
            Self::GetPropertyWithReceiver {
                obj,
                key,
                receiver,
                dst,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("get_property_with_receiver".to_string()),
                );
                map.insert("obj".to_string(), CanonicalValue::U64(u64::from(*obj)));
                map.insert("key".to_string(), CanonicalValue::U64(u64::from(*key)));
                map.insert(
                    "receiver".to_string(),
                    CanonicalValue::U64(u64::from(*receiver)),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
            }
            Self::SetPropertyWithReceiver {
                obj,
                key,
                receiver,
                val,
            }
            | Self::SetPropertyWithReceiverStrict {
                obj,
                key,
                receiver,
                val,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String(
                        if matches!(self, Self::SetPropertyWithReceiverStrict { .. }) {
                            "set_property_with_receiver_strict"
                        } else {
                            "set_property_with_receiver"
                        }
                        .to_string(),
                    ),
                );
                map.insert("obj".to_string(), CanonicalValue::U64(u64::from(*obj)));
                map.insert("key".to_string(), CanonicalValue::U64(u64::from(*key)));
                map.insert(
                    "receiver".to_string(),
                    CanonicalValue::U64(u64::from(*receiver)),
                );
                map.insert("val".to_string(), CanonicalValue::U64(u64::from(*val)));
            }
            Self::DeleteProperty { obj, key, dst }
            | Self::DeletePropertyStrict { obj, key, dst } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String(
                        if matches!(self, Self::DeletePropertyStrict { .. }) {
                            "delete_property_strict"
                        } else {
                            "delete_property"
                        }
                        .to_string(),
                    ),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("key".to_string(), CanonicalValue::U64(u64::from(*key)));
                map.insert("obj".to_string(), CanonicalValue::U64(u64::from(*obj)));
            }
            Self::DefineOwnProperty {
                obj,
                key,
                val,
                enumerable,
                infer_name,
                accessor_kind,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("define_own_property".to_string()),
                );
                map.insert("key".to_string(), CanonicalValue::U64(u64::from(*key)));
                map.insert("obj".to_string(), CanonicalValue::U64(u64::from(*obj)));
                map.insert("val".to_string(), CanonicalValue::U64(u64::from(*val)));
                map.insert("enumerable".to_string(), CanonicalValue::Bool(*enumerable));
                map.insert("infer_name".to_string(), CanonicalValue::Bool(*infer_name));
                if let Some(kind) = accessor_kind {
                    map.insert(
                        "accessor_kind".to_string(),
                        CanonicalValue::String(kind.as_str().to_string()),
                    );
                }
            }
            Self::NewObject { dst } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("new_object".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
            }
            Self::NewArray { dst } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("new_array".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
            }
            Self::ArrayPush { array, element } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("array_push".to_string()),
                );
                map.insert("array".to_string(), CanonicalValue::U64(u64::from(*array)));
                map.insert(
                    "element".to_string(),
                    CanonicalValue::U64(u64::from(*element)),
                );
            }
            Self::ArraySlice { array, start, dst } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("array_slice".to_string()),
                );
                map.insert("array".to_string(), CanonicalValue::U64(u64::from(*array)));
                map.insert("start".to_string(), CanonicalValue::U64(u64::from(*start)));
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
            }
            Self::SpreadIntoArray { array, iterable } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("spread_into_array".to_string()),
                );
                map.insert("array".to_string(), CanonicalValue::U64(u64::from(*array)));
                map.insert(
                    "iterable".to_string(),
                    CanonicalValue::U64(u64::from(*iterable)),
                );
            }
            Self::SpreadIntoObject { target, source } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("spread_into_object".to_string()),
                );
                map.insert(
                    "target".to_string(),
                    CanonicalValue::U64(u64::from(*target)),
                );
                map.insert(
                    "source".to_string(),
                    CanonicalValue::U64(u64::from(*source)),
                );
            }
            Self::CopyDataProperties {
                target,
                source,
                excluded,
                value_dst,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("copy_data_properties".to_string()),
                );
                map.insert(
                    "target".to_string(),
                    CanonicalValue::U64(u64::from(*target)),
                );
                map.insert(
                    "source".to_string(),
                    CanonicalValue::U64(u64::from(*source)),
                );
                map.insert("excluded".to_string(), excluded.canonical_value());
                map.insert(
                    "value_dst".to_string(),
                    CanonicalValue::U64(u64::from(*value_dst)),
                );
            }
            Self::TemplateLiteral { parts, dst } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("template_literal".to_string()),
                );
                map.insert("parts".to_string(), parts.canonical_value());
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
            }
            Self::Halt => {
                map.insert("op".to_string(), CanonicalValue::String("halt".to_string()));
            }
            Self::LoadThis { dst } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("load_this".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
            }
            Self::LoadNewTarget { dst } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("load_new_target".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
            }
            Self::LoadSuper { dst } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("load_super".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
            }
            Self::BeginTry {
                catch_target,
                finally_target,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("begin_try".to_string()),
                );
                map.insert(
                    "catch_target".to_string(),
                    CanonicalValue::U64(u64::from(*catch_target)),
                );
                map.insert(
                    "finally_target".to_string(),
                    match finally_target {
                        Some(ft) => CanonicalValue::U64(u64::from(*ft)),
                        None => CanonicalValue::Null,
                    },
                );
            }
            Self::EndTry => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("end_try".to_string()),
                );
            }
            Self::Throw { value } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("throw".to_string()),
                );
                map.insert("value".to_string(), CanonicalValue::U64(u64::from(*value)));
            }
            Self::EnterCatch { dst } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("enter_catch".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
            }
            Self::EnterFinally => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("enter_finally".to_string()),
                );
            }
            Self::EndFinally => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("end_finally".to_string()),
                );
            }
            Self::DiscardAbruptCompletion => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("discard_abrupt_completion".to_string()),
                );
            }
            Self::Mod { dst, lhs, rhs } => {
                map.insert("op".to_string(), CanonicalValue::String("mod".to_string()));
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::Exp { dst, lhs, rhs } => {
                map.insert("op".to_string(), CanonicalValue::String("exp".to_string()));
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::UnaryNeg { dst, src } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("unary_neg".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("src".to_string(), CanonicalValue::U64(u64::from(*src)));
            }
            Self::UnaryPlus { dst, src } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("unary_plus".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("src".to_string(), CanonicalValue::U64(u64::from(*src)));
            }
            Self::LogicalNot { dst, src } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("logical_not".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("src".to_string(), CanonicalValue::U64(u64::from(*src)));
            }
            Self::BitNot { dst, src } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("bit_not".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("src".to_string(), CanonicalValue::U64(u64::from(*src)));
            }
            Self::TypeOf { dst, src } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("typeof".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("src".to_string(), CanonicalValue::U64(u64::from(*src)));
            }
            Self::Void { dst, src } => {
                map.insert("op".to_string(), CanonicalValue::String("void".to_string()));
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("src".to_string(), CanonicalValue::U64(u64::from(*src)));
            }
            Self::Lt { dst, lhs, rhs } => {
                map.insert("op".to_string(), CanonicalValue::String("lt".to_string()));
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::Lte { dst, lhs, rhs } => {
                map.insert("op".to_string(), CanonicalValue::String("lte".to_string()));
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::Gt { dst, lhs, rhs } => {
                map.insert("op".to_string(), CanonicalValue::String("gt".to_string()));
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::Gte { dst, lhs, rhs } => {
                map.insert("op".to_string(), CanonicalValue::String("gte".to_string()));
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::Eq { dst, lhs, rhs } => {
                map.insert("op".to_string(), CanonicalValue::String("eq".to_string()));
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::StrictEq { dst, lhs, rhs } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("strict_eq".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::NotEq { dst, lhs, rhs } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("not_eq".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::StrictNotEq { dst, lhs, rhs } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("strict_not_eq".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::BitAnd { dst, lhs, rhs } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("bit_and".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::BitOr { dst, lhs, rhs } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("bit_or".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::BitXor { dst, lhs, rhs } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("bit_xor".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::Shl { dst, lhs, rhs } => {
                map.insert("op".to_string(), CanonicalValue::String("shl".to_string()));
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::Shr { dst, lhs, rhs } => {
                map.insert("op".to_string(), CanonicalValue::String("shr".to_string()));
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::Ushr { dst, lhs, rhs } => {
                map.insert("op".to_string(), CanonicalValue::String("ushr".to_string()));
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::InstanceOf { dst, lhs, rhs } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("instance_of".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::InOp { dst, lhs, rhs } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("in_op".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert("lhs".to_string(), CanonicalValue::U64(u64::from(*lhs)));
                map.insert("rhs".to_string(), CanonicalValue::U64(u64::from(*rhs)));
            }
            Self::Construct { callee, args, dst } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("construct".to_string()),
                );
                map.insert(
                    "callee".to_string(),
                    CanonicalValue::U64(u64::from(*callee)),
                );
                map.insert("args".to_string(), args.canonical_value());
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
            }
            Self::ConstructWithNewTarget {
                callee,
                new_target,
                args,
                dst,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("construct_with_new_target".to_string()),
                );
                map.insert(
                    "callee".to_string(),
                    CanonicalValue::U64(u64::from(*callee)),
                );
                map.insert(
                    "new_target".to_string(),
                    CanonicalValue::U64(u64::from(*new_target)),
                );
                map.insert("args".to_string(), args.canonical_value());
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
            }
            Self::ConstructSuper { args, dst } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("construct_super".to_string()),
                );
                map.insert("args".to_string(), args.canonical_value());
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
            }
            Self::RegisterDerivedConstructor {
                constructor,
                parent,
                default_constructor,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("register_derived_constructor".to_string()),
                );
                map.insert(
                    "constructor".to_string(),
                    CanonicalValue::U64(u64::from(*constructor)),
                );
                map.insert(
                    "parent".to_string(),
                    CanonicalValue::U64(u64::from(*parent)),
                );
                map.insert(
                    "default_constructor".to_string(),
                    CanonicalValue::Bool(*default_constructor),
                );
            }
            Self::CreateClosure {
                dst,
                function_index,
                capture_count,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("create_closure".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert(
                    "function_index".to_string(),
                    CanonicalValue::U64(u64::from(*function_index)),
                );
                map.insert(
                    "capture_count".to_string(),
                    CanonicalValue::U64(u64::from(*capture_count)),
                );
            }
            Self::PushCapture { name_pool_index } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("push_capture".to_string()),
                );
                map.insert(
                    "name_pool_index".to_string(),
                    CanonicalValue::U64(u64::from(*name_pool_index)),
                );
            }
            Self::PushScope => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("push_scope".to_string()),
                );
            }
            Self::PopScope => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("pop_scope".to_string()),
                );
            }
            Self::DeclareBinding {
                name_pool_index,
                kind,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("declare_binding".to_string()),
                );
                map.insert(
                    "name_pool_index".to_string(),
                    CanonicalValue::U64(u64::from(*name_pool_index)),
                );
                map.insert("kind".to_string(), CanonicalValue::U64(u64::from(*kind)));
            }
            Self::LoadScoped {
                dst,
                name_pool_index,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("load_scoped".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert(
                    "name_pool_index".to_string(),
                    CanonicalValue::U64(u64::from(*name_pool_index)),
                );
            }
            Self::StoreScoped {
                src,
                name_pool_index,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("store_scoped".to_string()),
                );
                map.insert("src".to_string(), CanonicalValue::U64(u64::from(*src)));
                map.insert(
                    "name_pool_index".to_string(),
                    CanonicalValue::U64(u64::from(*name_pool_index)),
                );
            }
            Self::InitBinding {
                name_pool_index,
                src,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("init_binding".to_string()),
                );
                map.insert(
                    "name_pool_index".to_string(),
                    CanonicalValue::U64(u64::from(*name_pool_index)),
                );
                map.insert("src".to_string(), CanonicalValue::U64(u64::from(*src)));
            }
            Self::ImportModule { specifier, dst } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("import_module".to_string()),
                );
                map.insert(
                    "specifier".to_string(),
                    CanonicalValue::U64(u64::from(*specifier)),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
            }
            Self::ExportBinding {
                name_pool_index,
                src,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("export_binding".to_string()),
                );
                map.insert(
                    "name_pool_index".to_string(),
                    CanonicalValue::U64(u64::from(*name_pool_index)),
                );
                map.insert("src".to_string(), CanonicalValue::U64(u64::from(*src)));
            }
            Self::CreateGenerator {
                dst,
                function_index,
                capture_count,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("create_generator".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert(
                    "function_index".to_string(),
                    CanonicalValue::U64(u64::from(*function_index)),
                );
                map.insert(
                    "capture_count".to_string(),
                    CanonicalValue::U64(u64::from(*capture_count)),
                );
            }
            Self::GeneratorBodyStart => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("generator_body_start".to_string()),
                );
            }
            Self::Yield {
                value,
                delegate,
                resume_dst,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("yield".to_string()),
                );
                map.insert("value".to_string(), CanonicalValue::U64(u64::from(*value)));
                map.insert("delegate".to_string(), CanonicalValue::Bool(*delegate));
                map.insert(
                    "resume_dst".to_string(),
                    CanonicalValue::U64(u64::from(*resume_dst)),
                );
            }
            Self::CreateAsyncFunction {
                dst,
                function_index,
                capture_count,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("create_async_function".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert(
                    "function_index".to_string(),
                    CanonicalValue::U64(u64::from(*function_index)),
                );
                map.insert(
                    "capture_count".to_string(),
                    CanonicalValue::U64(u64::from(*capture_count)),
                );
            }
            Self::AwaitValue { promise_reg } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("await_value".to_string()),
                );
                map.insert(
                    "promise_reg".to_string(),
                    CanonicalValue::U64(u64::from(*promise_reg)),
                );
            }
            Self::AsyncReturn { value_reg } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("async_return".to_string()),
                );
                map.insert(
                    "value_reg".to_string(),
                    CanonicalValue::U64(u64::from(*value_reg)),
                );
            }
            Self::AsyncThrow { error_reg } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("async_throw".to_string()),
                );
                map.insert(
                    "error_reg".to_string(),
                    CanonicalValue::U64(u64::from(*error_reg)),
                );
            }
            Self::CreateAsyncGenerator {
                dst,
                function_index,
                capture_count,
            } => {
                map.insert(
                    "op".to_string(),
                    CanonicalValue::String("create_async_generator".to_string()),
                );
                map.insert("dst".to_string(), CanonicalValue::U64(u64::from(*dst)));
                map.insert(
                    "function_index".to_string(),
                    CanonicalValue::U64(u64::from(*function_index)),
                );
                map.insert(
                    "capture_count".to_string(),
                    CanonicalValue::U64(u64::from(*capture_count)),
                );
            }
        }
        CanonicalValue::Map(map)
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
    /// Omitted from serialization and canonical encoding when absent so
    /// non-rest IR3 descriptors remain byte-identical. Present values are
    /// canonicalized because they change call semantics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rest_param_index: Option<u32>,
}

impl Ir3FunctionDesc {
    pub fn canonical_value(&self) -> CanonicalValue {
        let mut map = BTreeMap::new();
        map.insert(
            "arity".to_string(),
            CanonicalValue::U64(u64::from(self.arity)),
        );
        map.insert(
            "entry".to_string(),
            CanonicalValue::U64(u64::from(self.entry)),
        );
        map.insert(
            "frame_size".to_string(),
            CanonicalValue::U64(u64::from(self.frame_size)),
        );
        map.insert(
            "is_generator".to_string(),
            CanonicalValue::Bool(self.is_generator),
        );
        map.insert(
            "name".to_string(),
            match &self.name {
                Some(name) => CanonicalValue::String(name.clone()),
                None => CanonicalValue::Null,
            },
        );
        if let Some(rest_param_index) = self.rest_param_index {
            map.insert(
                "rest_param_index".to_string(),
                CanonicalValue::U64(u64::from(rest_param_index)),
            );
        }
        CanonicalValue::Map(map)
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
        let mut map = BTreeMap::new();
        map.insert(
            "optimization_class".to_string(),
            CanonicalValue::String(self.optimization_class.clone()),
        );
        map.insert(
            "proof_input_ids".to_string(),
            CanonicalValue::Array(
                self.proof_input_ids
                    .iter()
                    .map(|id| CanonicalValue::String(id.clone()))
                    .collect(),
            ),
        );
        map.insert(
            "rollback_token".to_string(),
            CanonicalValue::Bytes(self.rollback_token.as_bytes().to_vec()),
        );
        map.insert(
            "validity_epoch".to_string(),
            CanonicalValue::U64(self.validity_epoch),
        );
        CanonicalValue::Map(map)
    }
}

/// IR3 module: flat, indexed instruction stream ready for execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
        }
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        let mut map = BTreeMap::new();
        map.insert(
            "constant_pool".to_string(),
            CanonicalValue::Array(
                self.constant_pool
                    .iter()
                    .map(JsString::canonical_value)
                    .collect(),
            ),
        );
        map.insert(
            "function_table".to_string(),
            CanonicalValue::Array(
                self.function_table
                    .iter()
                    .map(Ir3FunctionDesc::canonical_value)
                    .collect(),
            ),
        );
        map.insert("header".to_string(), self.header.canonical_value());
        map.insert(
            "instructions".to_string(),
            CanonicalValue::Array(
                self.instructions
                    .iter()
                    .map(Ir3Instruction::canonical_value)
                    .collect(),
            ),
        );
        map.insert(
            "required_capabilities".to_string(),
            CanonicalValue::Array(
                self.required_capabilities
                    .iter()
                    .map(CapabilityTag::canonical_value)
                    .collect(),
            ),
        );
        map.insert(
            "specialization".to_string(),
            match &self.specialization {
                Some(spec) => spec.canonical_value(),
                None => CanonicalValue::Null,
            },
        );
        CanonicalValue::Map(map)
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let value = self.canonical_value();
        let bytes = deterministic_serde::encode_value(&value);
        deterministic_serde::drop_canonical_value_iteratively(value);
        bytes
    }

    pub fn content_hash(&self) -> ContentHash {
        let value = self.canonical_value();
        let hash = deterministic_serde::hash_value(&value);
        deterministic_serde::drop_canonical_value_iteratively(value);
        hash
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
        let mut map = BTreeMap::new();
        map.insert(
            "instruction_index".to_string(),
            CanonicalValue::U64(u64::from(self.instruction_index)),
        );
        map.insert(
            "kind".to_string(),
            CanonicalValue::String(self.kind.as_str().to_string()),
        );
        map.insert(
            "payload_hash".to_string(),
            CanonicalValue::Bytes(self.payload_hash.as_bytes().to_vec()),
        );
        map.insert("seq".to_string(), CanonicalValue::U64(self.seq));
        map.insert(
            "timestamp_tick".to_string(),
            CanonicalValue::U64(self.timestamp_tick),
        );
        CanonicalValue::Map(map)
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
        let mut map = BTreeMap::new();
        map.insert("allowed".to_string(), CanonicalValue::Bool(self.allowed));
        map.insert("capability".to_string(), self.capability.canonical_value());
        map.insert(
            "instruction_index".to_string(),
            CanonicalValue::U64(u64::from(self.instruction_index)),
        );
        map.insert("seq".to_string(), CanonicalValue::U64(self.seq));
        CanonicalValue::Map(map)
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
        let mut map = BTreeMap::new();
        map.insert(
            "active_specialization_ids".to_string(),
            CanonicalValue::Array(
                self.active_specialization_ids
                    .iter()
                    .map(|id| CanonicalValue::String(id.clone()))
                    .collect(),
            ),
        );
        map.insert(
            "duration_ticks".to_string(),
            CanonicalValue::U64(self.duration_ticks),
        );
        map.insert(
            "events".to_string(),
            CanonicalValue::Array(
                self.events
                    .iter()
                    .map(WitnessEvent::canonical_value)
                    .collect(),
            ),
        );
        map.insert(
            "executed_ir3_hash".to_string(),
            CanonicalValue::Bytes(self.executed_ir3_hash.as_bytes().to_vec()),
        );
        map.insert("header".to_string(), self.header.canonical_value());
        map.insert(
            "hostcall_decisions".to_string(),
            CanonicalValue::Array(
                self.hostcall_decisions
                    .iter()
                    .map(HostcallDecisionRecord::canonical_value)
                    .collect(),
            ),
        );
        map.insert(
            "instructions_executed".to_string(),
            CanonicalValue::U64(self.instructions_executed),
        );
        map.insert(
            "outcome".to_string(),
            CanonicalValue::String(self.outcome.as_str().to_string()),
        );
        CanonicalValue::Map(map)
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let value = self.canonical_value();
        let bytes = deterministic_serde::encode_value(&value);
        deterministic_serde::drop_canonical_value_iteratively(value);
        bytes
    }

    pub fn content_hash(&self) -> ContentHash {
        let value = self.canonical_value();
        let hash = deterministic_serde::hash_value(&value);
        deterministic_serde::drop_canonical_value_iteratively(value);
        hash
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
    /// Generator parameter/body boundary is missing, duplicated, or misplaced.
    InvalidGeneratorBoundary,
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
            Self::InvalidGeneratorBoundary => "IR_INVALID_GENERATOR_BOUNDARY",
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
    verify_ir1_method_definition_schema(module)?;
    verify_ir1_accessor_definition_schema(module)?;
    verify_ir1_property_write_schema(module)?;
    verify_ir1_generator_boundaries(module)?;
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
    verify_ir3_method_definition_schema(module)?;
    verify_ir3_accessor_definition_schema(module)?;
    verify_ir3_property_write_schema(module)?;
    verify_ir3_generator_boundaries(module)?;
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

/// Verify that an IR header can be read by the current core schema.
///
/// Major versions must match, older minor versions remain readable, future
/// minor versions are rejected, incompatible peer-owned minor versions are
/// rejected, and patch differences do not affect wire compatibility.
pub fn verify_schema_version(header: &IrHeader) -> Result<(), IrError> {
    let current = IrSchemaVersion::CURRENT;
    let provided = &header.schema_version;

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

    // Core 0.6.0, 0.7.0, 0.12.0, 0.14.0, 0.16.0 through 0.18.0, and 0.20.0 never existed.
    // Those numeric versions
    // identify incompatible franken-engine IR shapes. Accepting them as
    // historical core artifacts would make the schema gate ambiguous for the
    // overlapping enum variants.
    if provided.major == 0 && matches!(provided.minor, 6 | 7 | 12 | 14 | 16..=18 | 20) {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            format!(
                "unsupported skipped core minor version: current {}, provided {}",
                current, provided
            ),
            header.level,
        ));
    }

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

const CONTAINED_OUTCOME_SCHEMA_VERSION: IrSchemaVersion = IrSchemaVersion {
    major: 0,
    minor: 15,
    patch: 0,
};

const DERIVED_CONSTRUCTOR_SCHEMA_VERSION: IrSchemaVersion = IrSchemaVersion {
    major: 0,
    minor: 11,
    patch: 0,
};

fn ir1_op_uses_derived_constructor_schema(op: &Ir1Op) -> bool {
    match op {
        Ir1Op::ConstructSuper { .. } | Ir1Op::RegisterDerivedConstructor { .. } => true,
        Ir1Op::DeclareFunction { body_ops, .. } | Ir1Op::CreateFunction { body_ops, .. } => {
            body_ops.iter().any(ir1_op_uses_derived_constructor_schema)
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

const METHOD_DEFINITION_SCHEMA_VERSION: IrSchemaVersion = IrSchemaVersion {
    major: 0,
    minor: 13,
    patch: 0,
};

fn ir1_op_uses_method_definition_schema(op: &Ir1Op) -> bool {
    match op {
        Ir1Op::DefineMethod { .. } => true,
        Ir1Op::DeclareFunction { body_ops, .. } | Ir1Op::CreateFunction { body_ops, .. } => {
            body_ops.iter().any(ir1_op_uses_method_definition_schema)
        }
        _ => false,
    }
}

pub(crate) fn verify_ir1_method_definition_schema(module: &Ir1Module) -> Result<(), IrError> {
    if module.ops.iter().any(ir1_op_uses_method_definition_schema)
        && module.header.schema_version < METHOD_DEFINITION_SCHEMA_VERSION
    {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            format!(
                "method-definition IR1 operations require schema {}, provided {}",
                METHOD_DEFINITION_SCHEMA_VERSION, module.header.schema_version
            ),
            IrLevel::Ir1,
        ));
    }
    Ok(())
}

pub(crate) fn verify_ir2_method_definition_schema(module: &Ir2Module) -> Result<(), IrError> {
    if module
        .ops
        .iter()
        .any(|op| ir1_op_uses_method_definition_schema(&op.inner))
        && module.header.schema_version < METHOD_DEFINITION_SCHEMA_VERSION
    {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            format!(
                "method-definition IR2 operations require schema {}, provided {}",
                METHOD_DEFINITION_SCHEMA_VERSION, module.header.schema_version
            ),
            IrLevel::Ir2,
        ));
    }
    Ok(())
}

fn verify_ir3_method_definition_schema(module: &Ir3Module) -> Result<(), IrError> {
    if module
        .instructions
        .iter()
        .any(|instruction| matches!(instruction, Ir3Instruction::DefineMethod { .. }))
        && module.header.schema_version < METHOD_DEFINITION_SCHEMA_VERSION
    {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            format!(
                "method-definition IR3 instructions require schema {}, provided {}",
                METHOD_DEFINITION_SCHEMA_VERSION, module.header.schema_version
            ),
            IrLevel::Ir3,
        ));
    }
    Ok(())
}

const ACCESSOR_DEFINITION_SCHEMA_VERSION: IrSchemaVersion = IrSchemaVersion {
    major: 0,
    minor: 19,
    patch: 0,
};

fn ir1_op_uses_accessor_definition_schema(op: &Ir1Op) -> bool {
    match op {
        Ir1Op::DefineAccessor { .. }
        | Ir1Op::GetPropertyWithReceiver { .. }
        | Ir1Op::SetPropertyWithReceiver { .. } => true,
        Ir1Op::DeclareFunction { body_ops, .. } | Ir1Op::CreateFunction { body_ops, .. } => {
            body_ops.iter().any(ir1_op_uses_accessor_definition_schema)
        }
        _ => false,
    }
}

pub(crate) fn verify_ir1_accessor_definition_schema(module: &Ir1Module) -> Result<(), IrError> {
    if module
        .ops
        .iter()
        .any(ir1_op_uses_accessor_definition_schema)
        && module.header.schema_version < ACCESSOR_DEFINITION_SCHEMA_VERSION
    {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            "accessor-definition IR1 operations require schema 0.19.0",
            IrLevel::Ir1,
        ));
    }
    Ok(())
}

pub(crate) fn verify_ir2_accessor_definition_schema(module: &Ir2Module) -> Result<(), IrError> {
    if module
        .ops
        .iter()
        .any(|op| ir1_op_uses_accessor_definition_schema(&op.inner))
        && module.header.schema_version < ACCESSOR_DEFINITION_SCHEMA_VERSION
    {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            "accessor-definition IR2 operations require schema 0.19.0",
            IrLevel::Ir2,
        ));
    }
    Ok(())
}

fn verify_ir3_accessor_definition_schema(module: &Ir3Module) -> Result<(), IrError> {
    if module.instructions.iter().any(|instruction| {
        matches!(
            instruction,
            Ir3Instruction::DefineAccessor { .. }
                | Ir3Instruction::GetPropertyWithReceiver { .. }
                | Ir3Instruction::SetPropertyWithReceiver { .. }
        )
    }) && module.header.schema_version < ACCESSOR_DEFINITION_SCHEMA_VERSION
    {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            "accessor-definition IR3 instructions require schema 0.19.0",
            IrLevel::Ir3,
        ));
    }
    Ok(())
}

const PROPERTY_WRITE_SCHEMA_VERSION: IrSchemaVersion = IrSchemaVersion {
    major: 0,
    minor: 21,
    patch: 0,
};

fn is_legacy_accessor_key(key: &JsString) -> bool {
    key.as_str().is_some_and(|key| {
        key.starts_with(IR_ACCESSOR_GET_PREFIX) || key.starts_with(IR_ACCESSOR_SET_PREFIX)
    })
}

fn ir1_op_has_legacy_accessor_key(op: &Ir1Op) -> bool {
    match op {
        Ir1Op::SetProperty {
            key: Ir1PropertyKey::Static(key),
        }
        | Ir1Op::LoadLiteral {
            value: Ir1Literal::String(key),
        } => is_legacy_accessor_key(key),
        Ir1Op::DeclareFunction { body_ops, .. } | Ir1Op::CreateFunction { body_ops, .. } => {
            body_ops.iter().any(ir1_op_has_legacy_accessor_key)
        }
        _ => false,
    }
}

fn ir1_op_has_legacy_property_write(op: &Ir1Op) -> bool {
    match op {
        Ir1Op::SetProperty { .. } | Ir1Op::SetPropertyWithReceiver { .. } => true,
        Ir1Op::DeclareFunction { body_ops, .. } | Ir1Op::CreateFunction { body_ops, .. } => {
            body_ops.iter().any(ir1_op_has_legacy_property_write)
        }
        _ => false,
    }
}

fn verify_legacy_accessor_encoding(
    header: &IrHeader,
    has_legacy_key: bool,
    has_property_write: bool,
) -> Result<(), IrError> {
    // Before typed definitions, class accessors and ordinary source writes
    // shared a source-spellable key prefix. Register operands can carry that
    // key across control flow, so a legacy artifact with both a matching
    // literal and a property write is ambiguous and must be re-lowered. Do
    // not silently replay it with the new ordinary-property semantics.
    if header.schema_version < PROPERTY_WRITE_SCHEMA_VERSION && has_legacy_key && has_property_write
    {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            "legacy accessor-key encoding requires re-lowering with schema 0.21.0 or later",
            header.level,
        ));
    }
    Ok(())
}

fn ir1_op_uses_property_write_schema(op: &Ir1Op) -> bool {
    match op {
        Ir1Op::SetPropertyStrict { .. }
        | Ir1Op::SetPropertyWithReceiverStrict { .. }
        | Ir1Op::DeletePropertyStrict { .. }
        | Ir1Op::DefineOwnProperty { .. } => true,
        Ir1Op::DeclareFunction { body_ops, .. } | Ir1Op::CreateFunction { body_ops, .. } => {
            body_ops.iter().any(ir1_op_uses_property_write_schema)
        }
        _ => false,
    }
}

pub(crate) fn verify_ir1_property_write_schema(module: &Ir1Module) -> Result<(), IrError> {
    verify_legacy_accessor_encoding(
        &module.header,
        module.ops.iter().any(ir1_op_has_legacy_accessor_key),
        module.ops.iter().any(ir1_op_has_legacy_property_write),
    )?;
    if module.ops.iter().any(ir1_op_uses_property_write_schema)
        && module.header.schema_version < PROPERTY_WRITE_SCHEMA_VERSION
    {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            "property-write IR1 operations require schema 0.21.0",
            IrLevel::Ir1,
        ));
    }
    Ok(())
}

pub(crate) fn verify_ir2_property_write_schema(module: &Ir2Module) -> Result<(), IrError> {
    verify_legacy_accessor_encoding(
        &module.header,
        module
            .ops
            .iter()
            .any(|op| ir1_op_has_legacy_accessor_key(&op.inner)),
        module
            .ops
            .iter()
            .any(|op| ir1_op_has_legacy_property_write(&op.inner)),
    )?;
    if module
        .ops
        .iter()
        .any(|op| ir1_op_uses_property_write_schema(&op.inner))
        && module.header.schema_version < PROPERTY_WRITE_SCHEMA_VERSION
    {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            "property-write IR2 operations require schema 0.21.0",
            IrLevel::Ir2,
        ));
    }
    Ok(())
}

fn verify_ir3_property_write_schema(module: &Ir3Module) -> Result<(), IrError> {
    verify_legacy_accessor_encoding(
        &module.header,
        module.constant_pool.iter().any(is_legacy_accessor_key),
        module.instructions.iter().any(|instruction| {
            matches!(
                instruction,
                Ir3Instruction::SetProperty { .. } | Ir3Instruction::SetPropertyWithReceiver { .. }
            )
        }),
    )?;
    if module.instructions.iter().any(|instruction| {
        matches!(
            instruction,
            Ir3Instruction::SetPropertyStrict { .. }
                | Ir3Instruction::SetPropertyWithReceiverStrict { .. }
                | Ir3Instruction::DeletePropertyStrict { .. }
                | Ir3Instruction::DefineOwnProperty { .. }
        )
    }) && module.header.schema_version < PROPERTY_WRITE_SCHEMA_VERSION
    {
        return Err(IrError::new(
            IrErrorCode::SchemaVersionMismatch,
            "property-write IR3 instructions require schema 0.21.0",
            IrLevel::Ir3,
        ));
    }
    Ok(())
}

const GENERATOR_BODY_BOUNDARY_SCHEMA_VERSION: IrSchemaVersion = IrSchemaVersion {
    major: 0,
    minor: 10,
    patch: 0,
};

fn generator_body_boundary_required(version: IrSchemaVersion) -> bool {
    version >= GENERATOR_BODY_BOUNDARY_SCHEMA_VERSION
}

fn invalid_generator_boundary(
    level: IrLevel,
    context: &str,
    expected: usize,
    actual: usize,
) -> IrError {
    IrError::new(
        IrErrorCode::InvalidGeneratorBoundary,
        format!(
            "{context} must contain exactly {expected} generator_body_start marker(s), found {actual}"
        ),
        level,
    )
}

fn verify_ir1_generator_sequence(
    ops: &[Ir1Op],
    schema_version: IrSchemaVersion,
    level: IrLevel,
    context: &str,
    is_generator: bool,
) -> Result<(), IrError> {
    let boundary_required = generator_body_boundary_required(schema_version);
    let expected = usize::from(boundary_required && is_generator);
    let actual = ops
        .iter()
        .filter(|op| matches!(op, Ir1Op::GeneratorBodyStart))
        .count();
    if actual != expected {
        return Err(invalid_generator_boundary(level, context, expected, actual));
    }

    if expected == 1 {
        let boundary_index = ops
            .iter()
            .position(|op| matches!(op, Ir1Op::GeneratorBodyStart))
            .expect("counted generator boundary must have an index");
        if let Some(terminal_index) = ops
            .iter()
            .position(|op| matches!(op, Ir1Op::Yield { .. } | Ir1Op::Return))
            && boundary_index > terminal_index
        {
            return Err(IrError::new(
                IrErrorCode::InvalidGeneratorBoundary,
                format!("{context} generator_body_start marker appears after a yield or return"),
                level,
            ));
        }
    }

    for op in ops {
        match op {
            Ir1Op::DeclareFunction {
                name,
                body_ops,
                is_generator,
                ..
            } => verify_ir1_generator_sequence(
                body_ops,
                schema_version,
                level,
                &format!("function {name}"),
                *is_generator,
            )?,
            Ir1Op::CreateFunction {
                name,
                body_ops,
                is_generator,
                ..
            } => verify_ir1_generator_sequence(
                body_ops,
                schema_version,
                level,
                &format!(
                    "function expression {}",
                    name.as_deref().unwrap_or("<anonymous>")
                ),
                *is_generator,
            )?,
            _ => {}
        }
    }
    Ok(())
}

/// Verify the versioned generator parameter/body boundary contract in IR1.
pub fn verify_ir1_generator_boundaries(module: &Ir1Module) -> Result<(), IrError> {
    verify_ir1_generator_sequence(
        &module.ops,
        module.header.schema_version,
        IrLevel::Ir1,
        "IR1 module body",
        false,
    )
}

/// Verify the IR1 operations serialized inside IR2 retain the same versioned
/// generator parameter/body boundary contract.
pub fn verify_ir2_generator_boundaries(module: &Ir2Module) -> Result<(), IrError> {
    let actual = module
        .ops
        .iter()
        .filter(|op| matches!(&op.inner, Ir1Op::GeneratorBodyStart))
        .count();
    if actual != 0 {
        return Err(invalid_generator_boundary(
            IrLevel::Ir2,
            "IR2 module body",
            0,
            actual,
        ));
    }

    for op in &module.ops {
        match &op.inner {
            Ir1Op::DeclareFunction {
                name,
                body_ops,
                is_generator,
                ..
            } => verify_ir1_generator_sequence(
                body_ops,
                module.header.schema_version,
                IrLevel::Ir2,
                &format!("function {name}"),
                *is_generator,
            )?,
            Ir1Op::CreateFunction {
                name,
                body_ops,
                is_generator,
                ..
            } => verify_ir1_generator_sequence(
                body_ops,
                module.header.schema_version,
                IrLevel::Ir2,
                &format!(
                    "function expression {}",
                    name.as_deref().unwrap_or("<anonymous>")
                ),
                *is_generator,
            )?,
            _ => {}
        }
    }
    Ok(())
}

fn verify_ir3_generator_sequence(
    instructions: &[Ir3Instruction],
    boundary_required: bool,
    context: &str,
    is_generator: bool,
) -> Result<(), IrError> {
    let expected = usize::from(boundary_required && is_generator);
    let actual = instructions
        .iter()
        .filter(|instruction| matches!(instruction, Ir3Instruction::GeneratorBodyStart))
        .count();
    if actual != expected {
        return Err(invalid_generator_boundary(
            IrLevel::Ir3,
            context,
            expected,
            actual,
        ));
    }

    if expected == 1 {
        let boundary_index = instructions
            .iter()
            .position(|instruction| matches!(instruction, Ir3Instruction::GeneratorBodyStart))
            .expect("counted generator boundary must have an index");
        if let Some(terminal_index) = instructions.iter().position(|instruction| {
            matches!(
                instruction,
                Ir3Instruction::Yield { .. } | Ir3Instruction::Return { .. } | Ir3Instruction::Halt
            )
        }) && boundary_index > terminal_index
        {
            return Err(IrError::new(
                IrErrorCode::InvalidGeneratorBoundary,
                format!(
                    "{context} generator_body_start marker appears after a yield, return, or halt"
                ),
                IrLevel::Ir3,
            ));
        }
    }
    Ok(())
}

/// Verify each IR3 function owns the boundary shape required by its schema
/// version. Current generator bodies have one marker; legacy generators and
/// every non-generator region have none.
pub fn verify_ir3_generator_boundaries(module: &Ir3Module) -> Result<(), IrError> {
    let boundary_required = generator_body_boundary_required(module.header.schema_version);
    let instruction_count = module.instructions.len();

    if module.function_table.is_empty() {
        return verify_ir3_generator_sequence(
            &module.instructions,
            boundary_required,
            "IR3 module body",
            false,
        );
    }

    for pair in module.function_table.windows(2) {
        if pair[0].entry >= pair[1].entry {
            return Err(IrError::new(
                IrErrorCode::InvalidGeneratorBoundary,
                "IR3 function entries must be strictly increasing",
                IrLevel::Ir3,
            ));
        }
    }

    let first_entry = module.function_table[0].entry as usize;
    if first_entry > instruction_count {
        return Err(IrError::new(
            IrErrorCode::InvalidGeneratorBoundary,
            "IR3 function entry exceeds the instruction stream",
            IrLevel::Ir3,
        ));
    }
    verify_ir3_generator_sequence(
        &module.instructions[..first_entry],
        boundary_required,
        "IR3 module prefix",
        false,
    )?;

    for (index, function) in module.function_table.iter().enumerate() {
        let start = function.entry as usize;
        let end = module
            .function_table
            .get(index + 1)
            .map_or(instruction_count, |next| next.entry as usize);
        if start > end || end > instruction_count {
            return Err(IrError::new(
                IrErrorCode::InvalidGeneratorBoundary,
                format!("IR3 function {index} has an invalid instruction range"),
                IrLevel::Ir3,
            ));
        }
        let context = function.name.as_deref().map_or_else(
            || format!("IR3 function {index}"),
            |name| format!("IR3 function {name}"),
        );
        verify_ir3_generator_sequence(
            &module.instructions[start..end],
            boundary_required,
            &context,
            function.is_generator,
        )?;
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
                raw_directive: None,
            })],
            span: make_span(),
        }
    }

    // -- Schema version --

    #[test]
    fn schema_version_display() {
        assert_eq!(IrSchemaVersion::CURRENT.to_string(), "0.21.0");
    }

    #[test]
    fn schema_version_serde_roundtrip() {
        let version = IrSchemaVersion::CURRENT;
        let json = serde_json::to_string(&version).unwrap();
        let restored: IrSchemaVersion = serde_json::from_str(&json).unwrap();
        assert_eq!(version, restored);
    }

    #[test]
    fn schema_version_validation_enforces_core_compatibility_window_bd_vltnh() {
        let header = |schema_version, level| IrHeader {
            schema_version,
            level,
            source_hash: None,
            source_label: "schema-check".to_string(),
        };

        assert!(verify_schema_version(&header(IrSchemaVersion::CURRENT, IrLevel::Ir3)).is_ok());
        for minor in [1, 2, 3, 4, 5, 8, 9, 10, 11, 13] {
            assert!(
                verify_schema_version(&header(
                    IrSchemaVersion {
                        major: IrSchemaVersion::CURRENT.major,
                        minor,
                        patch: u32::MAX,
                    },
                    IrLevel::Ir1,
                ))
                .is_ok(),
                "core 0.15 readers retain compatibility with 0.{minor} artifacts"
            );
        }

        for (version, level, expected_message) in [
            (
                IrSchemaVersion {
                    major: IrSchemaVersion::CURRENT.major.saturating_add(1),
                    minor: 0,
                    patch: 0,
                },
                IrLevel::Ir2,
                "incompatible major version",
            ),
            (
                IrSchemaVersion {
                    major: IrSchemaVersion::CURRENT.major,
                    minor: IrSchemaVersion::CURRENT.minor.saturating_add(1),
                    patch: 0,
                },
                IrLevel::Ir4,
                "unsupported future minor version",
            ),
        ] {
            let error = verify_schema_version(&header(version, level))
                .expect_err("unsupported schema must fail closed");
            assert_eq!(error.code, IrErrorCode::SchemaVersionMismatch);
            assert_eq!(error.level, level);
            assert!(error.message.contains(expected_message));
        }
    }

    #[test]
    fn derived_constructor_ops_require_core_011_schema_bd_ppfz7() {
        let source_hash = ContentHash::compute(b"derived-constructor-schema");
        let legacy_version = IrSchemaVersion {
            major: 0,
            minor: 10,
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
                .expect_err("0.10 IR1 must not carry 0.11 constructor operations");
            assert_eq!(error.code, IrErrorCode::SchemaVersionMismatch);
            assert!(error.message.contains("require schema 0.11.0"));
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
                .expect_err("0.10 IR3 must not carry 0.11 constructor instructions");
            assert_eq!(error.code, IrErrorCode::SchemaVersionMismatch);
            assert!(error.message.contains("require schema 0.11.0"));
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
    fn define_method_requires_core_013_schema_recursively_bd_gqaa4() {
        fn nested_define_method() -> Ir1Op {
            Ir1Op::CreateFunction {
                name: None,
                param_names: Vec::new(),
                body_ops: vec![Ir1Op::DefineMethod {
                    key: Ir1PropertyKey::Dynamic,
                }],
                free_vars: Vec::new(),
                free_var_ids: Vec::new(),
                free_var_outer_ids: Vec::new(),
                local_lexical_bindings: None,
                is_generator: false,
                is_arrow: false,
                rest_param_index: None,
            }
        }

        let source_hash = ContentHash::compute(b"method-definition-schema");
        let legacy_version = IrSchemaVersion {
            major: 0,
            minor: 11,
            patch: u32::MAX,
        };

        let mut ir1 = Ir1Module::new(source_hash, "legacy-method-ir1.js");
        ir1.header.schema_version = legacy_version;
        ir1.ops = vec![nested_define_method()];
        let error = verify_ir1_source(&ir1, &source_hash)
            .expect_err("nested DefineMethod must be rejected in backversioned IR1");
        assert_eq!(error.code, IrErrorCode::SchemaVersionMismatch);
        assert!(error.message.contains("require schema 0.13.0"));

        let mut ir2 = Ir2Module::new(source_hash, "legacy-method-ir2.js");
        ir2.header.schema_version = legacy_version;
        ir2.ops = vec![Ir2Op {
            inner: nested_define_method(),
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
        }];
        let error = verify_ir2_method_definition_schema(&ir2)
            .expect_err("nested DefineMethod must be rejected in backversioned IR2");
        assert_eq!(error.code, IrErrorCode::SchemaVersionMismatch);
        assert!(error.message.contains("require schema 0.13.0"));

        let mut ir3 = Ir3Module::new(source_hash, "legacy-method-ir3.js");
        ir3.header.schema_version = legacy_version;
        ir3.instructions = vec![Ir3Instruction::DefineMethod {
            obj: 0,
            key: 1,
            func: 2,
        }];
        let error = verify_ir3_specialization(&ir3)
            .expect_err("DefineMethod must be rejected in backversioned IR3");
        assert_eq!(error.code, IrErrorCode::SchemaVersionMismatch);
        assert!(error.message.contains("require schema 0.13.0"));
    }

    #[test]
    fn schema_version_validation_rejects_skipped_engine_owned_minors_bd_t9n3s() {
        for minor in [6, 7, 12, 14] {
            let header = IrHeader {
                schema_version: IrSchemaVersion {
                    major: 0,
                    minor,
                    patch: u32::MAX,
                },
                level: IrLevel::Ir1,
                source_hash: None,
                source_label: "peer-engine-wire".to_string(),
            };

            let error = verify_schema_version(&header)
                .expect_err("core readers must reject engine-owned IR minors");
            assert_eq!(error.code, IrErrorCode::SchemaVersionMismatch);
            assert_eq!(error.level, IrLevel::Ir1);
            assert!(error.message.contains("skipped core minor"));
            assert!(error.message.contains(&format!("0.{minor}.{}", u32::MAX)));
        }
    }

    #[test]
    fn verifier_entrypoints_enforce_schema_version_bd_093id() {
        let source_hash = ContentHash::compute(b"schema-entrypoint");
        let mut ir1 = Ir1Module::new(source_hash, "future-ir1.js");
        ir1.header.schema_version = IrSchemaVersion {
            major: 0,
            minor: IrSchemaVersion::CURRENT.minor + 1,
            patch: 0,
        };
        let mut verifier = IrVerifier::new();
        let ir1_error = verifier
            .verify_ir1(&ir1, &source_hash, "trace-future-ir1")
            .expect_err("IR1 verifier must reject a future schema");
        assert_eq!(ir1_error.code, IrErrorCode::SchemaVersionMismatch);

        let mut ir3 = Ir3Module::new(source_hash, "peer-ir3.js");
        ir3.header.schema_version = IrSchemaVersion {
            major: 0,
            minor: 7,
            patch: 0,
        };
        let ir3_error = verifier
            .verify_ir3(&ir3, "trace-peer-ir3")
            .expect_err("IR3 verifier must reject a skipped peer-owned schema");
        assert_eq!(ir3_error.code, IrErrorCode::SchemaVersionMismatch);
    }

    #[test]
    fn current_ir3_generator_boundary_must_precede_yield_bd_093id() {
        let source_hash = ContentHash::compute(b"misplaced-generator-boundary");
        let mut ir3 = Ir3Module::new(source_hash, "misplaced-generator-boundary.js");
        ir3.instructions = vec![
            Ir3Instruction::LoadUndefined { dst: 0 },
            Ir3Instruction::Yield {
                value: 0,
                delegate: false,
                resume_dst: 1,
            },
            Ir3Instruction::GeneratorBodyStart,
            Ir3Instruction::Return { value: 0 },
        ];
        ir3.function_table.push(Ir3FunctionDesc {
            entry: 0,
            arity: 0,
            frame_size: 2,
            name: Some("misplaced".to_string()),
            is_generator: true,
            rest_param_index: None,
        });

        let error = verify_ir3_generator_boundaries(&ir3)
            .expect_err("a generator boundary after yield must fail structurally");
        assert_eq!(error.code, IrErrorCode::InvalidGeneratorBoundary);
        assert!(error.message.contains("appears after"));
    }

    #[test]
    fn schema_version_canonical_deterministic() {
        let a = IrSchemaVersion::CURRENT.canonical_value();
        let b = IrSchemaVersion::CURRENT.canonical_value();
        assert_eq!(a, b);
    }

    #[test]
    fn iterator_close_reason_wire_and_canonical_coverage_bd_t9n3s() {
        let reasons = [
            (IteratorCloseReason::Break, "break", r#""Break""#),
            (IteratorCloseReason::Continue, "continue", r#""Continue""#),
            (IteratorCloseReason::Return, "return", r#""Return""#),
            (IteratorCloseReason::Throw, "throw", r#""Throw""#),
        ];

        for (reason, canonical_name, serde_wire) in reasons {
            assert_eq!(reason.as_str(), canonical_name);
            assert_eq!(
                serde_json::to_string(&reason).expect("close reason should serialize"),
                serde_wire
            );
            assert_eq!(
                serde_json::from_str::<IteratorCloseReason>(serde_wire)
                    .expect("close reason should deserialize"),
                reason
            );

            let ir1 = Ir1Op::IteratorClose { reason };
            let CanonicalValue::Map(ir1_canonical) = ir1.canonical_value() else {
                panic!("IR1 IteratorClose canonical form should be a map");
            };
            assert_eq!(
                ir1_canonical.get("reason"),
                Some(&CanonicalValue::String(canonical_name.to_string()))
            );
            let ir1_json = serde_json::to_string(&ir1).expect("IR1 close should serialize");
            assert_eq!(
                serde_json::from_str::<Ir1Op>(&ir1_json).expect("IR1 close should deserialize"),
                ir1
            );

            let ir2 = Ir2Op {
                inner: Ir1Op::IteratorClose { reason },
                effect: EffectBoundary::WriteEffect,
                required_capability: None,
                flow: None,
            };
            let CanonicalValue::Map(ir2_canonical) = ir2.canonical_value() else {
                panic!("IR2 IteratorClose canonical form should be a map");
            };
            let Some(CanonicalValue::Map(ir2_inner)) = ir2_canonical.get("inner") else {
                panic!("IR2 IteratorClose should retain its canonical IR1 operation");
            };
            assert_eq!(
                ir2_inner.get("reason"),
                Some(&CanonicalValue::String(canonical_name.to_string()))
            );
            let ir2_json = serde_json::to_string(&ir2).expect("IR2 close should serialize");
            assert_eq!(
                serde_json::from_str::<Ir2Op>(&ir2_json).expect("IR2 close should deserialize"),
                ir2
            );

            let ir3 = Ir3Instruction::IteratorClose {
                iterator: 7,
                reason,
            };
            let CanonicalValue::Map(ir3_canonical) = ir3.canonical_value() else {
                panic!("IR3 IteratorClose canonical form should be a map");
            };
            assert_eq!(
                ir3_canonical.get("reason"),
                Some(&CanonicalValue::String(canonical_name.to_string()))
            );
            let ir3_json = serde_json::to_string(&ir3).expect("IR3 close should serialize");
            assert_eq!(
                serde_json::from_str::<Ir3Instruction>(&ir3_json)
                    .expect("IR3 close should deserialize"),
                ir3
            );
        }
    }

    #[test]
    fn generator_body_start_wire_and_canonical_contract_bd_093id() {
        let ir1 = Ir1Op::GeneratorBodyStart;
        assert_eq!(
            serde_json::to_string(&ir1).expect("IR1 boundary should serialize"),
            r#""GeneratorBodyStart""#
        );
        let CanonicalValue::Map(ir1_canonical) = ir1.canonical_value() else {
            panic!("IR1 generator boundary canonical form should be a map");
        };
        assert_eq!(
            ir1_canonical.get("op"),
            Some(&CanonicalValue::String("generator_body_start".to_string()))
        );

        let ir2 = Ir2Op {
            inner: Ir1Op::GeneratorBodyStart,
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
        };
        let ir2_json = serde_json::to_value(&ir2).expect("IR2 boundary should serialize");
        assert_eq!(
            ir2_json.get("inner"),
            Some(&serde_json::Value::String("GeneratorBodyStart".to_string()))
        );
        let CanonicalValue::Map(ir2_canonical) = ir2.canonical_value() else {
            panic!("IR2 generator boundary canonical form should be a map");
        };
        let Some(CanonicalValue::Map(ir2_inner)) = ir2_canonical.get("inner") else {
            panic!("IR2 generator boundary should retain its IR1 canonical form");
        };
        assert_eq!(
            ir2_inner.get("op"),
            Some(&CanonicalValue::String("generator_body_start".to_string()))
        );

        let ir3 = Ir3Instruction::GeneratorBodyStart;
        assert_eq!(
            serde_json::to_string(&ir3).expect("IR3 boundary should serialize"),
            r#""GeneratorBodyStart""#
        );
        let CanonicalValue::Map(ir3_canonical) = ir3.canonical_value() else {
            panic!("IR3 generator boundary canonical form should be a map");
        };
        assert_eq!(
            ir3_canonical.get("op"),
            Some(&CanonicalValue::String("generator_body_start".to_string()))
        );
    }

    #[test]
    fn ir1_import_module_preserves_ordinary_wire_bytes_bd_lfq44() {
        let op = Ir1Op::ImportModule {
            specifier: "pkg".into(),
        };
        let json = serde_json::to_string(&op).expect("serialize ordinary module import");
        assert_eq!(json, r#"{"ImportModule":{"specifier":"pkg"}}"#);
        assert_eq!(
            serde_json::from_str::<Ir1Op>(&json).expect("read historical module import"),
            op
        );
    }

    #[test]
    fn ir1_import_module_keeps_d800_and_dc00_distinct_bd_lfq44() {
        let make = |unit| Ir1Op::ImportModule {
            specifier: JsString::from_code_units(&[unit]),
        };
        let d800 = make(0xD800);
        let dc00 = make(0xDC00);
        let d800_json = serde_json::to_string(&d800).expect("serialize D800 module import");
        let dc00_json = serde_json::to_string(&dc00).expect("serialize DC00 module import");

        assert_eq!(
            d800_json,
            r#"{"ImportModule":{"specifier":{"$wtf16":[55296]}}}"#
        );
        assert_ne!(d800, dc00);
        assert_ne!(d800.canonical_value(), dc00.canonical_value());
        assert_ne!(d800_json, dc00_json);
        assert_eq!(
            serde_json::from_str::<Ir1Op>(&d800_json).expect("read D800 module import"),
            d800
        );
        assert_eq!(
            serde_json::from_str::<Ir1Op>(&dc00_json).expect("read DC00 module import"),
            dc00
        );
    }

    #[test]
    fn ir1_static_property_key_preserves_ordinary_wire_bd_b12xs_6() {
        let key = Ir1PropertyKey::Static("ordinary".into());
        let json = serde_json::to_string(&key).expect("serialize ordinary static key");
        assert_eq!(json, r#"{"Static":"ordinary"}"#);
        assert_eq!(
            serde_json::from_str::<Ir1PropertyKey>(&json)
                .expect("read historical String static-key wire"),
            key
        );
    }

    #[test]
    fn ir1_static_property_keys_keep_exact_units_distinct_bd_b12xs_6() {
        let make = |unit| Ir1PropertyKey::Static(JsString::from_code_units(&[unit]));
        let d800 = make(0xD800);
        let d801 = make(0xD801);
        let replacement = Ir1PropertyKey::Static("\u{FFFD}".into());

        assert_ne!(d800, d801);
        assert_ne!(d800, replacement);
        assert_ne!(d800.canonical_value(), d801.canonical_value());
        assert_ne!(d800.canonical_value(), replacement.canonical_value());

        let d800_json = serde_json::to_string(&d800).expect("serialize D800 static key");
        assert_eq!(d800_json, r#"{"Static":{"$wtf16":[55296]}}"#);
        assert_eq!(
            serde_json::from_str::<Ir1PropertyKey>(&d800_json).expect("round-trip D800 static key"),
            d800
        );
    }

    #[test]
    fn copy_data_properties_wire_and_canonical_contract_bd_f1ixz() {
        let ir1 = Ir1Op::CopyDataProperties { excluded_count: 2 };
        let CanonicalValue::Map(ir1_canonical) = ir1.canonical_value() else {
            panic!("IR1 CopyDataProperties canonical form should be a map");
        };
        assert_eq!(
            ir1_canonical.get("op"),
            Some(&CanonicalValue::String("copy_data_properties".to_string()))
        );
        assert_eq!(
            ir1_canonical.get("excluded_count"),
            Some(&CanonicalValue::U64(2))
        );
        assert_eq!(ir1_canonical.len(), 2);
        let ir1_json = serde_json::to_string(&ir1).expect("IR1 operation should serialize");
        assert_eq!(ir1_json, r#"{"CopyDataProperties":{"excluded_count":2}}"#);
        assert_eq!(
            serde_json::from_str::<Ir1Op>(&ir1_json).expect("IR1 operation should deserialize"),
            ir1
        );

        let ir3 = Ir3Instruction::CopyDataProperties {
            target: 1,
            source: 2,
            excluded: RegRange { start: 3, count: 2 },
            value_dst: 5,
        };
        let CanonicalValue::Map(ir3_canonical) = ir3.canonical_value() else {
            panic!("IR3 CopyDataProperties canonical form should be a map");
        };
        assert_eq!(
            ir3_canonical.get("op"),
            Some(&CanonicalValue::String("copy_data_properties".to_string()))
        );
        assert_eq!(ir3_canonical.get("target"), Some(&CanonicalValue::U64(1)));
        assert_eq!(ir3_canonical.get("source"), Some(&CanonicalValue::U64(2)));
        assert_eq!(
            ir3_canonical.get("excluded"),
            Some(&RegRange { start: 3, count: 2 }.canonical_value())
        );
        assert_eq!(
            ir3_canonical.get("value_dst"),
            Some(&CanonicalValue::U64(5))
        );
        assert_eq!(ir3_canonical.len(), 5);
        let ir3_json = serde_json::to_string(&ir3).expect("IR3 instruction should serialize");
        assert_eq!(
            ir3_json,
            r#"{"CopyDataProperties":{"target":1,"source":2,"excluded":{"start":3,"count":2},"value_dst":5}}"#
        );
        assert_eq!(
            serde_json::from_str::<Ir3Instruction>(&ir3_json)
                .expect("IR3 instruction should deserialize"),
            ir3
        );
    }

    #[test]
    fn legacy_function_ops_default_missing_outer_capture_ids() {
        let legacy_shapes = [
            Ir1Op::DeclareFunction {
                name: "f".to_string(),
                binding_id: 7,
                param_names: Vec::new(),
                body_ops: Vec::new(),
                free_vars: vec!["x".to_string()],
                free_var_ids: vec![0],
                free_var_outer_ids: vec![3],
                local_lexical_bindings: None,
                is_generator: false,
                rest_param_index: Some(0),
            },
            Ir1Op::CreateFunction {
                name: Some("g".to_string()),
                param_names: Vec::new(),
                body_ops: Vec::new(),
                free_vars: vec!["y".to_string()],
                free_var_ids: vec![1],
                free_var_outer_ids: vec![4],
                local_lexical_bindings: None,
                is_generator: false,
                is_arrow: false,
                rest_param_index: Some(0),
            },
        ];

        for op in legacy_shapes {
            let CanonicalValue::Map(canonical) = op.canonical_value() else {
                panic!("function op canonical form should be a map");
            };
            assert_eq!(
                canonical.get("rest_param_index"),
                Some(&CanonicalValue::U64(0))
            );
            let mut encoded = serde_json::to_value(op).expect("function op should serialize");
            let payload = encoded
                .as_object_mut()
                .and_then(|root| root.values_mut().next())
                .and_then(serde_json::Value::as_object_mut)
                .expect("externally tagged function op payload");
            assert!(payload.remove("free_var_outer_ids").is_some());
            assert!(payload.get("local_lexical_bindings").is_none());
            assert!(payload.remove("rest_param_index").is_some());

            let restored: Ir1Op =
                serde_json::from_value(encoded).expect("legacy function op should deserialize");
            match restored {
                Ir1Op::DeclareFunction {
                    free_vars,
                    free_var_outer_ids,
                    local_lexical_bindings,
                    rest_param_index,
                    ..
                }
                | Ir1Op::CreateFunction {
                    free_vars,
                    free_var_outer_ids,
                    local_lexical_bindings,
                    rest_param_index,
                    ..
                } => {
                    assert_eq!(free_vars.len(), 1);
                    assert!(free_var_outer_ids.is_empty());
                    assert!(local_lexical_bindings.is_none());
                    assert_eq!(rest_param_index, None);
                }
                other => panic!("expected a function op, got {other:?}"),
            }
        }
    }

    #[test]
    fn function_local_lexical_metadata_is_optional_roundtrippable_and_canonical_bd_uhf1m() {
        fn function_op(declared: bool, local_lexical_bindings: Vec<ResolvedBinding>) -> Ir1Op {
            let local_lexical_bindings =
                (!local_lexical_bindings.is_empty()).then(|| Box::new(local_lexical_bindings));
            if declared {
                Ir1Op::DeclareFunction {
                    name: "run".to_string(),
                    binding_id: 0,
                    param_names: Vec::new(),
                    body_ops: Vec::new(),
                    free_vars: Vec::new(),
                    free_var_ids: Vec::new(),
                    free_var_outer_ids: Vec::new(),
                    local_lexical_bindings,
                    is_generator: false,
                    rest_param_index: None,
                }
            } else {
                Ir1Op::CreateFunction {
                    name: Some("run".to_string()),
                    param_names: Vec::new(),
                    body_ops: Vec::new(),
                    free_vars: Vec::new(),
                    free_var_ids: Vec::new(),
                    free_var_outer_ids: Vec::new(),
                    local_lexical_bindings,
                    is_generator: false,
                    is_arrow: false,
                    rest_param_index: None,
                }
            }
        }

        let captured = vec![
            ResolvedBinding {
                name: "later".to_string(),
                binding_id: 7,
                scope: ScopeId { depth: 1, index: 0 },
                kind: BindingKind::Let,
            },
            ResolvedBinding {
                name: "fixed".to_string(),
                binding_id: 3,
                scope: ScopeId { depth: 1, index: 0 },
                kind: BindingKind::Const,
            },
        ];

        for declared in [false, true] {
            let empty = function_op(declared, Vec::new());
            let empty_json = serde_json::to_string(&empty).expect("serialize empty metadata");
            assert!(!empty_json.contains("local_lexical_bindings"));
            let CanonicalValue::Map(empty_fields) = empty.canonical_value() else {
                panic!("function op canonical value must be a map");
            };
            assert!(!empty_fields.contains_key("local_lexical_bindings"));

            let mut explicit_empty_json =
                serde_json::to_value(&empty).expect("serialize empty function operation");
            explicit_empty_json
                .as_object_mut()
                .and_then(|operation| operation.values_mut().next())
                .and_then(serde_json::Value::as_object_mut)
                .expect("externally tagged function op payload")
                .insert(
                    "local_lexical_bindings".to_string(),
                    serde_json::Value::Array(Vec::new()),
                );
            let explicit_empty: Ir1Op = serde_json::from_value(explicit_empty_json)
                .expect("deserialize explicit empty lexical metadata");
            assert_eq!(explicit_empty.canonical_value(), empty.canonical_value());
            assert!(
                !serde_json::to_string(&explicit_empty)
                    .expect("re-serialize explicit empty metadata")
                    .contains("local_lexical_bindings"),
                "explicit empty metadata must normalize to the absent wire posture"
            );

            let populated = function_op(declared, captured.clone());
            let populated_json =
                serde_json::to_string(&populated).expect("serialize lexical metadata");
            assert!(populated_json.contains("local_lexical_bindings"));
            assert_eq!(
                serde_json::from_str::<Ir1Op>(&populated_json)
                    .expect("round-trip lexical metadata"),
                populated
            );

            let mut reversed = captured.clone();
            reversed.reverse();
            assert_eq!(
                populated.canonical_value(),
                function_op(declared, reversed).canonical_value(),
                "metadata order must not affect canonical IR"
            );

            let mut changed_kind = captured.clone();
            changed_kind[0].kind = BindingKind::Const;
            assert_ne!(
                populated.canonical_value(),
                function_op(declared, changed_kind).canonical_value(),
                "lexical kind participates in canonical IR"
            );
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
            let json = serde_json::to_string(&level).unwrap();
            let restored: IrLevel = serde_json::from_str(&json).unwrap();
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
        let json = serde_json::to_string(&ir0).unwrap();
        let restored: Ir0Module = serde_json::from_str(&json).unwrap();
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

        let json = serde_json::to_string(&ir1).unwrap();
        let restored: Ir1Module = serde_json::from_str(&json).unwrap();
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
            Ir1Op::StoreBinding { binding_id: 1 },
            Ir1Op::Call { arg_count: 2 },
            Ir1Op::Return,
            Ir1Op::GeneratorBodyStart,
            Ir1Op::ImportModule {
                specifier: "mod".into(),
            },
            Ir1Op::ExportBinding {
                name: "x".to_string(),
                binding_id: 0,
            },
            Ir1Op::Await,
            Ir1Op::DefineMethod {
                key: Ir1PropertyKey::Static("method".into()),
            },
            Ir1Op::ArraySlice,
            Ir1Op::CopyDataProperties { excluded_count: 2 },
            Ir1Op::DiscardAbruptCompletion,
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
        });
        let json = serde_json::to_string(&ir2).unwrap();
        let restored: Ir2Module = serde_json::from_str(&json).unwrap();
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
        let json = serde_json::to_string(&ir3).unwrap();
        let restored: Ir3Module = serde_json::from_str(&json).unwrap();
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
            Ir3Instruction::JumpIfNullish { cond: 0, target: 1 },
            Ir3Instruction::Call {
                callee: 0,
                args: RegRange { start: 1, count: 2 },
                dst: 3,
            },
            Ir3Instruction::Return { value: 0 },
            Ir3Instruction::GeneratorBodyStart,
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
            Ir3Instruction::CopyDataProperties {
                target: 0,
                source: 1,
                excluded: RegRange { start: 2, count: 2 },
                value_dst: 4,
            },
            Ir3Instruction::ImportModule {
                specifier: 0,
                dst: 1,
            },
            Ir3Instruction::ExportBinding {
                name_pool_index: 0,
                src: 1,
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
    fn ir3_serde_roundtrip() {
        let source_hash = ContentHash::compute(b"test");
        let mut ir3 = Ir3Module::new(source_hash, "test.js");
        ir3.instructions
            .push(Ir3Instruction::LoadInt { dst: 0, value: 42 });
        ir3.instructions.push(Ir3Instruction::Halt);
        ir3.constant_pool.push("hello".into());
        ir3.required_capabilities
            .push(CapabilityTag("fs:read".to_string()));
        let json = serde_json::to_string(&ir3).unwrap();
        let restored: Ir3Module = serde_json::from_str(&json).unwrap();
        assert_eq!(ir3, restored);
    }

    #[test]
    fn ir3_exact_string_pool_roundtrips_and_hashes_exact_units_bd_vltnh() {
        let source_hash = ContentHash::compute(b"bd-vltnh");
        let mut high_d800 = Ir3Module::new(source_hash, "d800.js");
        high_d800
            .constant_pool
            .push(JsString::from_code_units(&[0xD800]));
        let mut high_d801 = Ir3Module::new(source_hash, "d800.js");
        high_d801
            .constant_pool
            .push(JsString::from_code_units(&[0xD801]));

        let json = serde_json::to_string(&high_d800).unwrap();
        assert_eq!(serde_json::from_str::<Ir3Module>(&json).unwrap(), high_d800);
        assert_ne!(
            deterministic_serde::encode_value(&high_d800.canonical_value()),
            deterministic_serde::encode_value(&high_d801.canonical_value())
        );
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
        let json = serde_json::to_string(&ir4).unwrap();
        let restored: Ir4Module = serde_json::from_str(&json).unwrap();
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
    fn contained_ir4_roundtrip_binds_outcome_and_schema_bd_9vouw_7() {
        let ir3_hash = ContentHash::compute(b"contained-ir4-roundtrip");
        let mut witness = Ir4Module::new(ir3_hash, "contained.js");
        witness.outcome = ExecutionOutcome::Contained;

        let json = serde_json::to_value(&witness).unwrap();
        assert_eq!(json["outcome"], "Contained");
        assert_eq!(
            json["header"]["schema_version"],
            serde_json::json!({"major": 0, "minor": 21, "patch": 0})
        );
        let restored: Ir4Module = serde_json::from_value(json).unwrap();
        assert_eq!(restored, witness);
        assert_eq!(restored.canonical_bytes(), witness.canonical_bytes());
        assert_eq!(restored.content_hash(), witness.content_hash());
        verify_ir4_linkage(&restored, &ir3_hash).expect("current contained witness must verify");

        let mut completed = restored.clone();
        completed.outcome = ExecutionOutcome::Completed;
        assert_ne!(completed.content_hash(), restored.content_hash());
    }

    #[test]
    fn contained_ir4_rejects_schema_downgrade_and_retains_legacy_outcomes_bd_9vouw_7() {
        let ir3_hash = ContentHash::compute(b"contained-ir4-downgrade");
        let mut witness = Ir4Module::new(ir3_hash, "contained.js");
        witness.outcome = ExecutionOutcome::Contained;
        let current_hash = witness.content_hash();

        for minor in [1, 2, 3, 4, 5, 8, 9, 10, 11, 13] {
            for patch in [0, u32::MAX] {
                witness.header.schema_version = IrSchemaVersion {
                    major: 0,
                    minor,
                    patch,
                };
                let json = serde_json::to_string(&witness).unwrap();
                let restored: Ir4Module = serde_json::from_str(&json).unwrap();
                verify_schema_version(&restored.header)
                    .expect("historical owned minor must remain readable");
                let error = verify_ir4_linkage(&restored, &ir3_hash)
                    .expect_err("an old schema cannot advertise the new contained outcome");
                assert_eq!(error.code, IrErrorCode::SchemaVersionMismatch);
                assert_eq!(error.level, IrLevel::Ir4);
                assert!(
                    error
                        .message
                        .contains("contained IR4 outcomes require schema 0.15.0")
                );
                assert!(
                    error
                        .message
                        .contains(&restored.header.schema_version.to_string())
                );
                assert_ne!(restored.content_hash(), current_hash);

                for outcome in [
                    ExecutionOutcome::Completed,
                    ExecutionOutcome::Exception,
                    ExecutionOutcome::Timeout,
                    ExecutionOutcome::Halted,
                ] {
                    let mut legacy = restored.clone();
                    legacy.outcome = outcome;
                    verify_ir4_linkage(&legacy, &ir3_hash)
                        .expect("existing outcomes remain valid with historical owned schemas");
                }
            }
        }
    }

    #[test]
    fn contained_ir4_rejects_peer_schema_versions_bd_9vouw_7() {
        let ir3_hash = ContentHash::compute(b"contained-ir4-peer");
        for (minor, reason) in [
            (14, "skipped core minor"),
            (16, "skipped core minor"),
            (20, "skipped core minor"),
        ] {
            for patch in [0, u32::MAX] {
                let mut witness = Ir4Module::new(ir3_hash, "peer.js");
                witness.header.schema_version = IrSchemaVersion {
                    major: 0,
                    minor,
                    patch,
                };
                for outcome in [ExecutionOutcome::Completed, ExecutionOutcome::Contained] {
                    witness.outcome = outcome;
                    let json = serde_json::to_string(&witness).unwrap();
                    let restored: Ir4Module = serde_json::from_str(&json).unwrap();
                    let error = verify_ir4_linkage(&restored, &ir3_hash)
                        .expect_err("overlapping IR4 shapes do not make peer wires compatible");
                    assert_eq!(error.code, IrErrorCode::SchemaVersionMismatch);
                    assert_eq!(error.level, IrLevel::Ir4);
                    assert!(error.message.contains(reason));
                }
            }
        }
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
            "expected 0.1.0, got 0.2.0",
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
        let json = serde_json::to_string(&err).unwrap();
        let restored: IrError = serde_json::from_str(&json).unwrap();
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
        // SAFETY: verify_ir0 with valid test IR module and matching hash should succeed.
        verifier.verify_ir0(&ir0, &ir0_hash, "t-1").unwrap();

        let ir1 = Ir1Module::new(ir0_hash, "ev.js");
        // SAFETY: verify_ir1 with valid test IR module and matching hash should succeed.
        verifier.verify_ir1(&ir1, &ir0_hash, "t-1").unwrap();

        let ir3 = Ir3Module::new(ContentHash::compute(b"ir2"), "ev.js");
        // SAFETY: verify_ir3 with valid test IR module should succeed.
        verifier.verify_ir3(&ir3, "t-1").unwrap();

        let ir3_hash = ir3.content_hash();
        let ir4 = Ir4Module::new(ir3_hash, "ev.js");
        // SAFETY: verify_ir4 with valid test IR module and matching hash should succeed.
        verifier.verify_ir4(&ir4, &ir3_hash, "t-1").unwrap();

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
        verifier.verify_ir0(&ir0, &ir0_hash, "t-serde").unwrap();

        let events = verifier.drain_events();
        let json = serde_json::to_string(&events).unwrap();
        let restored: Vec<IrContractEvent> = serde_json::from_str(&json).unwrap();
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
            let json = serde_json::to_string(&kind).unwrap();
            let restored: ScopeKind = serde_json::from_str(&json).unwrap();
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
            let json = serde_json::to_string(&kind).unwrap();
            let restored: BindingKind = serde_json::from_str(&json).unwrap();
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
            let json = serde_json::to_string(&eb).unwrap();
            let restored: EffectBoundary = serde_json::from_str(&json).unwrap();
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
            let json = serde_json::to_string(&kind).unwrap();
            let restored: WitnessEventKind = serde_json::from_str(&json).unwrap();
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
            let json = serde_json::to_string(&outcome).unwrap();
            let restored: ExecutionOutcome = serde_json::from_str(&json).unwrap();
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
            let json = serde_json::to_string(&code).unwrap();
            let restored: IrErrorCode = serde_json::from_str(&json).unwrap();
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
            Ir1Literal::Boolean(true),
            Ir1Literal::Boolean(false),
            Ir1Literal::Null,
            Ir1Literal::Undefined,
        ] {
            let json = serde_json::to_string(&lit).unwrap();
            let restored: Ir1Literal = serde_json::from_str(&json).unwrap();
            assert_eq!(lit, restored);
        }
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
        let json = serde_json::to_string(&header).unwrap();
        let restored: IrHeader = serde_json::from_str(&json).unwrap();
        assert_eq!(header, restored);

        // Also test with None source_hash
        let header_none = IrHeader {
            source_hash: None,
            ..header
        };
        let json2 = serde_json::to_string(&header_none).unwrap();
        let restored2: IrHeader = serde_json::from_str(&json2).unwrap();
        assert_eq!(header_none, restored2);
    }

    #[test]
    fn flow_annotation_serde_roundtrip() {
        let fa = FlowAnnotation {
            data_label: Label::Internal,
            sink_clearance: Label::Public,
            declassification_required: true,
        };
        let json = serde_json::to_string(&fa).unwrap();
        let restored: FlowAnnotation = serde_json::from_str(&json).unwrap();
        assert_eq!(fa, restored);
    }

    #[test]
    fn reg_range_serde_roundtrip() {
        let rr = RegRange { start: 5, count: 3 };
        let json = serde_json::to_string(&rr).unwrap();
        let restored: RegRange = serde_json::from_str(&json).unwrap();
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
        let json = serde_json::to_string(&desc).unwrap();
        assert!(!json.contains("rest_param_index"));
        let restored: Ir3FunctionDesc = serde_json::from_str(&json).unwrap();
        assert_eq!(desc, restored);

        let legacy_json =
            r#"{"entry":1,"arity":1,"frame_size":2,"name":"legacy","is_generator":false}"#;
        let legacy: Ir3FunctionDesc = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy.rest_param_index, None);
        assert_eq!(serde_json::to_string(&legacy).unwrap(), legacy_json);

        let mut rest_desc = desc.clone();
        rest_desc.rest_param_index = Some(1);
        assert_ne!(rest_desc.canonical_value(), desc.canonical_value());
        let CanonicalValue::Map(rest_canonical) = rest_desc.canonical_value() else {
            panic!("function descriptor canonical form should be a map");
        };
        assert_eq!(
            rest_canonical.get("rest_param_index"),
            Some(&CanonicalValue::U64(1))
        );
        let rest_json = serde_json::to_string(&rest_desc).unwrap();
        assert!(rest_json.contains("\"rest_param_index\":1"));
        assert_eq!(
            serde_json::from_str::<Ir3FunctionDesc>(&rest_json).unwrap(),
            rest_desc
        );

        // Test with None name
        let desc_anon = Ir3FunctionDesc { name: None, ..desc };
        let json2 = serde_json::to_string(&desc_anon).unwrap();
        let restored2: Ir3FunctionDesc = serde_json::from_str(&json2).unwrap();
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
        let json = serde_json::to_string(&sl).unwrap();
        let restored: SpecializationLinkage = serde_json::from_str(&json).unwrap();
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
        let json = serde_json::to_string(&we).unwrap();
        let restored: WitnessEvent = serde_json::from_str(&json).unwrap();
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
        let json = serde_json::to_string(&hdr).unwrap();
        let restored: HostcallDecisionRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(hdr, restored);
    }

    #[test]
    fn capability_tag_serde_roundtrip() {
        let tag = CapabilityTag("fs:write".to_string());
        let json = serde_json::to_string(&tag).unwrap();
        let restored: CapabilityTag = serde_json::from_str(&json).unwrap();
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
        let json = serde_json::to_string(&ok_event).unwrap();
        let restored: IrContractEvent = serde_json::from_str(&json).unwrap();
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
        let json2 = serde_json::to_string(&err_event).unwrap();
        let restored2: IrContractEvent = serde_json::from_str(&json2).unwrap();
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
            Ir1Op::Call { arg_count: 3 },
            Ir1Op::Return,
            Ir1Op::GeneratorBodyStart,
            Ir1Op::ImportModule {
                specifier: "m".into(),
            },
            Ir1Op::ExportBinding {
                name: "x".to_string(),
                binding_id: 0,
            },
            Ir1Op::Await,
            Ir1Op::DefineMethod {
                key: Ir1PropertyKey::Dynamic,
            },
            Ir1Op::CopyDataProperties { excluded_count: 2 },
            Ir1Op::DiscardAbruptCompletion,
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
            let json = serde_json::to_string(op).unwrap();
            let restored: Ir1Op = serde_json::from_str(&json).unwrap();
            assert_eq!(*op, restored);
        }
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
            Ir3Instruction::GeneratorBodyStart,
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
            Ir3Instruction::CopyDataProperties {
                target: 0,
                source: 1,
                excluded: RegRange { start: 2, count: 2 },
                value_dst: 4,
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
            Ir3Instruction::ArraySlice {
                array: 0,
                start: 1,
                dst: 5,
            },
            Ir3Instruction::TemplateLiteral {
                parts: RegRange { start: 0, count: 3 },
                dst: 5,
            },
            Ir3Instruction::Construct {
                callee: 0,
                args: RegRange { start: 1, count: 2 },
                dst: 5,
            },
            Ir3Instruction::LoadNewTarget { dst: 5 },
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
            let json = serde_json::to_string(instr).unwrap();
            let restored: Ir3Instruction = serde_json::from_str(&json).unwrap();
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
            flow: Some(FlowAnnotation {
                data_label: Label::Internal,
                sink_clearance: Label::Public,
                declassification_required: true,
            }),
        };
        let json = serde_json::to_string(&op).unwrap();
        let restored: Ir2Op = serde_json::from_str(&json).unwrap();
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
            let json = serde_json::to_string(&node).unwrap();
            let restored: ScopeNode = serde_json::from_str(&json).unwrap();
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
        let json = serde_json::to_string(&tag).unwrap();
        let back: CapabilityTag = serde_json::from_str(&json).unwrap();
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
        assert_eq!(v.minor, 21);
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
            assert!(!m.contains_key("rest_param_index"));
            assert_eq!(
                m.get("name"),
                Some(&CanonicalValue::String("main".to_string()))
            );
        } else {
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
                panic!("expected proof_input_ids Array");
            }
            assert!(m.contains_key("rollback_token"));
        } else {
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
            panic!("expected Map");
        }
    }

    #[test]
    fn ir3_instruction_canonical_op_strings() {
        let cases: Vec<(Ir3Instruction, &str)> = vec![
            (Ir3Instruction::LoadInt { dst: 0, value: 1 }, "load_int"),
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
            (Ir3Instruction::LogicalNot { dst: 0, src: 1 }, "logical_not"),
            (Ir3Instruction::BitNot { dst: 0, src: 1 }, "bit_not"),
            (Ir3Instruction::TypeOf { dst: 0, src: 1 }, "typeof"),
            (Ir3Instruction::Void { dst: 0, src: 1 }, "void"),
            (Ir3Instruction::Move { dst: 0, src: 1 }, "move"),
            (Ir3Instruction::Jump { target: 0 }, "jump"),
            (Ir3Instruction::JumpIf { cond: 0, target: 1 }, "jump_if"),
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
            (Ir3Instruction::GeneratorBodyStart, "generator_body_start"),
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
                Ir3Instruction::SetProperty {
                    obj: 0,
                    key: 1,
                    val: 2,
                },
                "set_property",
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
            (
                Ir3Instruction::CopyDataProperties {
                    target: 0,
                    source: 1,
                    excluded: RegRange { start: 2, count: 2 },
                    value_dst: 4,
                },
                "copy_data_properties",
            ),
            (
                Ir3Instruction::ArraySlice {
                    array: 0,
                    start: 1,
                    dst: 2,
                },
                "array_slice",
            ),
            (Ir3Instruction::Halt, "halt"),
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
        verifier.verify_ir0(&ir0, &hash, "t-drain").unwrap();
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
        let json = serde_json::to_string(&b).unwrap();
        let back: ResolvedBinding = serde_json::from_str(&json).unwrap();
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
            let json = serde_json::to_string(&b).unwrap();
            let back: ResolvedBinding = serde_json::from_str(&json).unwrap();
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
            panic!("expected Map from ScopeId::canonical_value");
        }
    }

    #[test]
    fn ir1_literal_canonical_value_all_variants() {
        let cases: Vec<(Ir1Literal, &str)> = vec![
            (Ir1Literal::String("hello".into()), "string"),
            (Ir1Literal::Integer(42), "integer"),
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
}
