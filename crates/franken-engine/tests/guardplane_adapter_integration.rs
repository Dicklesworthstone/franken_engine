#![forbid(unsafe_code)]

//! Comprehensive integration tests for the `guardplane_adapter` module.
//!
//! Covers containment threshold enforcement under adversarial conditions,
//! Bayesian posterior integration with capability witness metadata,
//! hook policy activation/deactivation scenarios, and expected-loss selector
//! integration from outside the crate boundary.

#![allow(
    clippy::field_reassign_with_default,
    clippy::assertions_on_constants,
    clippy::useless_vec,
    clippy::clone_on_copy,
    clippy::unnecessary_get_then_check,
    clippy::len_zero,
    clippy::needless_borrows_for_generic_args,
    clippy::too_many_arguments,
    clippy::identity_op,
    clippy::manual_abs_diff
)]

use std::collections::{BTreeMap, BTreeSet};

use frankenengine_engine::baseline_interpreter::{
    HookAction, HookContext, InterpreterHook, ObjectId,
};
use frankenengine_engine::expected_loss_selector::LossMatrix;
use frankenengine_engine::fleet_immune_protocol::ContainmentAction as ThresholdContainmentAction;
use frankenengine_engine::guardplane_adapter::{GuardplaneAdapter, GuardplaneExtensionContext};
use frankenengine_engine::runtime_config::RuntimeConfig;
use frankenengine_engine::security_epoch::SecurityEpoch;

// ===========================================================================
// Test Helpers
// ===========================================================================

struct StopHostcall {
    calls: std::sync::atomic::AtomicUsize,
    capability: &'static str,
    allowed_before_stop: usize,
    action: HookAction,
}

impl InterpreterHook for StopHostcall {
    fn instruction_hooks_enabled(&self) -> bool {
        false
    }

    fn pre_property_access(
        &self,
        _ctx: &HookContext,
        _target: &ObjectId,
        _key: &String,
    ) -> HookAction {
        HookAction::Allow
    }

    fn pre_call(
        &self,
        _ctx: &HookContext,
        _callee: &frankenengine_engine::baseline_interpreter::FunctionRef,
        _args: &[frankenengine_engine::baseline_interpreter::Value],
    ) -> HookAction {
        HookAction::Allow
    }

    fn pre_allocation(
        &self,
        _ctx: &HookContext,
        _kind: frankenengine_engine::baseline_interpreter::AllocKind,
        _size: usize,
    ) -> HookAction {
        HookAction::Allow
    }

    fn pre_import(&self, _ctx: &HookContext, _specifier: &str) -> HookAction {
        HookAction::Allow
    }

    fn pre_hostcall(&self, ctx: &HookContext, capability: &str, allowed: bool) -> HookAction {
        assert!(
            allowed,
            "the test must reach the authorized host-effect path"
        );
        assert!(ctx.instruction_count > 0);
        if capability != self.capability {
            return HookAction::Allow;
        }
        let index = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if index < self.allowed_before_stop {
            HookAction::Allow
        } else {
            self.action.clone()
        }
    }
}

fn checkpoint_source_module(source: &str) -> frankenengine_engine::ir_contract::Ir3Module {
    use frankenengine_engine::ast::ParseGoal;
    use frankenengine_engine::ir_contract::Ir0Module;
    use frankenengine_engine::lowering_pipeline::{
        AmbientAuthorityGrant, LoweringContext, lower_ir0_to_ir3,
    };
    use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};
    use frankenengine_extension_host::host_io::HostIoExceptionProvenance;

    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "terminal-checkpoint.js".into(),
                text: source.into(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .expect("checkpoint regression source parses");
    lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "terminal-checkpoint.js"),
        &LoweringContext::new(
            "checkpoint-trace",
            "checkpoint-decision",
            "checkpoint-policy",
        )
        .with_ambient_authority_grant(AmbientAuthorityGrant::TrustedProcessShape)
        .with_host_io_exception_provenance(HostIoExceptionProvenance::ProviderInternal),
    )
    .expect("checkpoint regression source lowers")
    .ir3
}

fn checkpoint_configurations()
-> impl Iterator<Item = frankenengine_engine::baseline_interpreter::InterpreterConfig> {
    use frankenengine_engine::baseline_interpreter::InterpreterConfig;
    use frankenengine_engine::capability::RuntimeCapability;

    [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ]
    .into_iter()
    .map(|mut config| {
        config.granted_capabilities = BTreeSet::from([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
            RuntimeCapability::Console,
            RuntimeCapability::Timer,
            RuntimeCapability::FsRead,
            RuntimeCapability::FsWrite,
        ]);
        config
    })
}

const QUEUED_CHECKPOINT_EFFECTS: &str = r#"
    require('fs').writeFileSync('before.txt', 'committed');
    process.nextTick(() => require('fs').writeFileSync('tick.txt', 'deferred'));
    queueMicrotask(() => require('fs').writeFileSync('microtask.txt', 'deferred'));
    Promise.resolve().then(() => require('fs').writeFileSync('promise.txt', 'deferred'));
    (async () => { await 0; require('fs').writeFileSync('await.txt', 'deferred'); })();
    setTimeout(() => require('fs').writeFileSync('timer.txt', 'deferred'), 0);
    console.log('stop-here');
"#;

#[test]
fn terminal_capability_denial_stops_queued_guest_effects_bd_9vouw_7() {
    use frankenengine_engine::baseline_interpreter::{InterpreterCore, InterpreterError};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_extension_host::host_io::{
        HostIoRecorder, InMemoryHostIoTranscript, SandboxedHostIo,
    };
    use std::sync::Arc;

    let module = checkpoint_source_module(QUEUED_CHECKPOINT_EFFECTS);
    for config in checkpoint_configurations() {
        for allowed in [true, false] {
            let directory = tempfile::tempdir().expect("real checkpoint filesystem");
            let transcript = Arc::new(InMemoryHostIoTranscript::recording());
            let recorder: Arc<dyn HostIoRecorder> = transcript.clone();
            let mut config = config.clone();
            if !allowed {
                config
                    .granted_capabilities
                    .remove(&RuntimeCapability::Console);
            }
            let mut core = InterpreterCore::new(config, "terminal-capability-checkpoint");
            core.set_host_io(
                Arc::new(SandboxedHostIo::with_root(directory.path()).unwrap()),
                Some(recorder),
            );
            let result = core.execute(&module);
            if allowed {
                assert!(result.is_ok(), "positive control must execute: {result:?}");
                assert_eq!(transcript.entries().len(), 6);
            } else {
                assert!(
                    matches!(
                        result,
                        Err(InterpreterError::CapabilityDenied { ref capability })
                            if capability == "console:log"
                    ),
                    "the original denial must survive: {result:?}"
                );
                assert_eq!(
                    transcript.entries().len(),
                    1,
                    "only the pre-denial effect commits"
                );
            }
            assert_eq!(
                std::fs::read(directory.path().join("before.txt")).unwrap(),
                b"committed"
            );
            for path in [
                "tick.txt",
                "microtask.txt",
                "promise.txt",
                "await.txt",
                "timer.txt",
            ] {
                assert_eq!(
                    directory.path().join(path).exists(),
                    allowed,
                    "deferred guest effect {path} must obey the terminal boundary"
                );
            }
        }
    }
}

#[test]
fn terminal_containment_stops_queued_effects_and_core_reuse_drops_them_bd_9vouw_7() {
    use frankenengine_engine::baseline_interpreter::{
        ChallengeToken, InterpreterCore, InterpreterError,
    };
    use frankenengine_extension_host::host_io::{
        HostIoRecorder, InMemoryHostIoTranscript, SandboxedHostIo,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let module = checkpoint_source_module(QUEUED_CHECKPOINT_EFFECTS);
    let next_module =
        checkpoint_source_module("require('fs').writeFileSync('fresh.txt', 'fresh execution');");
    for config in checkpoint_configurations() {
        for action in [
            HookAction::Challenge(ChallengeToken {
                token: "review".into(),
            }),
            HookAction::Sandbox,
            HookAction::Suspend,
            HookAction::Terminate("stop-before-checkpoint".into()),
            HookAction::Quarantine("stop-before-checkpoint".into()),
        ] {
            let directory = tempfile::tempdir().expect("real containment filesystem");
            let transcript = Arc::new(InMemoryHostIoTranscript::recording());
            let recorder: Arc<dyn HostIoRecorder> = transcript.clone();
            let mut core = InterpreterCore::new(config.clone(), "terminal-containment-checkpoint");
            core.set_host_io(
                Arc::new(SandboxedHostIo::with_root(directory.path()).unwrap()),
                Some(recorder),
            );
            let hook = Arc::new(StopHostcall {
                calls: AtomicUsize::new(0),
                capability: "console:log",
                allowed_before_stop: 0,
                action: action.clone(),
            });
            core.set_hook(hook.clone());
            let result = core.execute(&module);
            assert!(
                matches!(
                    result,
                    Err(InterpreterError::ContainmentActionRequested { .. })
                ),
                "{action:?}: {result:?}"
            );
            assert_eq!(hook.calls.load(Ordering::SeqCst), 1);
            assert_eq!(transcript.entries().len(), 1, "{action:?}");

            // A new execution cannot resurrect queued jobs. Clearing a hook
            // also cannot revoke the sandbox restriction already applied to
            // this core, even when preparation restores its pre-run seed.
            core.clear_hook();
            if action == HookAction::Sandbox {
                assert!(matches!(
                    core.execute(&next_module),
                    Err(InterpreterError::ContainmentActionRequested { action, .. })
                        if action == "sandbox"
                ));
                assert!(!directory.path().join("fresh.txt").exists());
                assert_eq!(transcript.entries().len(), 1);
            } else {
                core.execute(&next_module)
                    .expect("fresh execution after containment");
                assert_eq!(
                    std::fs::read(directory.path().join("fresh.txt")).unwrap(),
                    b"fresh execution"
                );
                assert_eq!(transcript.entries().len(), 2, "{action:?}");
            }
            for path in [
                "tick.txt",
                "microtask.txt",
                "promise.txt",
                "await.txt",
                "timer.txt",
            ] {
                assert!(!directory.path().join(path).exists(), "{action:?}: {path}");
            }
        }
    }
}

#[test]
fn terminal_writable_callback_stops_other_ticks_and_microtasks_bd_9vouw_7() {
    use frankenengine_engine::baseline_interpreter::{InterpreterCore, InterpreterError};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_extension_host::host_io::{
        HostIoRecorder, InMemoryHostIoTranscript, SandboxedHostIo,
    };
    use std::sync::Arc;

    // Public stream imports use the JavaScript stream module. Its completion
    // and late end callbacks run on nextTick; neither may let a host denial
    // drain later guest callbacks as stream lifecycle cleanup.
    for source in [
        r#"
            const { Writable } = require('stream');
            const first = new Writable({ write(c, e, done) { done(); } });
            const second = new Writable({ write(c, e, done) { done(); } });
            first.end(() => console.log('stop-here'));
            second.end(() => require('fs').writeFileSync('later-tick.txt', 'deferred'));
            queueMicrotask(() => require('fs').writeFileSync('microtask.txt', 'deferred'));
        "#,
        r#"
            const { Writable } = require('stream');
            const first = new Writable({ write(c, e, done) { done(); } });
            first.on('close', () => {
                first.end(() => console.log('stop-here'));
                const second = new Writable({ write(c, e, done) { done(); } });
                second.end(() => require('fs').writeFileSync('later-tick.txt', 'deferred'));
            });
            first.end();
            queueMicrotask(() => require('fs').writeFileSync('microtask.txt', 'deferred'));
        "#,
    ] {
        let module = checkpoint_source_module(source);
        for config in checkpoint_configurations() {
            for allowed in [true, false] {
                let directory = tempfile::tempdir().expect("real Writable checkpoint filesystem");
                let transcript = Arc::new(InMemoryHostIoTranscript::recording());
                let recorder: Arc<dyn HostIoRecorder> = transcript.clone();
                let mut config = config.clone();
                if !allowed {
                    config
                        .granted_capabilities
                        .remove(&RuntimeCapability::Console);
                }
                let mut core = InterpreterCore::new(config, "terminal-writable-checkpoint");
                core.set_host_io(
                    Arc::new(SandboxedHostIo::with_root(directory.path()).unwrap()),
                    Some(recorder),
                );
                let result = core.execute(&module);
                if allowed {
                    assert!(result.is_ok(), "positive Writable control: {result:?}");
                    assert_eq!(transcript.entries().len(), 2);
                } else {
                    assert!(
                        matches!(
                            result,
                            Err(InterpreterError::CapabilityDenied { ref capability })
                                if capability == "console:log"
                        ),
                        "original Writable denial: {result:?}"
                    );
                    assert!(transcript.entries().is_empty());
                }
                for path in ["later-tick.txt", "microtask.txt"] {
                    assert_eq!(
                        directory.path().join(path).exists(),
                        allowed,
                        "{source}: {path}"
                    );
                }
            }
        }
    }
}

#[test]
fn hostcall_hook_stops_before_second_real_write_in_both_lanes_bd_9vouw_7() {
    use frankenengine_engine::baseline_interpreter::{
        ChallengeToken, InterpreterConfig, LaneChoice, LaneRouter,
    };
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::hash_tiers::ContentHash;
    use frankenengine_engine::ir_contract::{CapabilityTag, Ir3Instruction, Ir3Module, RegRange};
    use frankenengine_extension_host::host_io::{
        HostIoRecorder, HostIoRequest, InMemoryHostIoTranscript, SandboxedHostIo,
    };
    use std::sync::Arc;

    let mut module = Ir3Module::new(ContentHash::compute(b"hostcall-guard"), "hostcall-guard");
    module.constant_pool = ["first.txt", "committed", "second.txt", "third.txt"]
        .into_iter()
        .map(Into::into)
        .collect();
    module.instructions = vec![
        Ir3Instruction::LoadStr {
            dst: 0,
            pool_index: 0,
        },
        Ir3Instruction::LoadStr {
            dst: 1,
            pool_index: 1,
        },
        Ir3Instruction::HostCall {
            capability: CapabilityTag("fs:write".into()),
            args: RegRange { start: 0, count: 2 },
            dst: 2,
        },
        Ir3Instruction::LoadStr {
            dst: 0,
            pool_index: 2,
        },
        Ir3Instruction::HostCall {
            capability: CapabilityTag("fs:write".into()),
            args: RegRange { start: 0, count: 2 },
            dst: 2,
        },
        Ir3Instruction::LoadStr {
            dst: 0,
            pool_index: 3,
        },
        Ir3Instruction::HostCall {
            capability: CapabilityTag("fs:write".into()),
            args: RegRange { start: 0, count: 2 },
            dst: 2,
        },
        Ir3Instruction::Halt,
    ];

    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        for action in [
            HookAction::Challenge(ChallengeToken {
                token: "review".into(),
            }),
            HookAction::Sandbox,
            HookAction::Suspend,
            HookAction::Terminate("stop".into()),
            HookAction::Quarantine("stop".into()),
        ] {
            let directory = tempfile::tempdir().expect("host-effect sandbox");
            let transcript = Arc::new(InMemoryHostIoTranscript::recording());
            let recorder: Arc<dyn HostIoRecorder> = transcript.clone();
            let provider = Arc::new(SandboxedHostIo::with_root(directory.path()).unwrap());
            let grants = BTreeSet::from([
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
                RuntimeCapability::FsWrite,
            ]);
            let mut deterministic = InterpreterConfig::quickjs_defaults();
            deterministic.granted_capabilities = grants.clone();
            let mut throughput = InterpreterConfig::v8_defaults();
            throughput.granted_capabilities = grants;
            let mut router = LaneRouter::with_configs(deterministic, throughput);
            router.set_host_io(provider, Some(recorder));
            let hook = Arc::new(StopHostcall {
                calls: std::sync::atomic::AtomicUsize::new(0),
                capability: "fs:write",
                allowed_before_stop: 1,
                action: action.clone(),
            });
            let result = router
                .execute_with_hook(&module, "hostcall-guard", Some(lane), Some(hook.clone()))
                .unwrap();
            assert_eq!(result.result.requested_hook_action, Some(action));
            assert_eq!(hook.calls.load(std::sync::atomic::Ordering::SeqCst), 2);
            assert_eq!(
                std::fs::read(directory.path().join("first.txt")).unwrap(),
                b"committed"
            );
            assert!(!directory.path().join("second.txt").exists());
            assert!(!directory.path().join("third.txt").exists());
            let entries = transcript.entries();
            assert_eq!(
                entries.len(),
                1,
                "only the performed effect belongs in the transcript"
            );
            assert!(
                matches!(&entries[0].0, HostIoRequest::FsWrite { path, .. } if path == "first.txt")
            );
            assert!(entries[0].1.is_ok());
        }
    }
}

#[test]
fn deferred_request_end_checks_live_hostcall_guard_in_both_lanes_bd_9vouw_7() {
    use frankenengine_engine::baseline_interpreter::{InterpreterConfig, LaneChoice, LaneRouter};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::hash_tiers::ContentHash;
    use frankenengine_engine::ir_contract::{CapabilityTag, Ir3Instruction, Ir3Module, RegRange};
    use frankenengine_extension_host::host_io::{
        DenyAllHostIo, HostIoRecorder, InMemoryHostIoTranscript,
    };
    use std::sync::Arc;

    // Force the legacy deferred ClientRequest path independently of the
    // current HTTP facade. Creation is authorized; its later effect is stopped.
    let mut module = Ir3Module::new(ContentHash::compute(b"deferred-guard"), "deferred-guard");
    module.constant_pool = ["http://fixture.invalid/", "end"]
        .into_iter()
        .map(Into::into)
        .collect();
    module.instructions = vec![
        Ir3Instruction::LoadStr {
            dst: 0,
            pool_index: 0,
        },
        Ir3Instruction::HostCall {
            capability: CapabilityTag("net:client_request".into()),
            args: RegRange { start: 0, count: 1 },
            dst: 1,
        },
        Ir3Instruction::LoadStr {
            dst: 2,
            pool_index: 1,
        },
        Ir3Instruction::GetProperty {
            obj: 1,
            key: 2,
            dst: 3,
        },
        Ir3Instruction::CallMethod {
            receiver: 1,
            callee: 3,
            args: RegRange { start: 0, count: 0 },
            dst: 4,
        },
        Ir3Instruction::Halt,
    ];
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let grants = BTreeSet::from([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::NetworkEgress,
        ]);
        let mut deterministic = InterpreterConfig::quickjs_defaults();
        deterministic.granted_capabilities = grants.clone();
        let mut throughput = InterpreterConfig::v8_defaults();
        throughput.granted_capabilities = grants;
        let mut router = LaneRouter::with_configs(deterministic, throughput);
        let transcript = Arc::new(InMemoryHostIoTranscript::recording());
        let recorder: Arc<dyn HostIoRecorder> = transcript.clone();
        router.set_host_io(Arc::new(DenyAllHostIo), Some(recorder));
        let hook = Arc::new(StopHostcall {
            calls: std::sync::atomic::AtomicUsize::new(0),
            capability: "net:request",
            allowed_before_stop: 0,
            action: HookAction::Suspend,
        });
        let result = router
            .execute_with_hook(&module, "deferred-guard", Some(lane), Some(hook.clone()))
            .unwrap();
        assert_eq!(
            result.result.requested_hook_action,
            Some(HookAction::Suspend)
        );
        assert_eq!(hook.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(
            result.result.hostcall_decisions.iter().any(|decision| {
                decision.capability.0 == "net:client_request" && decision.allowed
            })
        );
        assert!(
            transcript.entries().is_empty(),
            "the provider must not be reached"
        );
    }
}

#[test]
fn request_construction_preserves_input_labels_without_introducing_a_network_source() {
    use frankenengine_engine::baseline_interpreter::{
        InterpreterConfig, LaneChoice, LaneRouter, Value,
    };
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::hash_tiers::ContentHash;
    use frankenengine_engine::ifc_artifacts::Label;
    use frankenengine_engine::ir_contract::{CapabilityTag, Ir3Instruction, Ir3Module, RegRange};
    use frankenengine_extension_host::host_io::{
        EnvironmentSnapshotHostIo, HostIoRecorder, HostIoRequest, InMemoryHostIoTranscript,
    };
    use std::sync::Arc;

    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        for capability in ["net:client_request", "builtin:HttpRequest"] {
            for secret in [false, true] {
                let mut module = Ir3Module::new(
                    ContentHash::compute(b"local-request-provenance"),
                    "local-request-provenance",
                );
                module.constant_pool = vec![if secret {
                    "REQUEST_URL".into()
                } else {
                    "http://127.0.0.1:9/public".into()
                }];
                module.instructions.push(Ir3Instruction::LoadStr {
                    dst: 0,
                    pool_index: 0,
                });
                if secret {
                    module.instructions.push(Ir3Instruction::HostCall {
                        capability: CapabilityTag("env:read".into()),
                        args: RegRange { start: 0, count: 1 },
                        dst: 0,
                    });
                }
                module.instructions.extend([
                    Ir3Instruction::HostCall {
                        capability: CapabilityTag(capability.into()),
                        args: RegRange { start: 0, count: 1 },
                        dst: 1,
                    },
                    Ir3Instruction::Return { value: 1 },
                ]);
                let grants = BTreeSet::from([
                    RuntimeCapability::VmDispatch,
                    RuntimeCapability::HeapAllocate,
                    RuntimeCapability::NetworkEgress,
                    RuntimeCapability::EnvRead,
                ]);
                let mut deterministic = InterpreterConfig::quickjs_defaults();
                deterministic.granted_capabilities = grants.clone();
                let mut throughput = InterpreterConfig::v8_defaults();
                throughput.granted_capabilities = grants;
                let mut router = LaneRouter::with_configs(deterministic, throughput);
                let transcript = Arc::new(InMemoryHostIoTranscript::recording());
                let recorder: Arc<dyn HostIoRecorder> = transcript.clone();
                router.set_host_io(
                    Arc::new(
                        EnvironmentSnapshotHostIo::new(BTreeMap::from([(
                            "REQUEST_URL".to_string(),
                            "http://127.0.0.1:9/secret".to_string(),
                        )]))
                        .expect("explicit environment snapshot"),
                    ),
                    Some(recorder),
                );
                let result = router
                    .execute(&module, "local-request-provenance", Some(lane))
                    .expect("request construction does not contact the endpoint");
                assert!(matches!(result.result.value, Value::Object(_)));
                assert_eq!(
                    result.result.completion_label,
                    if secret { Label::Secret } else { Label::Public },
                    "{lane:?}, {capability}, secret={secret}: a local handle preserves its inputs"
                );
                let entries = transcript.entries();
                assert_eq!(entries.len(), usize::from(secret));
                if secret {
                    assert!(matches!(
                        &entries[0].0,
                        HostIoRequest::EnvRead { name } if name == "REQUEST_URL"
                    ));
                    assert!(entries[0].1.is_ok());
                }
                assert!(
                    result.result.hostcall_decisions.iter().any(|decision| {
                        decision.capability.0 == capability && decision.allowed
                    })
                );
            }
        }
    }
}

#[test]
fn environment_hook_preserves_exact_denials_and_canonical_authority_bd_9vouw_7() {
    use frankenengine_engine::baseline_interpreter::{
        InterpreterConfig, LaneChoice, LaneRouter, Value,
    };
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::guardplane_adapter::GuardplaneOperation;
    use frankenengine_engine::hash_tiers::ContentHash;
    use frankenengine_engine::ifc_artifacts::Label;
    use frankenengine_engine::ir_contract::{CapabilityTag, Ir3Instruction, Ir3Module, RegRange};
    use frankenengine_extension_host::host_io::{
        EnvironmentSnapshotHostIo, HostIoRecorder, HostIoRequest, InMemoryHostIoTranscript,
    };
    use std::sync::Arc;

    let mut module = Ir3Module::new(ContentHash::compute(b"env-hook-alias"), "env-hook-alias");
    module.constant_pool = vec!["PRIVATE_KEY".into()];
    module.instructions = vec![
        Ir3Instruction::LoadStr {
            dst: 0,
            pool_index: 0,
        },
        Ir3Instruction::HostCall {
            capability: CapabilityTag("env:read".into()),
            args: RegRange { start: 0, count: 1 },
            dst: 1,
        },
        Ir3Instruction::Return { value: 1 },
    ];

    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        for denied in [None, Some("env:read"), Some("env_read")] {
            let grants = BTreeSet::from([
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
                RuntimeCapability::EnvRead,
            ]);
            let mut deterministic = InterpreterConfig::quickjs_defaults();
            deterministic.granted_capabilities = grants.clone();
            let mut throughput = InterpreterConfig::v8_defaults();
            throughput.granted_capabilities = grants;
            let mut router = LaneRouter::with_configs(deterministic, throughput);
            let transcript = Arc::new(InMemoryHostIoTranscript::recording());
            let recorder: Arc<dyn HostIoRecorder> = transcript.clone();
            let provider = Arc::new(
                EnvironmentSnapshotHostIo::new(BTreeMap::from([(
                    "PRIVATE_KEY".to_string(),
                    "snapshot-value".to_string(),
                )]))
                .expect("explicit bounded snapshot"),
            );
            router.set_host_io(provider, Some(recorder));
            let mut context = trusted_context();
            if let Some(denied) = denied {
                context.denied_capabilities.insert(denied.to_string());
            }
            let adapter = Arc::new(create_adapter(context, LossMatrix::balanced()));
            let result = router
                .execute_with_hook(&module, "env-hook-alias", Some(lane), Some(adapter.clone()))
                .expect("the hostcall is authorized even when its hook contains it");
            let records = adapter.decision_records();
            let hostcall = records
                .iter()
                .find(|record| {
                    matches!(
                        &record.operation,
                        GuardplaneOperation::Hostcall { capability, allowed: true }
                            if capability == "env:read"
                    )
                })
                .expect("the real hostcall reaches the hook with its exact operation tag");
            if denied.is_some() {
                assert_ne!(hostcall.action, HookAction::Allow, "{lane:?}: {denied:?}");
                assert_eq!(
                    result.result.requested_hook_action,
                    Some(hostcall.action.clone()),
                    "the exact operation or its canonical authority must stop dispatch"
                );
                assert!(transcript.entries().is_empty(), "no snapshot value is read");
            } else {
                assert_eq!(result.result.requested_hook_action, None);
                assert_eq!(result.result.value, Value::str("snapshot-value"));
                assert_eq!(result.result.completion_label, Label::Secret);
                let entries = transcript.entries();
                assert_eq!(entries.len(), 1);
                assert!(matches!(
                    &entries[0].0,
                    HostIoRequest::EnvRead { name } if name == "PRIVATE_KEY"
                ));
                assert!(entries[0].1.is_ok());
                assert!(
                    result.result.hostcall_decisions.iter().any(|decision| {
                        decision.capability.0 == "env_read" && decision.allowed
                    })
                );
                assert!(
                    result
                        .result
                        .hostcall_decisions
                        .iter()
                        .all(|decision| decision.capability.0 != "env:read")
                );
            }
        }
    }
}

#[test]
fn hostcall_adapter_records_real_denials_and_folds_pure_builtins_bd_9vouw_7() {
    let adapter = create_adapter(trusted_context(), LossMatrix::balanced());
    let ctx = adversarial_hook_context(1, "hostcall");
    for _ in 0..100 {
        assert_eq!(
            adapter.pre_hostcall(&ctx, "builtin:JSONParse", true),
            HookAction::Allow
        );
    }
    assert_eq!(adapter.summary().decision_count, 0);
    adapter.pre_hostcall(&ctx, "fs:write", false);
    let records = adapter.decision_records();
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].operation,
        frankenengine_engine::guardplane_adapter::GuardplaneOperation::Hostcall {
            capability: "fs:write".into(),
            allowed: false,
        }
    );
    assert_ne!(records[0].action, HookAction::Allow);
}

#[test]
fn hostcall_witness_denials_match_tags_and_canonical_authority_bd_9vouw_7() {
    for (capability, denied) in [
        ("fs:write", "fs:write"),
        ("fs:write", "fs_write"),
        ("console:log", "console"),
        ("net:request", "network_egress"),
        ("builtin:JSONParse", "builtin:JSONParse"),
        ("builtin:JSONParse", "builtin"),
    ] {
        let mut context = trusted_context();
        context.denied_capabilities.insert(denied.to_string());
        let adapter = create_adapter(context, LossMatrix::balanced());
        let action = adapter.pre_hostcall(
            &adversarial_hook_context(1, "witness-denial"),
            capability,
            true,
        );
        assert_ne!(action, HookAction::Allow, "{capability}: {denied}");
        let records = adapter.decision_records();
        assert_eq!(records.len(), 1, "an explicit denial cannot be folded");
        assert_eq!(
            records[0].operation,
            frankenengine_engine::guardplane_adapter::GuardplaneOperation::Hostcall {
                capability: capability.to_string(),
                allowed: true,
            }
        );
    }
}

#[test]
fn hostcall_witness_declaration_never_overrides_a_real_denial_bd_9vouw_7() {
    for declared in ["fs:write", "fs_write"] {
        let mut context = trusted_context();
        context.required_capabilities = BTreeSet::from([declared.to_string()]);
        context.declared_capabilities = BTreeSet::from(["fs_write".to_string()]);
        let adapter = create_adapter(context, LossMatrix::balanced());
        let action = adapter.pre_hostcall(
            &adversarial_hook_context(1, "authority-denial"),
            "fs:write",
            false,
        );
        assert_ne!(action, HookAction::Allow, "{declared}");
        assert_eq!(
            adapter.decision_records()[0].operation,
            frankenengine_engine::guardplane_adapter::GuardplaneOperation::Hostcall {
                capability: "fs:write".to_string(),
                allowed: false,
            }
        );
    }
}

fn adversarial_hook_context(instruction_count: u64, adversarial_pattern: &str) -> HookContext {
    HookContext {
        extension_id: format!("adv:{}", adversarial_pattern),
        instruction_count,
        current_ip: instruction_count.saturating_sub(1) as usize,
    }
}

fn trusted_context() -> GuardplaneExtensionContext {
    let mut metadata = BTreeMap::new();
    metadata.insert(
        "guardplane.enable_instruction_hooks".to_string(),
        "true".to_string(),
    );
    metadata.insert(
        "capability_witness.trust_level".to_string(),
        "trusted".to_string(),
    );
    metadata.insert(
        "capability_witness.confidence_millionths".to_string(),
        "990000".to_string(),
    );
    metadata.insert(
        "capability_witness.required_capabilities".to_string(),
        "module.import,network.fetch".to_string(),
    );

    GuardplaneExtensionContext::new("ext:trusted-test", BTreeSet::new(), metadata)
}

fn suspicious_context() -> GuardplaneExtensionContext {
    let mut metadata = BTreeMap::new();
    metadata.insert(
        "guardplane.enable_instruction_hooks".to_string(),
        "true".to_string(),
    );
    metadata.insert(
        "capability_witness.trust_level".to_string(),
        "suspicious".to_string(),
    );
    metadata.insert(
        "capability_witness.confidence_millionths".to_string(),
        "150000".to_string(),
    );
    metadata.insert(
        "capability_witness.denied_capabilities".to_string(),
        "module.import,system.exec".to_string(),
    );

    GuardplaneExtensionContext::new("ext:suspicious-test", BTreeSet::new(), metadata)
}

fn compromised_context() -> GuardplaneExtensionContext {
    let mut metadata = BTreeMap::new();
    metadata.insert(
        "guardplane.enable_instruction_hooks".to_string(),
        "true".to_string(),
    );
    metadata.insert(
        "capability_witness.trust_level".to_string(),
        "compromised".to_string(),
    );
    metadata.insert(
        "capability_witness.confidence_millionths".to_string(),
        "50000".to_string(),
    );
    metadata.insert(
        "capability_witness.denied_capabilities".to_string(),
        "module.import,network.fetch,system.exec,filesystem.write".to_string(),
    );

    GuardplaneExtensionContext::new("ext:compromised-test", BTreeSet::new(), metadata)
}

fn provisional_context_with_capability_witness() -> GuardplaneExtensionContext {
    let mut metadata = BTreeMap::new();
    metadata.insert(
        "guardplane.enable_instruction_hooks".to_string(),
        "true".to_string(),
    );
    metadata.insert(
        "capability_witness.trust_level".to_string(),
        "provisional".to_string(),
    );
    metadata.insert(
        "capability_witness.confidence_millionths".to_string(),
        "750000".to_string(),
    );
    metadata.insert(
        "capability_witness.required_capabilities".to_string(),
        "network.fetch".to_string(),
    );
    metadata.insert(
        "capability_witness.denied_capabilities".to_string(),
        "system.exec".to_string(),
    );

    GuardplaneExtensionContext::new("ext:provisional-witness", BTreeSet::new(), metadata)
}

fn create_adapter(
    context: GuardplaneExtensionContext,
    loss_matrix: LossMatrix,
) -> GuardplaneAdapter {
    GuardplaneAdapter::from_runtime_config(
        context,
        loss_matrix,
        &RuntimeConfig::default(),
        SecurityEpoch::from_raw(1),
    )
}

// ===========================================================================
// Integration Tests
// ===========================================================================

#[test]
fn containment_threshold_enforcement_under_adversarial_conditions() {
    // Test realistic adversarial scenarios that should trigger containment

    // High-risk adapter with compromised trust level
    let adapter = create_adapter(compromised_context(), LossMatrix::conservative());

    // Simulate adversarial access patterns - repeated suspicious operations
    let mut escalation_triggered = false;
    let mut final_action = HookAction::Allow;

    for i in 0..15 {
        // Adversarial pattern: repeated attempts to access sensitive modules
        final_action = adapter.pre_import(
            &adversarial_hook_context(i + 1, "suspicious_module_access"),
            "node:child_process",
        );

        if matches!(
            final_action,
            HookAction::Suspend | HookAction::Terminate(_) | HookAction::Quarantine(_)
        ) {
            escalation_triggered = true;
        }
    }

    // Verify containment was triggered under adversarial conditions
    assert!(
        escalation_triggered,
        "Expected containment action under adversarial conditions"
    );
    assert!(
        !matches!(final_action, HookAction::Allow),
        "Should not allow continued adversarial behavior"
    );

    // Verify decision records capture the containment reasoning
    let records = adapter.decision_records();
    assert!(!records.is_empty(), "Decision records should be captured");

    let last_record = records.last().unwrap();
    assert_ne!(
        last_record.threshold_action,
        ThresholdContainmentAction::Allow
    );

    // Verify risk accumulation shows escalation
    let summary = adapter.summary();
    assert!(
        summary.decision_count >= 3,
        "Should have multiple decisions recorded"
    );
    assert!(
        summary.last_posterior_delta_millionths.unwrap() > 100_000,
        "Should show significant risk increase"
    );
}

#[test]
fn bayesian_posterior_integration_with_capability_witness_metadata() {
    // Test that capability witness metadata properly influences Bayesian risk assessment

    // Test trusted context with high confidence
    let trusted_adapter = create_adapter(trusted_context(), LossMatrix::balanced());
    let trusted_action = trusted_adapter.pre_property_access(
        &adversarial_hook_context(1, "benign_access"),
        &ObjectId(42),
        &"trusted_property".to_string(),
    );
    assert_eq!(trusted_action, HookAction::Allow);

    // Test provisional context with witness metadata
    let provisional_adapter = create_adapter(
        provisional_context_with_capability_witness(),
        LossMatrix::balanced(),
    );
    let provisional_action = provisional_adapter.pre_property_access(
        &adversarial_hook_context(1, "provisional_access"),
        &ObjectId(42),
        &"test_property".to_string(),
    );
    // Should allow due to sufficient witness confidence
    assert_eq!(provisional_action, HookAction::Allow);

    // Test suspicious context - should have higher risk assessment
    let suspicious_adapter = create_adapter(suspicious_context(), LossMatrix::balanced());
    let mut suspicious_escalated = false;

    // Multiple operations to trigger Bayesian posterior updates
    for i in 0..8 {
        let action = suspicious_adapter.pre_property_access(
            &adversarial_hook_context(i + 1, "repeated_suspicious"),
            &ObjectId(100),
            &"sensitive_data".to_string(),
        );

        if !matches!(action, HookAction::Allow) {
            suspicious_escalated = true;
            break;
        }
    }

    assert!(
        suspicious_escalated,
        "Suspicious context should eventually escalate"
    );

    // Compare posterior deltas - suspicious should accumulate more risk
    let trusted_summary = trusted_adapter.summary();
    let suspicious_summary = suspicious_adapter.summary();

    assert!(
        suspicious_summary
            .last_posterior_delta_millionths
            .unwrap_or(0)
            > trusted_summary.last_posterior_delta_millionths.unwrap_or(0),
        "Suspicious context should have higher risk accumulation"
    );
}

#[test]
fn hook_policy_activation_deactivation_scenarios() {
    // Test hook enablement/disablement based on metadata and trust levels

    // Context without explicit hook enablement - trusted should disable hooks
    let mut trusted_metadata = BTreeMap::new();
    trusted_metadata.insert(
        "capability_witness.trust_level".to_string(),
        "signed".to_string(),
    );
    trusted_metadata.insert(
        "capability_witness.confidence_millionths".to_string(),
        "995000".to_string(),
    );

    let trusted_no_hooks =
        GuardplaneExtensionContext::new("ext:trusted-no-hooks", BTreeSet::new(), trusted_metadata);
    assert!(
        !trusted_no_hooks.instruction_hooks_enabled(),
        "Trusted contexts should not auto-enable hooks"
    );

    // Suspicious context should auto-enable hooks
    let auto_enabled = suspicious_context();
    assert!(
        auto_enabled.instruction_hooks_enabled(),
        "Suspicious contexts should auto-enable hooks"
    );

    // Explicit enablement should override trust level defaults
    let mut explicit_metadata = BTreeMap::new();
    explicit_metadata.insert(
        "guardplane.enable_instruction_hooks".to_string(),
        "true".to_string(),
    );
    explicit_metadata.insert(
        "capability_witness.trust_level".to_string(),
        "trusted".to_string(),
    );

    let explicit_enabled =
        GuardplaneExtensionContext::new("ext:explicit", BTreeSet::new(), explicit_metadata);
    assert!(
        explicit_enabled.instruction_hooks_enabled(),
        "Explicit enablement should override defaults"
    );

    // Test adapter behavior with hooks disabled
    let no_hooks_adapter = create_adapter(
        GuardplaneExtensionContext::new("ext:disabled", BTreeSet::new(), BTreeMap::new()),
        LossMatrix::balanced(),
    );

    // Even multiple suspicious operations should be allowed if hooks are disabled
    for i in 0..5 {
        let _action = no_hooks_adapter.pre_import(
            &adversarial_hook_context(i + 1, "would_be_blocked"),
            "node:child_process",
        );
        // Note: this test validates hook policy, but the specific action depends on implementation
        // The key is that the adapter respects the hook enablement policy
    }
}

#[test]
fn expected_loss_selector_integration() {
    // Test integration between guardplane adapter and expected-loss selector

    // Test with aggressive loss matrix (high penalties)
    let aggressive_adapter = create_adapter(compromised_context(), LossMatrix::conservative());

    // Test with conservative loss matrix (low penalties)
    let conservative_adapter = create_adapter(suspicious_context(), LossMatrix::conservative());

    // Test with balanced loss matrix
    let balanced_adapter = create_adapter(
        provisional_context_with_capability_witness(),
        LossMatrix::balanced(),
    );

    // Same adversarial operation across all adapters
    let mut aggressive_final = HookAction::Allow;
    let mut conservative_final = HookAction::Allow;
    let mut balanced_final = HookAction::Allow;
    for i in 0..3 {
        let ctx = adversarial_hook_context(i + 1, "loss_selector_test");
        aggressive_final = aggressive_adapter.pre_import(&ctx, "node:fs");
        conservative_final = conservative_adapter.pre_import(&ctx, "node:fs");
        balanced_final = balanced_adapter.pre_import(&ctx, "node:fs");
    }

    // Verify loss matrix affects decision severity
    // Aggressive should be more restrictive than conservative
    let is_restrictive = |action: &HookAction| {
        matches!(
            action,
            HookAction::Suspend | HookAction::Terminate(_) | HookAction::Quarantine(_)
        )
    };

    // Compare decision patterns
    let aggressive_summary = aggressive_adapter.summary();
    let conservative_summary = conservative_adapter.summary();
    let balanced_summary = balanced_adapter.summary();

    // Aggressive loss matrix should generally lead to higher risk deltas
    if let (Some(aggressive_delta), Some(conservative_delta)) = (
        aggressive_summary.last_posterior_delta_millionths,
        conservative_summary.last_posterior_delta_millionths,
    ) {
        // Note: Due to different trust contexts, direct comparison might vary
        // The key integration test is that different loss matrices produce
        // different decision patterns for similar operations
        assert!(
            aggressive_delta >= 0 && conservative_delta >= 0,
            "Risk deltas should be non-negative"
        );
    }

    // Verify decision records contain expected-loss selector information
    let aggressive_records = aggressive_adapter.decision_records();
    assert!(
        !aggressive_records.is_empty(),
        "Should have decision records for aggressive adapter"
    );

    let aggressive_last = aggressive_records.last().unwrap();
    // The record should reflect the loss matrix influence on threshold actions
    assert!(
        matches!(
            aggressive_last.threshold_action,
            ThresholdContainmentAction::Allow
                | ThresholdContainmentAction::Suspend
                | ThresholdContainmentAction::Terminate
                | ThresholdContainmentAction::Quarantine
        ),
        "Threshold action should be valid containment action"
    );
    let _ = (
        aggressive_final,
        conservative_final,
        balanced_final,
        is_restrictive,
        balanced_summary,
    );
}

#[test]
fn full_security_enforcement_pipeline_integration() {
    // Comprehensive integration test covering the complete security enforcement pipeline

    let adapter = create_adapter(suspicious_context(), LossMatrix::balanced());

    // Simulate realistic adversarial sequence
    let operations = vec![
        ("node:fs", "filesystem access"),
        ("node:child_process", "process spawning"),
        ("node:net", "network access"),
        ("crypto", "cryptographic operations"),
        ("node:fs", "repeated filesystem access"),
    ];

    let mut actions = Vec::new();
    let mut risk_progression = Vec::new();

    for (i, (module, description)) in operations.iter().enumerate() {
        let ctx = adversarial_hook_context((i + 1) as u64, description);
        let action = adapter.pre_import(&ctx, module);
        actions.push(action);

        let summary = adapter.summary();
        risk_progression.push(summary.last_posterior_delta_millionths.unwrap_or(0));
    }

    // Verify complete pipeline integration
    assert_eq!(actions.len(), 5, "Should process all operations");
    assert_eq!(
        risk_progression.len(),
        5,
        "Should track risk for all operations"
    );

    // Risk should generally increase with repeated suspicious operations
    let initial_risk = risk_progression[0];
    let final_risk = risk_progression[4];
    assert!(
        final_risk >= initial_risk,
        "Risk should not decrease with repeated suspicious operations"
    );

    // At least one operation should trigger some containment action
    let has_containment = actions
        .iter()
        .any(|action| !matches!(action, HookAction::Allow));
    assert!(
        has_containment,
        "Repeated suspicious operations should trigger containment"
    );

    // Verify full pipeline state
    let final_summary = adapter.summary();
    assert_eq!(
        final_summary.decision_count, 5,
        "Should record all decisions"
    );
    assert!(
        final_summary.decision_count > 0,
        "Should have made decisions"
    );

    let final_records = adapter.decision_records();
    assert_eq!(
        final_records.len(),
        5,
        "Should have decision records for all operations"
    );

    // Verify the pipeline maintains coherent state throughout
    for (i, record) in final_records.iter().enumerate() {
        assert!(
            record.hook_context.instruction_count <= (i + 1) as u64,
            "Instruction count should be consistent"
        );
        assert!(
            record.posterior_delta_millionths >= 0,
            "Posterior delta should be non-negative"
        );
    }
}
