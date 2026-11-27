#![forbid(unsafe_code)]

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../franken-engine/tests/frankenlab_release_gate_integration.rs"
));
