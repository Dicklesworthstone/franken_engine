#![forbid(unsafe_code)]

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../franken-engine/tests/execution_cell_integration.rs"
));
