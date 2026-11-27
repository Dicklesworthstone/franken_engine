#![forbid(unsafe_code)]

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../franken-engine/tests/cx_threading_enrichment_integration.rs"
));
