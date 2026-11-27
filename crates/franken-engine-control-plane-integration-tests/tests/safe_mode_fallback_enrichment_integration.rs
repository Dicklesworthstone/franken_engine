#![forbid(unsafe_code)]

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../franken-engine/tests/safe_mode_fallback_enrichment_integration.rs"
));
