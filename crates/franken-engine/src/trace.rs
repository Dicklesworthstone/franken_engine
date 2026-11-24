#![forbid(unsafe_code)]

//! Trace-analysis and replay-invariance algorithms.
//!
//! Houses Track HH's Mazurkiewicz trace-equivalence checker built on top of
//! [`crate::trace_independence::TraceIndependenceRelation`] and
//! [`crate::deterministic_replay`].

pub mod mazurkiewicz_equivalence_checker;

pub use mazurkiewicz_equivalence_checker::{
    DependentOrderConflict, EquivalenceRefusalReason, EquivalenceVerdict, FoataNormalForm,
    HappensBeforeEdge, HappensBeforeGraph, MazurkiewiczEquivalenceChecker,
    MazurkiewiczEquivalenceError, ReplayEquivalenceRefusal, ReplayEquivalenceReport,
    TraceComparisonGranularity, TraceEquivalenceAuditEvent, TraceEquivalenceReport, TraceSide,
    ViolatedHappensBefore,
};
