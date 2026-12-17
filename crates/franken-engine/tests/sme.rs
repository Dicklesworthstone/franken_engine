#![allow(clippy::needless_borrows_for_generic_args)]

// Exercise the real coordinator on the default build too. Its only engine
// dependencies outside the governance feature are the public hash and epoch
// types. With governance enabled, exercise the exported API directly.
#[cfg(not(feature = "governance-surfaces"))]
use frankenengine_engine::{hash_tiers, security_epoch};
#[cfg(feature = "governance-surfaces")]
use frankenengine_engine::{secure_multi_execution_kernel, sme};

#[cfg(not(feature = "governance-surfaces"))]
#[path = "../src/secure_multi_execution_kernel.rs"]
pub mod secure_multi_execution_kernel;
#[cfg(not(feature = "governance-surfaces"))]
#[path = "../src/sme/mod.rs"]
pub mod sme;

#[path = "sme/lockstep_execution_test.rs"]
mod lockstep_execution_test;
