//! Monotonic security-epoch model and validity-window checks.
//!
//! All production security-epoch types live in the single canonical
//! implementation at `frankenengine_core::security_epoch` and are re-exported
//! verbatim here so `frankenengine-core` and `frankenengine-engine` share
//! identical nominal `SecurityEpoch`, `EpochTracker`, `EpochMetadata`,
//! `TransitionReason`, `TransitionRecord`, `EpochValidationError`, and
//! `MonotonicityViolation` types (`bd-rc-2026-11-11-epic-g2vrp.12`).

pub use frankenengine_core::security_epoch::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_security_epoch_shares_exact_nominal_types_with_core() {
        let epoch: frankenengine_core::security_epoch::SecurityEpoch = SecurityEpoch::from_raw(7);
        assert_eq!(epoch.as_u64(), 7);
        assert_eq!(epoch.next(), SecurityEpoch::from_raw(8));
        assert_eq!(format!("{epoch:?}"), "SecurityEpoch(7)");
        assert_eq!(epoch.to_string(), "epoch:7");

        let mut tracker: frankenengine_core::security_epoch::EpochTracker =
            EpochTracker::from_persisted(epoch);
        let next = tracker
            .advance(TransitionReason::PolicyKeyRotation, "trace-rc-d1")
            .expect("monotonic epoch advance succeeds");
        assert_eq!(next, SecurityEpoch::from_raw(8));

        let metadata: frankenengine_core::security_epoch::EpochMetadata = EpochMetadata::windowed(
            next,
            SecurityEpoch::from_raw(5),
            SecurityEpoch::from_raw(10),
        );
        tracker
            .validate_artifact(&metadata)
            .expect("epoch within validity window validates");
    }
}
