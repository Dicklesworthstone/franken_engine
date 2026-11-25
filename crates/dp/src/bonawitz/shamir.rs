#![forbid(unsafe_code)]

//! Constant-time Shamir Secret Sharing over GF(256) with polynomial consistency
//! verification for Bonawitz et al. (2017) threshold dropout recovery.
//!
//! Uses the AES irreducible polynomial `x^8 + x^4 + x^3 + x + 1` (`0x11b`).
//! All field multiplications and inversions execute without data-dependent
//! branches or lookup tables.

use crate::{Result, SecureAggregationError};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

/// A single Shamir secret share `(x, y)` evaluated over GF(256) byte-by-byte.
///
/// Evaluation coordinate `x` is strictly non-zero (`1..=255`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShamirShare {
    /// Non-zero evaluation point in GF(256) (`1..=255`).
    pub x: u8,
    /// Bytewise evaluations `f_j(x)` for each byte `j` of the shared secret.
    pub y: Vec<u8>,
}

/// Constant-time multiplication in GF(256) modulo `x^8 + x^4 + x^3 + x + 1`.
#[inline]
pub(crate) fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    for _ in 0..8 {
        let bit_mask = 0u8.wrapping_sub(b & 1);
        acc ^= a & bit_mask;
        let carry_mask = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1b & carry_mask);
        b >>= 1;
    }
    acc
}

/// Constant-time multiplicative inverse in GF(256) via `a^254`.
///
/// Returns `0` for `a == 0`; for every non-zero `a`, `gf_mul(a, gf_inv(a)) == 1`.
#[inline]
pub(crate) fn gf_inv(a: u8) -> u8 {
    let a2 = gf_mul(a, a);
    let a4 = gf_mul(a2, a2);
    let a8 = gf_mul(a4, a4);
    let a16 = gf_mul(a8, a8);
    let a32 = gf_mul(a16, a16);
    let a64 = gf_mul(a32, a32);
    let a128 = gf_mul(a64, a64);
    // 2 + 4 + 8 + 16 + 32 + 64 + 128 = 254.
    let mut acc = gf_mul(a2, a4);
    acc = gf_mul(acc, a8);
    acc = gf_mul(acc, a16);
    acc = gf_mul(acc, a32);
    acc = gf_mul(acc, a64);
    gf_mul(acc, a128)
}

/// Split `secret` into `count` shares with reconstruction threshold `threshold`
/// over GF(256).
///
/// Any `threshold` distinct shares reconstruct `secret` exactly; any
/// `threshold - 1` shares are information-theoretically uniform and reveal
/// zero bits of `secret`.
pub fn split_secret<R: RngCore + CryptoRng>(
    secret: &[u8],
    threshold: usize,
    count: usize,
    rng: &mut R,
) -> Result<Vec<ShamirShare>> {
    if secret.is_empty() {
        return Err(SecureAggregationError::ProtocolViolation(
            "Shamir secret must not be empty".into(),
        ));
    }
    if threshold < 2 {
        return Err(SecureAggregationError::ProtocolViolation(
            "Shamir threshold must be at least 2".into(),
        ));
    }
    if count < threshold {
        return Err(SecureAggregationError::InsufficientParticipants);
    }
    if count > 255 {
        return Err(SecureAggregationError::TooManyParticipants);
    }

    let degree = threshold - 1;
    let mut random_coeffs = Zeroizing::new(vec![0u8; secret.len() * degree]);
    rng.fill_bytes(&mut random_coeffs);

    let mut shares: Vec<ShamirShare> = (1..=count)
        .map(|idx| ShamirShare {
            x: idx as u8,
            y: vec![0u8; secret.len()],
        })
        .collect();

    for (byte_idx, &secret_byte) in secret.iter().enumerate() {
        let coeffs = &random_coeffs[byte_idx * degree..(byte_idx + 1) * degree];
        for share in &mut shares {
            let x = share.x;
            // Horner evaluation: f(x) = secret_byte + c_0*x + ... + c_{d-1}*x^d
            let mut acc = 0u8;
            for &coeff in coeffs.iter().rev() {
                acc = gf_mul(acc, x) ^ coeff;
            }
            share.y[byte_idx] = gf_mul(acc, x) ^ secret_byte;
        }
    }

    Ok(shares)
}

/// Evaluate the unique degree `< basis.len()` polynomial passing through `basis`
/// at target coordinate `eval_x` (where `eval_x == 0` recovers the secret).
fn lagrange_eval(basis: &[&ShamirShare], eval_x: u8, secret_len: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(vec![0u8; secret_len]);
    for (i, share_i) in basis.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, share_j) in basis.iter().enumerate() {
            if i == j {
                continue;
            }
            num = gf_mul(num, eval_x ^ share_j.x);
            den = gf_mul(den, share_i.x ^ share_j.x);
        }
        let weight = gf_mul(num, gf_inv(den));
        for (slot, &y_byte) in out.iter_mut().zip(share_i.y.iter()) {
            *slot ^= gf_mul(y_byte, weight);
        }
    }
    out
}

/// Reconstruct a secret from at least `threshold` distinct Shamir shares over
/// GF(256).
///
/// Fails closed if fewer than `threshold` shares are supplied, if any `x == 0`,
/// if duplicate `x` coordinates or mismatched byte lengths appear, or if any
/// extra share beyond `threshold` does not lie on the reconstructed
/// degree-`(threshold - 1)` polynomial.
pub fn reconstruct_secret(shares: &[ShamirShare], threshold: usize) -> Result<Zeroizing<Vec<u8>>> {
    if threshold < 2 {
        return Err(SecureAggregationError::ProtocolViolation(
            "Shamir threshold must be at least 2".into(),
        ));
    }
    if shares.len() < threshold {
        return Err(SecureAggregationError::InsufficientContributions);
    }

    let secret_len = shares[0].y.len();
    if secret_len == 0 {
        return Err(SecureAggregationError::InvalidShare);
    }

    let mut seen_x = BTreeSet::new();
    let mut ordered: Vec<&ShamirShare> = Vec::with_capacity(shares.len());
    for share in shares {
        if share.x == 0 || share.y.len() != secret_len || !seen_x.insert(share.x) {
            return Err(SecureAggregationError::InvalidShare);
        }
        ordered.push(share);
    }
    ordered.sort_by_key(|share| share.x);

    let basis = &ordered[..threshold];
    let recovered = lagrange_eval(basis, 0, secret_len);

    // Consistency check: every extra share beyond `threshold` must lie on the
    // exact degree-(threshold - 1) polynomial interpolated from `basis`.
    for extra in &ordered[threshold..] {
        let expected = lagrange_eval(basis, extra.x, secret_len);
        let mut diff = 0u8;
        for (&a, &b) in expected.iter().zip(extra.y.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(SecureAggregationError::InvalidShare);
        }
    }

    Ok(recovered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn gf256_inverse_holds_for_all_255_nonzero_elements() {
        assert_eq!(gf_inv(0), 0);
        for a in 1u8..=255 {
            let inv = gf_inv(a);
            assert_eq!(gf_mul(a, inv), 1, "failed inverse for {a}");
            assert_eq!(gf_mul(inv, a), 1, "failed commutative inverse for {a}");
        }
    }

    #[test]
    fn shamir_reconstructs_exact_secret_from_any_threshold_subset() {
        let mut rng = StdRng::seed_from_u64(0x5A17_0001);
        let secret = [0x42u8; 32];
        let shares = split_secret(&secret, 3, 5, &mut rng).unwrap();
        assert_eq!(shares.len(), 5);

        // Every 3-element subset must recover the exact secret.
        for i in 0..5 {
            for j in (i + 1)..5 {
                for k in (j + 1)..5 {
                    let subset = vec![shares[i].clone(), shares[j].clone(), shares[k].clone()];
                    let recovered = reconstruct_secret(&subset, 3).unwrap();
                    assert_eq!(recovered.as_slice(), &secret);
                }
            }
        }
        // Full 5-share set also passes polynomial consistency check.
        assert_eq!(reconstruct_secret(&shares, 3).unwrap().as_slice(), &secret);
    }

    #[test]
    fn shamir_rejects_below_threshold_duplicates_zero_x_and_corrupted_extra_share() {
        let mut rng = StdRng::seed_from_u64(0x5A17_0002);
        let secret = b"bonawitz-secret-key-material-32b";
        let shares = split_secret(secret, 3, 5, &mut rng).unwrap();

        assert_eq!(
            reconstruct_secret(&shares[..2], 3).unwrap_err(),
            SecureAggregationError::InsufficientContributions
        );

        let dup = vec![shares[0].clone(), shares[0].clone(), shares[1].clone()];
        assert_eq!(
            reconstruct_secret(&dup, 3).unwrap_err(),
            SecureAggregationError::InvalidShare
        );

        let mut zero_x = shares[..3].to_vec();
        zero_x[0].x = 0;
        assert_eq!(
            reconstruct_secret(&zero_x, 3).unwrap_err(),
            SecureAggregationError::InvalidShare
        );

        let mut tampered = shares.clone();
        tampered[4].y[0] ^= 0x01;
        assert_eq!(
            reconstruct_secret(&tampered, 3).unwrap_err(),
            SecureAggregationError::InvalidShare
        );
    }
}
