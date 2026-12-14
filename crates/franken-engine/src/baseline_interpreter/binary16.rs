//! IEEE 754 binary16 storage for JavaScript Numbers.
//!
//! Round directly from binary64. A binary32 intermediate can turn either
//! neighbor of a binary16 midpoint into the midpoint itself, losing a bit
//! that decides which of the two representable values is nearest.

/// Return the storage bits before choosing a byte order.
#[inline]
pub(super) fn encode(number: f64) -> u16 {
    let bits = number.to_bits();
    let sign = ((bits >> 48) as u16) & 0x8000;
    let exponent = (bits >> 52) & 0x7ff;
    let fraction = bits & ((1u64 << 52) - 1);

    // Every value at least 2^16 overflows. Preserve the sign and the top
    // payload bits of NaNs and force a quiet NaN even for tiny payloads.
    if exponent >= 1023 + 16 {
        return if exponent == 0x7ff && fraction != 0 {
            sign | 0x7e00 | (fraction >> 42) as u16
        } else {
            sign | 0x7c00
        };
    }
    // The nearest representable value below half a subnormal is zero.
    if exponent < 1023 - 25 {
        return sign;
    }
    let (value, shift) = if exponent < 1023 - 14 {
        // Subnormals are multiples of 2^-24. Restore the hidden bit and
        // discard up to eleven additional significand bits.
        ((1u64 << 52) | fraction, 42 + (1023 - 14 - exponent))
    } else {
        // Rebias the exponent and keep ten fraction bits. A rounding carry
        // can promote a subnormal, cross a power of two, or overflow.
        (((exponent - (1023 - 15)) << 52) | fraction, 42)
    };
    let halfway = 1u64 << (shift - 1);
    let retained_low_bit = (value >> shift) & 1;
    sign | (((value + (halfway - 1) + retained_low_bit) >> shift) as u16)
}

#[inline]
pub(super) fn decode(bits: u16) -> f64 {
    let exponent = (bits >> 10) & 31;
    let fraction = bits & 0x03ff;
    if exponent == 0 {
        // The scale and every product are exactly representable. Negating
        // after scaling keeps the sign of a negative zero.
        let magnitude = f64::from(fraction) * (1.0 / 16_777_216.0);
        return if bits & 0x8000 == 0 {
            magnitude
        } else {
            -magnitude
        };
    }
    let sign = u64::from(bits & 0x8000) << 48;
    let exp = if exponent == 31 {
        0x7ff
    } else {
        exponent + (1023 - 15)
    };
    f64::from_bits(sign | (u64::from(exp) << 52) | (u64::from(fraction) << 42))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Independent arithmetic definition for the finite nonnegative codes.
    fn finite(bits: u16) -> f64 {
        let exponent = i32::from(bits / 1024);
        let mantissa = f64::from(bits % 1024);
        let significand = if exponent == 0 {
            mantissa
        } else {
            1024.0 + mantissa
        };
        significand * 2f64.powi(exponent.max(1) - 25)
    }

    #[test]
    fn every_storage_pattern_has_the_correct_number_and_round_trip() {
        for bits in 0..=u16::MAX {
            let code = bits & 0x7fff;
            let number = decode(bits);
            assert_eq!(number.is_sign_negative(), bits >= 0x8000);
            if code > 0x7c00 {
                assert!(number.is_nan());
                assert_eq!(encode(number), bits | 0x0200);
            } else {
                let magnitude = if code == 0x7c00 {
                    f64::INFINITY
                } else {
                    finite(code)
                };
                let expected = if bits >= 0x8000 {
                    -magnitude
                } else {
                    magnitude
                };
                assert_eq!(number.to_bits(), expected.to_bits(), "{bits:#06x}");
                assert_eq!(encode(number), bits);
            }
        }
        assert_eq!(encode(f64::from_bits(0x7ff0_0000_0000_0001)), 0x7e00);
        assert_eq!(encode(f64::from_bits(1)), 0);
        assert_eq!(encode(-f64::MAX), 0xfc00);
    }

    #[test]
    fn every_midpoint_and_both_immediate_neighbors_round_once() {
        // At the last boundary use the virtual next value 65536. The even
        // significand wins the tie at 65520 and overflows to infinity.
        for low in 0..0x7c00u16 {
            let high = low + 1;
            let midpoint = (finite(low) + finite(high)) * 0.5;
            let even = if low % 2 == 0 { low } else { high };
            for (value, expected) in [
                (midpoint.next_down(), low),
                (midpoint, even),
                (midpoint.next_up(), high),
            ] {
                assert_eq!(encode(value), expected, "{value:?} next to {low:#06x}");
                assert_eq!(
                    encode(-value),
                    0x8000 | expected,
                    "{value:?} next to {low:#06x}"
                );
            }
        }
    }
}
