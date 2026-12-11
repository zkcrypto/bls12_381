// Scalar recoding for group multiplication.

/// Recodes the low 255 bits of a little-endian scalar into 161 little-endian
/// ternary digits.
///
/// An additional zero digit is appended so that the number of digits is divisible by 3.
///
/// The high bit is ignored, as in the existing group multiply implementations.
/// Returns `n / 3` without a division instruction.
///
/// `n / 3` would be compiled to a library call or a hardware divide on some
/// targets (for example `thumbv6m-none-eabi` and `wasm32`), whose running time
/// can depend on `n`. Here `n` is derived from a secret scalar, so the quotient
/// is computed as `n * ceil(2^65 / 3) >> 65` instead.
///
/// This is exact for every `u64`: `n * ceil(2^65 / 3) / 2^65 = n / 3 + n / (3 * 2^65)`,
/// the second term is below `1/6`, and the fractional part of `n / 3` is at most
/// `2/3`, so the floor is `floor(n / 3)`.
#[inline(always)]
fn div3(n: u64) -> u64 {
    ((u128::from(n) * 0xAAAA_AAAA_AAAA_AAAB) >> 65) as u64
}

pub(crate) fn to_radix_3(by: &[u8; 32]) -> [u8; 162] {
    let mut limbs = [0u32; 8];
    for i in 0..8 {
        limbs[i] = u32::from_le_bytes([by[4 * i], by[4 * i + 1], by[4 * i + 2], by[4 * i + 3]]);
    }
    limbs[7] &= 0x7fff_ffff;

    let mut digits = [0u8; 162];
    for digit in &mut digits[..161] {
        let mut remainder = 0u64;
        // Long division from the most significant limb to the least. The
        // dividend fits in 34 bits because the incoming remainder is < 3.
        for limb in limbs.iter_mut().rev() {
            let dividend = (remainder << 32) | u64::from(*limb);
            let quotient = div3(dividend);
            remainder = dividend - quotient * 3;
            *limb = quotient as u32;
        }
        *digit = remainder as u8;
    }
    digits
}

#[cfg(test)]
mod tests {
    use super::{div3, to_radix_3};
    use crate::Scalar;

    fn check_reconstruction(by: &[u8; 32]) -> [u8; 162] {
        let digits = to_radix_3(by);
        let mut reconstructed = [0u8; 32];
        for &digit in digits.iter().rev() {
            assert!(digit < 3);
            let mut carry = u16::from(digit);
            for byte in &mut reconstructed {
                let value = u16::from(*byte) * 3 + carry;
                *byte = value as u8;
                carry = value >> 8;
            }
            assert_eq!(carry, 0, "radix-3 reconstruction overflowed 256 bits");
        }
        let mut expected = *by;
        expected[31] &= 0x7f;
        assert_eq!(reconstructed, expected);
        digits
    }

    #[test]
    fn div3_matches_division() {
        // Every value the long division in `to_radix_3` can produce is below 3 * 2^32.
        let limit = 3u64 << 32;
        for n in edge_values(limit) {
            assert_eq!(div3(n), n / 3, "n = {}", n);
        }

        // The identity holds for the whole u64 range, so check its ends too.
        for n in (u64::MAX - 1024)..=u64::MAX {
            assert_eq!(div3(n), n / 3, "n = {}", n);
        }

        let mut state = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..100_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            assert_eq!(div3(state), state / 3, "n = {}", state);
            let small = state % limit;
            assert_eq!(div3(small), small / 3, "n = {}", small);
        }
    }

    /// Values near 0, near each multiple of 2^32 and near `limit`.
    fn edge_values(limit: u64) -> impl Iterator<Item = u64> {
        let near = |center: u64| center.saturating_sub(1024)..=center.saturating_add(1024);
        near(0)
            .chain(near(1 << 32))
            .chain(near(2 << 32))
            .chain(near(limit))
    }

    #[test]
    fn boundary_values() {
        check_reconstruction(&[0; 32]);
        check_reconstruction(&Scalar::one().to_bytes());
        check_reconstruction(&(-&Scalar::one()).to_bytes());
        check_reconstruction(&[0xff; 32]);

        let mut max_low_255 = [0xff; 32];
        max_low_255[31] = 0x7f;
        assert_eq!(to_radix_3(&max_low_255), to_radix_3(&[0xff; 32]));
        check_reconstruction(&max_low_255);

        let mut top_bit_only = [0; 32];
        top_bit_only[31] = 0x80;
        assert_eq!(to_radix_3(&top_bit_only), [0; 162]);
        check_reconstruction(&top_bit_only);
    }

    #[test]
    fn powers_of_three_and_neighbors() {
        let mut power = [0u8; 32];
        power[0] = 1;
        for exponent in 0..161 {
            let digits = check_reconstruction(&power);
            for (position, &digit) in digits.iter().enumerate() {
                assert_eq!(digit, u8::from(position == exponent));
            }

            let mut below = power;
            for byte in &mut below {
                let (value, borrow) = byte.overflowing_sub(1);
                *byte = value;
                if !borrow {
                    break;
                }
            }
            check_reconstruction(&below);

            let mut above = power;
            for byte in &mut above {
                let (value, carry) = byte.overflowing_add(1);
                *byte = value;
                if !carry {
                    break;
                }
            }
            check_reconstruction(&above);

            if exponent < 160 {
                let mut carry = 0u16;
                for byte in &mut power {
                    let value = u16::from(*byte) * 3 + carry;
                    *byte = value as u8;
                    carry = value >> 8;
                }
                assert_eq!(carry, 0);
            }
        }
    }

    #[test]
    fn deterministic_random_bytes() {
        let mut state = 0x8e83_96b3_fcb2_7a45u64;
        for _ in 0..256 {
            let mut by = [0u8; 32];
            for chunk in by.chunks_exact_mut(8) {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                chunk.copy_from_slice(&state.to_le_bytes());
            }
            check_reconstruction(&by);
        }
    }
}
