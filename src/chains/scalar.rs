use crate::scalar::Scalar;

#[inline(always)]
fn sqr_n(x: Scalar, n: usize) -> Scalar {
    (0..n).fold(x, |x, _| x.square())
}

/// Addition chain for `q - 2`, where `q` is the scalar field modulus.
///
/// 253 squarings and 39 multiplications (`pow_vartime` over the same constant costs
/// 256 squarings and 164 multiplications).
/// Source: <https://github.com/verifyhash/bls12-381-addition-chains>
/// (`doi:10.5281/zenodo.25039706`).
#[inline(always)]
pub(crate) fn pow_by_q_minus2(x: &Scalar) -> Scalar {
    let t1 = x.square() * x;
    let t2 = t1.square() * t1;
    let t3 = t2.square();
    let t4 = sqr_n(t3, 3) * t2;
    let t5 = t4.square();
    let t6 = t5 * x;
    let t7 = t5 * t1;
    let t8 = t7.square() * t6;
    let t9 = sqr_n(t8, 7) * t6;
    let t10 = t9.square();
    let t11 = t5 * t2;
    let t12 = t10.square();
    let t13 = t6 * t12;
    let t14 = t8 * t10;
    let mut a = sqr_n(t12, 6) * t8;
    a = sqr_n(a, 9) * t4;
    a = sqr_n(a, 4) * t1;
    a = sqr_n(a, 9) * t8;
    a = sqr_n(a, 3) * t1;
    a = sqr_n(a, 16) * t4;
    a = sqr_n(a, 2) * t14;
    a = sqr_n(a, 7) * t9;
    a = sqr_n(a, 9) * t11;
    a = sqr_n(a, 8) * x;
    a = sqr_n(a, 16) * t6;
    a = sqr_n(a, 8) * t11;
    a = sqr_n(a, 17) * t6;
    a = sqr_n(a, 3) * t4;
    a = sqr_n(a, 8) * t6;
    a = sqr_n(a, 3) * t14;
    a = sqr_n(a, 6) * t9;
    a = sqr_n(a, 6) * t1;
    a = sqr_n(a, 8) * t13;
    a = sqr_n(a, 10) * t8;
    a = sqr_n(a, 4) * t11;
    a = sqr_n(a, 8) * t14;
    a = sqr_n(a, 2) * t14;
    a = sqr_n(a, 10) * t14;
    a = sqr_n(a, 4) * t9;
    a = sqr_n(a, 14) * t13;
    a = sqr_n(a, 18) * t14;
    a = sqr_n(a, 4) * t9;
    sqr_n(a, 14) * t13
}

/// Addition chain for `(t - 1) / 2`.
///
/// 220 squarings and 35 multiplications (`pow_vartime` over the same constant costs
/// 256 squarings and 132 multiplications).
/// Source: <https://github.com/verifyhash/bls12-381-addition-chains>
/// (`doi:10.5281/zenodo.25039706`).
/// `test_pow_by_t_minus1_over2` checks it against `pow_vartime`.
#[cfg(feature = "sqrt-table")]
#[inline(always)]
pub(crate) fn pow_by_t_minus1_over2(x: &Scalar) -> Scalar {
    let t1 = x.square() * x;
    let t2 = t1.square() * t1;
    let t3 = t2.square();
    let t4 = sqr_n(t3, 3) * t2;
    let t5 = t4.square();
    let t6 = t5 * x;
    let t7 = t1 * t5;
    let t8 = t7.square() * t6;
    let t9 = sqr_n(t8, 7) * t6;
    let t10 = t9.square();
    let t11 = t2 * t5;
    let t12 = t10 * t4;
    let mut a = sqr_n(t10, 7) * t8;
    a = sqr_n(a, 9) * t4;
    a = sqr_n(a, 4) * t1;
    a = sqr_n(a, 9) * t8;
    a = sqr_n(a, 11) * t8;
    a = sqr_n(a, 2) * t7;
    a = sqr_n(a, 6) * x;
    a = sqr_n(a, 9) * t6;
    a = sqr_n(a, 9) * t11;
    a = sqr_n(a, 8) * x;
    a = sqr_n(a, 16) * t6;
    a = sqr_n(a, 8) * t11;
    a = sqr_n(a, 15) * t1;
    a = a.square() * t4;
    a = sqr_n(a, 5) * t7;
    a = sqr_n(a, 11) * t9;
    a = a.square() * t1;
    a = sqr_n(a, 17) * t6;
    a = a.square() * t4;
    a = sqr_n(a, 5) * x;
    a = sqr_n(a, 12) * t9;
    a = sqr_n(a, 5) * t12;
    a = a.square() * t6;
    a = sqr_n(a, 14) * t12;
    a = sqr_n(a, 5) * t1;
    sqr_n(a, 13) * t12
}

#[cfg(test)]
mod tests {
    use ff::Field;

    use super::*;
    #[cfg(feature = "sqrt-table")]
    use crate::scalar::T_MINUS1_OVER2;

    const Q_MINUS2: [u64; 4] = [
        0xffff_fffe_ffff_ffff,
        0x53bd_a402_fffe_5bfe,
        0x3339_d808_09a1_d805,
        0x73ed_a753_299d_7d48,
    ];

    const TEST_ELEMENTS: [Scalar; 4] = [
        Scalar::zero(),
        Scalar::one(),
        Scalar::one().neg(),
        Scalar::one().add(&Scalar::one()).square(),
    ];
    #[test]
    fn test_pow_by_q_minus2() {
        test_chain!(Scalar, &TEST_ELEMENTS, pow_by_q_minus2, &Q_MINUS2);
    }

    #[cfg(feature = "sqrt-table")]
    #[test]
    fn test_pow_by_t_minus1_over2() {
        test_chain!(
            Scalar,
            &TEST_ELEMENTS,
            pow_by_t_minus1_over2,
            &T_MINUS1_OVER2
        );
    }
}
