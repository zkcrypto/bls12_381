use crate::fp::Fp;

#[inline(always)]
fn sqr_n(x: Fp, n: usize) -> Fp {
    (0..n).fold(x, |x, _| x.square())
}

#[cfg(feature = "experimental")]
impl_pow_by_p_minus3_over4!(Fp);

/// Addition chain for `(p + 1) / 4`.
///
/// 375 squarings and 62 multiplications (`pow_vartime` over the same constant costs
/// 384 squarings and 229 multiplications).
/// Source: <https://github.com/verifyhash/bls12-381-addition-chains>
/// (`doi:10.5281/zenodo.25039706`).
#[inline(always)]
pub(crate) fn pow_by_p_plus1_over4(x: &Fp) -> Fp {
    let t1 = x.square() * x;
    let t2 = t1.square();
    let t3 = t2 * x;
    let t4 = t3.square();
    let t5 = t3 * t4;
    let t6 = t5.square();
    let t7 = t6 * x;
    let t8 = t6 * t7;
    let t14 = t8.square();
    let t9 = t14 * t8;
    let t10 = t2 * t9;
    let t11 = t10.square() * t10;
    let t12 = t11.square();
    let t13 = t12.square() * t5;
    let t15 = t13 * t14;
    let t16 = t6 * t11;
    let t17 = t1 * t14;
    let t18 = t12 * t10;
    let mut a = sqr_n(t15, 5) * t17;
    a = sqr_n(a, 6) * t10;
    a = sqr_n(a, 5) * t8;
    a = sqr_n(a, 14) * t18;
    a = sqr_n(a, 6) * t16;
    a = sqr_n(a, 9) * t13;
    a = sqr_n(a, 7) * t13;
    a = sqr_n(a, 4) * t5;
    a = sqr_n(a, 9) * t9;
    a = sqr_n(a, 6) * t18;
    a = sqr_n(a, 9) * t13;
    a = sqr_n(a, 3) * t13;
    a = sqr_n(a, 16) * t13;
    a = sqr_n(a, 4) * t13;
    a = sqr_n(a, 3) * t13;
    a = sqr_n(a, 8) * t17;
    a = sqr_n(a, 10) * t18;
    a = sqr_n(a, 7) * t8;
    a = sqr_n(a, 5) * t10;
    a = sqr_n(a, 7) * t8;
    a = sqr_n(a, 6) * t11;
    a = sqr_n(a, 8) * t3;
    a = sqr_n(a, 6) * t13;
    a = sqr_n(a, 10) * t15;
    a = sqr_n(a, 4) * t11;
    a = sqr_n(a, 11) * t16;
    a = sqr_n(a, 9) * t10;
    a = sqr_n(a, 5) * t10;
    a = sqr_n(a, 10) * t10;
    a = sqr_n(a, 6) * t17;
    a = sqr_n(a, 11) * t11;
    a = sqr_n(a, 11) * t11;
    a = sqr_n(a, 8) * t11;
    a = sqr_n(a, 6) * t5;
    a = sqr_n(a, 9) * t9;
    a = sqr_n(a, 8) * t9;
    a = sqr_n(a, 6) * t7;
    a = sqr_n(a, 8) * t5;
    a = sqr_n(a, 10) * t9;
    a = sqr_n(a, 3) * t3;
    a = sqr_n(a, 8) * t9;
    a = sqr_n(a, 4) * t3;
    a = sqr_n(a, 10) * t9;
    a = sqr_n(a, 9) * t9;
    a = sqr_n(a, 8) * t9;
    a = sqr_n(a, 8) * t9;
    a = sqr_n(a, 8) * t9;
    a = sqr_n(a, 7) * t8;
    sqr_n(a, 7) * t7
}

/// Addition chain for `p - 2`.
///
/// 378 squarings and 62 multiplications (`pow_vartime` over the same constant costs
/// 384 squarings and 229 multiplications).
/// Source: <https://github.com/verifyhash/bls12-381-addition-chains>
/// (`doi:10.5281/zenodo.25039706`).
#[inline(always)]
pub(crate) fn pow_by_p_minus2(x: &Fp) -> Fp {
    let t1 = sqr_n(*x, 4) * x;
    let t2 = t1.square();
    let t3 = t1 * t2;
    let t4 = t3 * t2;
    let t5 = t4.square();
    let t6 = t5 * t3;
    let t7 = t5 * t6;
    let t8 = t7.square() * x;
    let t9 = sqr_n(t8, 3) * x;
    let t10 = t5 * x;
    let t11 = t9 * t5;
    let t12 = t6 * t2;
    let t13 = t9.square();
    let t14 = t13 * t7;
    let t15 = t11 * t13;
    let t16 = t8 * t5;
    let mut a = sqr_n(t14, 4) * t9;
    a = sqr_n(a, 9) * t14;
    a = sqr_n(a, 9) * t8;
    a = sqr_n(a, 5) * t7;
    a = sqr_n(a, 7) * t9;
    a = sqr_n(a, 6) * t7;
    a = sqr_n(a, 7) * t8;
    a = sqr_n(a, 3) * t4;
    a = sqr_n(a, 5) * t10;
    a = sqr_n(a, 11) * t6;
    a = sqr_n(a, 10) * t3;
    a = sqr_n(a, 5) * t9;
    a = sqr_n(a, 10) * t3;
    a = sqr_n(a, 7) * t6;
    a = sqr_n(a, 7) * t3;
    a = sqr_n(a, 7) * t1;
    a = sqr_n(a, 5) * t16;
    a = sqr_n(a, 13) * t16;
    a = sqr_n(a, 7) * t10;
    a = sqr_n(a, 11) * t9;
    a = sqr_n(a, 7) * t3;
    a = sqr_n(a, 2) * t15;
    a = sqr_n(a, 6) * t1;
    a = sqr_n(a, 10) * t10;
    a = sqr_n(a, 6) * t12;
    a = sqr_n(a, 2) * t6;
    a = sqr_n(a, 14) * t14;
    a = sqr_n(a, 7) * t15;
    a = sqr_n(a, 13) * t3;
    a = a.square() * t7;
    a = sqr_n(a, 11) * t8;
    a = sqr_n(a, 11) * t8;
    a = sqr_n(a, 7) * t7;
    a = sqr_n(a, 7) * t4;
    a = sqr_n(a, 9) * t12;
    a = sqr_n(a, 8) * t12;
    a = sqr_n(a, 8) * t10;
    a = sqr_n(a, 6) * t4;
    a = sqr_n(a, 10) * t12;
    a = sqr_n(a, 8) * t12;
    a = sqr_n(a, 9) * t4;
    a = sqr_n(a, 4) * t9;
    a = sqr_n(a, 5) * t6;
    a = sqr_n(a, 7) * t12;
    a = sqr_n(a, 8) * t12;
    a = sqr_n(a, 8) * t12;
    a = sqr_n(a, 8) * t12;
    a = sqr_n(a, 13) * t11;
    sqr_n(a, 4) * t9
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fp::Fp;

    #[cfg(feature = "experimental")]
    const P_MINUS3_OVER4: [u64; 6] = [
        0xee7f_bfff_ffff_eaaa,
        0x07aa_ffff_ac54_ffff,
        0xd9cc_34a8_3dac_3d89,
        0xd91d_d2e1_3ce1_44af,
        0x92c6_e9ed_90d2_eb35,
        0x0680_447a_8e5f_f9a6,
    ];

    const P_PLUS1_OVER4: [u64; 6] = [
        0xee7f_bfff_ffff_eaab,
        0x07aa_ffff_ac54_ffff,
        0xd9cc_34a8_3dac_3d89,
        0xd91d_d2e1_3ce1_44af,
        0x92c6_e9ed_90d2_eb35,
        0x0680_447a_8e5f_f9a6,
    ];

    const P_MINUS2: [u64; 6] = [
        0xb9fe_ffff_ffff_aaa9,
        0x1eab_fffe_b153_ffff,
        0x6730_d2a0_f6b0_f624,
        0x6477_4b84_f385_12bf,
        0x4b1b_a7b6_434b_acd7,
        0x1a01_11ea_397f_e69a,
    ];

    const TEST_ELEMENTS: [Fp; 4] = [
        Fp::zero(),
        Fp::one(),
        Fp::one().neg(),
        Fp::one().add(&Fp::one()).square(),
    ];
    #[cfg(feature = "experimental")]
    #[test]
    fn test_pow_by_p_minus3_over4() {
        test_chain!(Fp, &TEST_ELEMENTS, pow_by_p_minus3_over4, &P_MINUS3_OVER4);
    }

    #[test]
    fn test_pow_by_p_plus1_over4() {
        test_chain!(Fp, &TEST_ELEMENTS, pow_by_p_plus1_over4, &P_PLUS1_OVER4);
    }

    #[test]
    fn test_pow_by_p_minus2() {
        test_chain!(Fp, &TEST_ELEMENTS, pow_by_p_minus2, &P_MINUS2);
    }
}
