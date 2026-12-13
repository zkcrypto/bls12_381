//! Shared addition chain for exponentiation by `(p - 3) / 4`.
//!
//! Each invocation expands to a function using the field's own multiplication
//! and squaring operations; no field abstraction or dynamic dispatch is needed.

macro_rules! impl_pow_by_p_minus3_over4 {
    ($field:ty) => {
        /// Addition chain for `(p - 3) / 4`.
        ///
        /// Here p is the base-field modulus, including when this chain is evaluated in Fp2.
        ///
        /// 375 squarings and 62 multiplications (`pow_vartime` over the same constant costs
        /// 384 squarings and 228 multiplications).
        /// Source: <https://github.com/verifyhash/bls12-381-addition-chains>
        /// (`doi:10.5281/zenodo.25039706`).
        #[inline(always)]
        pub(crate) fn pow_by_p_minus3_over4(x: &$field) -> $field {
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
            a = sqr_n(a, 5) * t5;
            a = sqr_n(a, 8) * t8;
            a.square()
        }
    };
}
