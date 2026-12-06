//! EVM arithmetic on four little-endian machine words. The first argument of
//! each operation is the top of the EVM stack.
use alloy_primitives::U256;

#[inline(always)]
fn narrow(x: U256) -> bool {
    let [_, b, c, d] = *x.as_limbs();
    b | c | d == 0
}

/// Truncated four-column product. Only the first six products need a high half.
#[inline(always)]
fn mul_low(x: U256, y: U256) -> U256 {
    let [a, b, c, d] = x.into_limbs();
    let [e, f, g, h] = y.into_limbs();
    let product = |x: u64, y: u64| u128::from(x) * u128::from(y);
    let low = |x: u128| u128::from(x as u64);
    let (ae, af, be) = (product(a, e), product(a, f), product(b, e));
    let (ag, bf, ce) = (product(a, g), product(b, f), product(c, e));
    let col1 = (ae >> 64) + low(af) + low(be);
    let col2 = (col1 >> 64) + (af >> 64) + (be >> 64) + low(ag) + low(bf) + low(ce);
    let carry = (col2 >> 64) + (ag >> 64) + (bf >> 64) + (ce >> 64);
    let col3 = (carry as u64)
        .wrapping_add(a.wrapping_mul(h))
        .wrapping_add(b.wrapping_mul(g))
        .wrapping_add(c.wrapping_mul(f))
        .wrapping_add(d.wrapping_mul(e));
    U256::from_limbs([ae as u64, col1 as u64, col2 as u64, col3])
}

/// Normalized one-limb divisor for Möller–Granlund reciprocal division.
#[derive(Clone, Copy)]
pub(crate) struct LimbDivisor {
    divisor: u64,
    inverse: u64,
    shift: u32,
}
impl LimbDivisor {
    pub fn new(value: u64) -> Self {
        debug_assert_ne!(value, 0);
        let shift = value.leading_zeros();
        let divisor = value << shift;
        let inverse = (u128::MAX / u128::from(divisor)) as u64;
        Self {
            divisor,
            inverse,
            shift,
        }
    }
    #[inline]
    pub fn divide(self, value: U256) -> (U256, u64) {
        let limbs = value.as_limbs();
        let mut quotient = [0; 4];
        let mut rem = if self.shift == 0 {
            0
        } else {
            limbs[3] >> (64 - self.shift)
        };
        for i in (0..4).rev() {
            let mut digit = limbs[i] << self.shift;
            if i > 0 && self.shift != 0 {
                digit |= limbs[i - 1] >> (64 - self.shift);
            }
            let estimate = (u128::from(self.inverse) * u128::from(rem))
                .wrapping_add((u128::from(rem) << 64) | u128::from(digit));
            let mut q = ((estimate >> 64) as u64).wrapping_add(1);
            rem = digit.wrapping_sub(q.wrapping_mul(self.divisor));
            if rem > estimate as u64 {
                q = q.wrapping_sub(1);
                rem = rem.wrapping_add(self.divisor);
            }
            if rem >= self.divisor {
                q = q.wrapping_add(1);
                rem -= self.divisor;
            }
            quotient[i] = q;
        }
        (U256::from_limbs(quotient), rem >> self.shift)
    }
}
#[inline(always)]
fn sign_mask(x: U256) -> U256 {
    let mask = ((x.as_limbs()[3] as i64) >> 63) as u64;
    U256::from_limbs([mask; 4])
}

#[inline(always)]
fn signed_magnitude(x: U256, mask: U256) -> U256 {
    (x ^ mask).wrapping_sub(mask)
}

#[inline]
fn divrem<const REM: bool>(a: U256, b: U256) -> U256 {
    if b == U256::ZERO {
        return U256::ZERO;
    }
    if a < b {
        return if REM { a } else { U256::ZERO };
    }
    if narrow(a) {
        let (x, y) = (a.as_limbs()[0], b.as_limbs()[0]);
        return U256::from(if REM { x % y } else { x / y });
    }
    if narrow(b) {
        let (q, r) = LimbDivisor::new(b.as_limbs()[0]).divide(a);
        return if REM { U256::from(r) } else { q };
    }
    // ruint dispatches wide divisors to normalized Knuth division.
    let (q, r) = a.div_rem(b);
    if REM { r } else { q }
}

// Standard curve fields have optimized Montgomery kernels in ark-ff. Inputs
// are already reduced. Convert one operand into Montgomery form, multiply
// by the other as raw limbs, and the product is already in EVM representation.
#[inline]
fn field_product<C: ark_ff::MontConfig<4>>(x: U256, y: U256) -> U256 {
    use ark_ff::{BigInt, Fp, MontBackend};
    type Field<C> = Fp<MontBackend<C, 4>, 4>;
    let lhs = Field::<C>::new(BigInt(x.into_limbs()));
    let rhs = Field::<C>::new_unchecked(BigInt(y.into_limbs()));
    U256::from_limbs((lhs * rhs).0.0)
}
/// Reduction constants for a literal modulus in a scheduled arithmetic instruction.
pub(crate) struct Modulus {
    pub value: U256,
    reduction: Reduction,
}
enum Reduction {
    Generic,
    Montgomery { r2: U256, inverse: u64 },
    Bn254Scalar,
    Bn254Base,
}
impl Modulus {
    pub fn new(value: U256) -> Self {
        use ark_ff::PrimeField;
        let limb = value.as_limbs()[0];
        let reduction = if limb & 1 == 0 || value.bit_len() <= 64 {
            Reduction::Generic
        } else if value == U256::from_limbs(ark_bn254::Fr::MODULUS.0) {
            Reduction::Bn254Scalar
        } else if value == U256::from_limbs(ark_bn254::Fq::MODULUS.0) {
            Reduction::Bn254Base
        } else {
            Self::montgomery(value, limb)
        };
        Self { value, reduction }
    }
    fn montgomery(value: U256, limb: u64) -> Reduction {
        let mut inverse = 1u64;
        // Newton iteration doubles the number of correct low bits each time.
        for _ in 0..6 {
            inverse = inverse.wrapping_mul(2u64.wrapping_sub(limb.wrapping_mul(inverse)));
        }
        let radix = value.wrapping_neg() % value;
        Reduction::Montgomery {
            r2: radix.mul_mod(radix, value),
            inverse: inverse.wrapping_neg(),
        }
    }
    #[inline]
    pub fn eval<const OP: u8>(&self, x: U256, y: U256) -> U256 {
        let m = self.value;
        if OP == 9 && lt(x, m) && lt(y, m) {
            let (r2, inverse) = match self.reduction {
                Reduction::Bn254Scalar => return field_product::<ark_bn254::FrConfig>(x, y),
                Reduction::Bn254Base => return field_product::<ark_bn254::FqConfig>(x, y),
                Reduction::Generic => return ternary(OP, x, y, m),
                Reduction::Montgomery { r2, inverse } => (r2, inverse),
            };
            let product = if eq(x, y) {
                x.square_redc(m, inverse)
            } else {
                x.mul_redc(y, m, inverse)
            };
            return product.mul_redc(r2, m, inverse);
        }
        ternary(OP, x, y, m)
    }
}

/// Unsigned comparison as the borrow out of a four-limb subtraction.
#[inline(always)]
pub fn lt(a: U256, b: U256) -> bool {
    let (a, b) = (a.as_limbs(), b.as_limbs());
    let (_, mut borrow) = a[0].overflowing_sub(b[0]);
    let mut i = 1;
    while i < 4 {
        let (d, b1) = a[i].overflowing_sub(b[i]);
        let (_, b2) = d.overflowing_sub(borrow as u64);
        borrow = b1 | b2;
        i += 1;
    }
    borrow
}

#[inline(always)]
pub fn is_zero(a: U256) -> bool {
    let [a, b, c, d] = *a.as_limbs();
    a | b | c | d == 0
}

#[inline(always)]
pub fn eq(a: U256, b: U256) -> bool {
    let (a, b) = (a.as_limbs(), b.as_limbs());
    (a[0] ^ b[0]) | (a[1] ^ b[1]) | (a[2] ^ b[2]) | (a[3] ^ b[3]) == 0
}

/// Shift amounts of 256 or more clear the word.
#[inline(always)]
fn shift_amount(by: U256) -> Option<(usize, u32)> {
    let [s, b, c, d] = *by.as_limbs();
    (b | c | d == 0 && s < 256).then_some(((s / 64) as usize, (s % 64) as u32))
}

#[inline(always)]
pub fn shl(value: U256, by: U256) -> U256 {
    let Some((limbs, bits)) = shift_amount(by) else {
        return U256::ZERO;
    };
    let v = value.as_limbs();
    let mut out = [0u64; 4];
    let mut i = limbs;
    while i < 4 {
        out[i] = v[i - limbs] << bits;
        if bits != 0 && i > limbs {
            out[i] |= v[i - limbs - 1] >> (64 - bits);
        }
        i += 1;
    }
    U256::from_limbs(out)
}

#[inline(always)]
pub fn shr(value: U256, by: U256) -> U256 {
    let Some((limbs, bits)) = shift_amount(by) else {
        return U256::ZERO;
    };
    let v = value.as_limbs();
    let mut out = [0u64; 4];
    let mut i = 0;
    while i + limbs < 4 {
        out[i] = v[i + limbs] >> bits;
        if bits != 0 && i + limbs + 1 < 4 {
            out[i] |= v[i + limbs + 1] << (64 - bits);
        }
        i += 1;
    }
    U256::from_limbs(out)
}

#[inline(always)]
pub fn unary(op: u8, a: U256) -> U256 {
    match op {
        0x15 => U256::from(is_zero(a)),
        0x19 => !a,
        0x1e => U256::from(a.leading_zeros()),
        _ => unreachable!("not a unary opcode"),
    }
}

#[inline(always)]
pub fn binary(op: u8, a: U256, b: U256) -> U256 {
    match op {
        0x01 => a.wrapping_add(b),
        0x02 if narrow(a) && narrow(b) => {
            U256::from(u128::from(a.as_limbs()[0]) * u128::from(b.as_limbs()[0]))
        }
        0x02 => mul_low(a, b),
        0x03 => a.wrapping_sub(b),
        0x04 => divrem::<false>(a, b),
        0x05 | 0x07 => {
            let sa = sign_mask(a);
            let sb = sign_mask(b);
            let (x, y) = (signed_magnitude(a, sa), signed_magnitude(b, sb));
            if op == 5 {
                signed_magnitude(divrem::<false>(x, y), sa ^ sb)
            } else {
                signed_magnitude(divrem::<true>(x, y), sa)
            }
        }
        0x06 => divrem::<true>(a, b),
        0x0a => a.wrapping_pow(b),
        0x0b => {
            let bit = a.saturating_to::<usize>().min(31) * 8 + 7;
            let sign = U256::ONE << bit;
            ((b & (sign | (sign - U256::ONE))) ^ sign).wrapping_sub(sign)
        }
        0x10 => U256::from(lt(a, b)),
        0x11 => U256::from(lt(b, a)),
        0x12 | 0x13 => {
            let msb = U256::from_limbs([0, 0, 0, 1 << 63]);
            let (x, y) = (a ^ msb, b ^ msb);
            U256::from(if op == 0x12 { lt(x, y) } else { lt(y, x) })
        }
        0x14 => U256::from(eq(a, b)),
        0x16 => a & b,
        0x17 => a | b,
        0x18 => a ^ b,
        0x1a => {
            let index = a.saturating_to::<usize>();
            if index >= 32 {
                U256::ZERO
            } else {
                U256::from(b.byte(31 - index))
            }
        }
        0x1b => shl(b, a),
        0x1c => shr(b, a),
        0x1d => {
            let sign = sign_mask(b);
            shr(b ^ sign, a) ^ sign
        }
        _ => unreachable!("not a binary opcode"),
    }
}

#[inline(always)]
pub fn ternary(op: u8, a: U256, b: U256, modulus: U256) -> U256 {
    if modulus == U256::ZERO {
        return U256::ZERO;
    }
    if narrow(a) && narrow(b) && narrow(modulus) {
        let x = u128::from(a.as_limbs()[0]);
        let y = u128::from(b.as_limbs()[0]);
        let result = if op == 8 { x + y } else { x * y };
        return U256::from(result % u128::from(modulus.as_limbs()[0]));
    }
    match op {
        8 => {
            let (sum, carry) = a.overflowing_add(b);
            let (reduced, borrow) = sum.overflowing_sub(modulus);
            if !carry && borrow {
                sum
            } else if (!carry || borrow) && lt(reduced, modulus) {
                reduced
            } else {
                a.add_mod(b, modulus)
            }
        }
        9 => a.mul_mod(b, modulus),
        _ => unreachable!("not a modular opcode"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evm_signed_boundaries() {
        let min = U256::ONE << 255;
        assert_eq!(binary(5, min, U256::MAX), min);
        assert_eq!(binary(7, U256::MAX, U256::from(2)), U256::MAX);
        assert_eq!(binary(0x1d, U256::MAX, min), U256::MAX);
        assert_eq!(binary(0x1b, U256::MAX, U256::MAX), U256::ZERO);
        assert_eq!(binary(0x1c, U256::from(256), U256::MAX), U256::ZERO);
        assert_eq!(
            binary(0x0b, U256::ZERO, U256::from(128)),
            U256::MAX - U256::from(127)
        );
        assert_eq!(unary(0x1e, U256::ZERO), U256::from(256));
    }

    #[test]
    fn comparisons_and_shifts_against_ruint() {
        let mut seed = 7u64;
        let mut next = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed >> 11
        };
        for round in 0..4096 {
            // Clear high limbs on some rounds to exercise equal prefixes.
            let mut word = || {
                let keep = next() | 1;
                U256::from_limbs(std::array::from_fn(|i| {
                    if (keep >> i) & 1 == 1 {
                        next() << 11 | next()
                    } else {
                        0
                    }
                }))
            };
            let (a, b) = (word(), word());
            let b = if round % 5 == 0 { a } else { b };
            assert_eq!(lt(a, b), a < b);
            assert_eq!(eq(a, b), a == b);
            assert_eq!(
                binary(0x12, a, b) == U256::ONE,
                a.bit(255) & !b.bit(255) || (a.bit(255) == b.bit(255) && a < b)
            );
            let random = (next() % 256) as usize;
            for by in [0, 1, 63, 64, 65, 127, 128, 191, 192, 255, 256, 300, random] {
                let amount = U256::from(by);
                assert_eq!(shl(a, amount), a << by.min(256));
                assert_eq!(shr(a, amount), a >> by.min(256));
                let sign = if a.bit(255) { U256::MAX } else { U256::ZERO };
                assert_eq!(binary(0x1d, amount, a), ((a ^ sign) >> by.min(256)) ^ sign);
            }
            assert_eq!(shl(a, U256::from_limbs([1, 1, 0, 0])), U256::ZERO);
            assert_eq!(shr(a, U256::MAX), U256::ZERO);
        }
    }

    #[test]
    fn full_precision_modular_arithmetic() {
        let n = U256::MAX - U256::from(4);
        assert_eq!(ternary(8, U256::MAX, U256::MAX, n), U256::from(8));
        assert_eq!(ternary(9, U256::MAX, U256::MAX, n), U256::from(16));
    }
    #[test]
    fn wide_word_products_and_remainders_against_bigint() {
        use num_bigint::BigUint;
        let mut seed = 42u64;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            seed
        };
        let mask = (BigUint::from(1u8) << 256usize) - 1u8;
        for _ in 0..1024 {
            let mut word = || U256::from_limbs(std::array::from_fn(|_| next()));
            let (a, b, m) = (word(), word(), word() | U256::ONE);
            let number = |w: U256| BigUint::from_bytes_be(&w.to_be_bytes::<32>());
            let (x, y, n) = (number(a), number(b), number(m));
            assert_eq!(number(binary(2, a, b)), (&x * &y) & &mask);
            for d in [1, 2, 3, u64::MAX, 1 << 63, b.as_limbs()[0] | 1] {
                let (q, r) = LimbDivisor::new(d).divide(a);
                assert_eq!(number(q), &x / d);
                assert_eq!(BigUint::from(r), &x % d);
            }
            use ark_ff::PrimeField;
            for modulus in [
                m,
                m - U256::ONE,
                U256::ZERO,
                U256::from(97),
                U256::from_limbs(ark_bn254::Fr::MODULUS.0),
                U256::from_limbs(ark_bn254::Fq::MODULUS.0),
            ] {
                let prepared = Modulus::new(modulus);
                for (lhs, rhs) in [(a, b), (a, a), (a >> 1, b >> 1), (a >> 3, b >> 3)] {
                    assert_eq!(prepared.eval::<8>(lhs, rhs), lhs.add_mod(rhs, modulus));
                    assert_eq!(prepared.eval::<9>(lhs, rhs), lhs.mul_mod(rhs, modulus));
                }
            }
            assert_eq!(number(binary(4, a, b)), &x / &y);
            assert_eq!(number(binary(6, a, b)), &x % &y);
            assert_eq!(number(ternary(8, a, b, m)), (&x + &y) % &n);
            assert_eq!(number(ternary(9, a, b, m)), (&x * &y) % &n);
        }
    }
}
