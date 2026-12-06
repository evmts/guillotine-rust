//! EVM arithmetic on four little-endian machine words. The first argument of
//! each operation is the top of the EVM stack.
use alloy_primitives::U256;

#[inline(always)]
fn narrow(x: U256) -> bool {
    let [_, b, c, d] = *x.as_limbs();
    b | c | d == 0
}

/// Compute the low four limbs of the product. Each partial product plus its
/// destination limb and incoming carry fits in a single u128.
#[inline(always)]
fn mul_low(x: U256, y: U256) -> U256 {
    let mut out = [0; 4];
    for (i, &left) in x.as_limbs().iter().enumerate() {
        let mut carry = 0;
        for (dst, &right) in out[i..].iter_mut().zip(y.as_limbs()) {
            let sum = u128::from(left) * u128::from(right) + u128::from(*dst) + carry;
            *dst = sum as u64;
            carry = sum >> 64;
        }
    }
    U256::from_limbs(out)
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
    // ruint dispatches wide divisors to normalized Knuth division.
    let (q, r) = a.div_rem(b);
    if REM { r } else { q }
}

#[inline]
pub fn unary(op: u8, a: U256) -> U256 {
    match op {
        0x15 => U256::from(a == U256::ZERO),
        0x19 => !a,
        0x1e => U256::from(a.leading_zeros()),
        _ => unreachable!("not a unary opcode"),
    }
}

#[inline]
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
        0x10 => U256::from(a < b),
        0x11 => U256::from(a > b),
        0x12 | 0x13 => {
            let msb = U256::from_limbs([0, 0, 0, 1 << 63]);
            let (x, y) = (a ^ msb, b ^ msb);
            U256::from(if op == 0x12 { x < y } else { x > y })
        }
        0x14 => U256::from(a == b),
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
        0x1b => b << a.saturating_to::<usize>().min(256),
        0x1c => b >> a.saturating_to::<usize>().min(256),
        0x1d => {
            let sign = sign_mask(b);
            ((b ^ sign) >> a.saturating_to::<usize>().min(256)) ^ sign
        }
        _ => unreachable!("not a binary opcode"),
    }
}

#[inline]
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
        8 => a.add_mod(b, modulus),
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
            assert_eq!(number(binary(4, a, b)), &x / &y);
            assert_eq!(number(binary(6, a, b)), &x % &y);
            assert_eq!(number(ternary(8, a, b, m)), (&x + &y) % &n);
            assert_eq!(number(ternary(9, a, b, m)), (&x * &y) % &n);
        }
    }
}
