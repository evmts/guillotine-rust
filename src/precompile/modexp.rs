use super::{Fork, Output, padded};
use alloy_primitives::U256;
use num_bigint::BigUint;

pub(super) fn run(fork: Fork, input: &[u8], gas: u64) -> Output {
    let header = padded::<96>(input);
    let len = |i: usize| U256::from_be_slice(&header[i..i + 32]);
    let a = usize::try_from(len(0)).map_err(|_| ())?;
    let e = len(32).saturating_to::<usize>();
    let m = usize::try_from(len(64)).map_err(|_| ())?;
    if fork >= Fork::Osaka && a.max(e).max(m) > 1024 {
        return Err(());
    }
    let args = input.get(96..).unwrap_or_default();
    let exp_prefix = padded::<32>(args.get(a..).unwrap_or_default());
    let top_bits = U256::from_be_slice(&exp_prefix[..e.min(32)])
        .bit_len()
        .saturating_sub(1);
    let factor = if fork >= Fork::Osaka { 16 } else { 8 };
    let rounds = ((e.saturating_sub(32) as u128) * factor + top_bits as u128).max(1);
    let size = a.max(m) as u128;
    let words = size.div_ceil(8);
    let cost = if fork >= Fork::Osaka {
        let complexity = if size <= 32 { 16 } else { 2 * words * words };
        complexity.saturating_mul(rounds).max(500)
    } else if fork >= Fork::Berlin {
        ((words * words).saturating_mul(rounds) / 3).max(200)
    } else {
        let square = size * size;
        let complexity = match size {
            0..=64 => square,
            65..=1024 => square / 4 + 96 * size - 3072,
            _ => square / 16 + 480 * size - 199_680,
        };
        complexity.saturating_mul(rounds) / 20
    };
    if cost > u128::from(gas) {
        return Err(());
    }
    let mut output = vec![0; m];
    if let Some(mod_start) = a.checked_add(e).filter(|&i| i < args.len() && m > 0) {
        // Small moduli need no heap-backed arithmetic. The exponent and
        // base are present in full when the modulus begins within the input.
        let scalar = |bytes: &[u8], padded_len: usize| -> Option<u64> {
            let start = bytes.iter().position(|b| *b != 0)?;
            let width = padded_len - start;
            if width > 8 {
                return None;
            }
            let mut word = [0; 8];
            word[8 - width..8 - width + bytes.len() - start].copy_from_slice(&bytes[start..]);
            Some(u64::from_be_bytes(word))
        };
        let mod_bytes = &args[mod_start..][..m.min(args.len() - mod_start)];
        if let Some(modulus) = scalar(mod_bytes, m) {
            if modulus > 1 {
                let modulus = u128::from(modulus);
                let base = scalar(&args[..a], a).map(u128::from).unwrap_or_else(|| {
                    args[..a]
                        .iter()
                        .fold(0u128, |acc, b| (acc * 256 + u128::from(*b)) % modulus)
                }) % modulus;
                let mut result = 1u128;
                for &byte in args[a..mod_start].iter().skip_while(|b| **b == 0) {
                    for bit in (0..8).rev() {
                        result = result * result % modulus;
                        if byte >> bit & 1 != 0 {
                            result = result * base % modulus;
                        }
                    }
                }
                let n = m.min(8);
                output[m - n..].copy_from_slice(&(result as u64).to_be_bytes()[8 - n..]);
            }
            return Ok((cost as u64, output));
        }
        let read = |i: usize, n: usize| {
            let bytes = &args[i..i + n.min(args.len() - i)];
            BigUint::from_bytes_be(bytes) << ((n - bytes.len()) * 8)
        };
        let modulus = read(mod_start, m);
        if modulus != BigUint::ZERO {
            let base = read(0, a);
            let exponent = read(a, e);
            let value = if exponent.bits() > 0 && exponent.bits() <= 32 {
                // One squaring per exponent bit after the leading one. Public
                // RSA exponents need only one or two extra multiplications.
                let exp = exponent.iter_u32_digits().next().unwrap();
                let base = base % &modulus;
                let mut acc = base.clone();
                for bit in (0..31 - exp.leading_zeros()).rev() {
                    acc = (&acc * &acc) % &modulus;
                    if exp >> bit & 1 != 0 {
                        acc = acc * &base % &modulus;
                    }
                }
                acc
            } else {
                base.modpow(&exponent, &modulus)
            }
            .to_bytes_be();
            output[m - value.len()..].copy_from_slice(&value);
        }
    }
    Ok((cost as u64, output))
}
