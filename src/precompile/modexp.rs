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
        if m <= 8 && a <= 8 {
            let base = args[..a].iter().fold(0u64, |v, &b| v << 8 | u64::from(b));
            let bytes = &args[mod_start..][..m.min(args.len() - mod_start)];
            let modulus =
                bytes.iter().fold(0u64, |v, &b| v << 8 | u64::from(b)) << (8 * (m - bytes.len()));
            if modulus > 1 {
                let modulus = u128::from(modulus);
                let base = u128::from(base) % modulus;
                let mut result = 1u128;
                for &byte in args[a..mod_start].iter().skip_while(|b| **b == 0) {
                    for bit in (0..8).rev() {
                        result = result * result % modulus;
                        if byte >> bit & 1 != 0 {
                            result = result * base % modulus;
                        }
                    }
                }
                output.copy_from_slice(&(result as u64).to_be_bytes()[8 - m..]);
            }
            return Ok((cost as u64, output));
        }
        let read = |i: usize, n: usize| {
            let bytes = &args[i..i + n.min(args.len() - i)];
            BigUint::from_bytes_be(bytes) << ((n - bytes.len()) * 8)
        };
        let modulus = read(mod_start, m);
        if modulus != BigUint::ZERO {
            let value = read(0, a).modpow(&read(a, e), &modulus).to_bytes_be();
            output[m - value.len()..].copy_from_slice(&value);
        }
    }
    Ok((cost as u64, output))
}
