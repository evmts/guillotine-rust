//! EIP-152 exposes the compression function with a caller-selected round count.
use super::{Output, metered};

const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];
const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];
#[inline(always)]
fn mix(v: &mut [u64; 16], [a, b, c, d]: [usize; 4], x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

pub(super) fn run(input: &[u8], gas: u64) -> Output {
    if input.len() != 213 || input[212] > 1 {
        return Err(());
    }
    let rounds = u32::from_be_bytes(input[..4].try_into().unwrap());
    metered(gas, u64::from(rounds), || {
        let word = |i: usize| u64::from_le_bytes(input[i..i + 8].try_into().unwrap());
        let h: [u64; 8] = std::array::from_fn(|i| word(4 + 8 * i));
        let message: [u64; 16] = std::array::from_fn(|i| word(68 + 8 * i));
        let mut v = [0; 16];
        v[..8].copy_from_slice(&h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= word(196);
        v[13] ^= word(204);
        if input[212] == 1 {
            v[14] = !v[14];
        }
        for round in 0..rounds {
            let s = &SIGMA[(round % 10) as usize];
            for i in 0..4 {
                mix(
                    &mut v,
                    [i, 4 + i, 8 + i, 12 + i],
                    message[s[2 * i]],
                    message[s[2 * i + 1]],
                );
            }
            for i in 0..4 {
                mix(
                    &mut v,
                    [i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4],
                    message[s[8 + 2 * i]],
                    message[s[9 + 2 * i]],
                );
            }
        }
        Ok((0..8)
            .flat_map(|i| (h[i] ^ v[i] ^ v[i + 8]).to_le_bytes())
            .collect())
    })
}
