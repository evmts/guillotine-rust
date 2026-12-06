use super::{Fork, Output, metered, padded};
use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec::{AffineRepr, CurveGroup, pairing::Pairing};
use ark_ff::{BigInt, BigInteger, PrimeField, Zero};

fn field(b: &[u8]) -> Result<Fq, ()> {
    let limbs = alloy_primitives::U256::from_be_slice(b).into_limbs();
    Fq::from_bigint(BigInt(limbs)).ok_or(())
}

fn g1(b: &[u8]) -> Result<G1Affine, ()> {
    if b.iter().all(|&x| x == 0) {
        return Ok(G1Affine::zero());
    }
    let p = G1Affine::new_unchecked(field(&b[..32])?, field(&b[32..64])?);
    p.is_on_curve().then_some(p).ok_or(())
}

fn g2(b: &[u8]) -> Result<G2Affine, ()> {
    if b.iter().all(|&x| x == 0) {
        return Ok(G2Affine::zero());
    }
    let fq2 = |i| Ok::<_, ()>(Fq2::new(field(&b[i + 32..i + 64])?, field(&b[i..i + 32])?));
    let p = G2Affine::new_unchecked(fq2(0)?, fq2(64)?);
    (p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve())
        .then_some(p)
        .ok_or(())
}

fn encode(p: G1Affine) -> Vec<u8> {
    if p.is_zero() {
        return vec![0; 64];
    }
    [
        p.x.into_bigint().to_bytes_be(),
        p.y.into_bigint().to_bytes_be(),
    ]
    .concat()
}

pub(super) fn run(id: u16, fork: Fork, input: &[u8], gas: u64) -> Output {
    let repriced = fork >= Fork::Istanbul;
    match id {
        6 => metered(gas, if repriced { 150 } else { 500 }, || {
            let data = padded::<128>(input);
            Ok(encode((g1(&data[..64])? + g1(&data[64..])?).into_affine()))
        }),
        7 => metered(gas, if repriced { 6000 } else { 40000 }, || {
            let data = padded::<96>(input);
            let scalar = Fr::from_be_bytes_mod_order(&data[64..]);
            Ok(encode((g1(&data[..64])? * scalar).into_affine()))
        }),
        8 => {
            let n = (input.len() / 192) as u64;
            metered(
                gas,
                if repriced {
                    45000 + 34000 * n
                } else {
                    100000 + 80000 * n
                },
                || {
                    if !input.len().is_multiple_of(192) {
                        return Err(());
                    }
                    let mut left = Vec::new();
                    let mut right = Vec::new();
                    // Bilinearity lets consecutive pairs sharing a G2 input
                    // share its subgroup check and one Miller-loop operand.
                    let mut pairs = input.chunks_exact(192).peekable();
                    while let Some(pair) = pairs.next() {
                        let q = g2(&pair[64..])?;
                        let mut sum = g1(&pair[..64])?.into_group();
                        while let Some(next) = pairs.next_if(|p| p[64..] == pair[64..]) {
                            sum += g1(&next[..64])?;
                        }
                        if !sum.is_zero() && !q.is_zero() {
                            left.push(sum.into_affine());
                            right.push(q);
                        }
                    }
                    let mut word = vec![0; 32];
                    word[31] =
                        (left.is_empty() || Bn254::multi_pairing(left, right).is_zero()) as u8;
                    Ok(word)
                },
            )
        }
        _ => unreachable!(),
    }
}
