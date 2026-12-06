//! EIP-2537 affine wire encoding, subgroup validation, and gas schedule.
use super::{Output, metered};
use blst::*;

const MODULUS: [u8; 48] = alloy_primitives::hex!(
    "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab"
);
const G1_DISCOUNTS: [u16; 128] = [
    1000, 949, 848, 797, 764, 750, 738, 728, 719, 712, 705, 698, 692, 687, 682, 677, 673, 669, 665,
    661, 658, 654, 651, 648, 645, 642, 640, 637, 635, 632, 630, 627, 625, 623, 621, 619, 617, 615,
    613, 611, 609, 608, 606, 604, 603, 601, 599, 598, 596, 595, 593, 592, 591, 589, 588, 586, 585,
    584, 582, 581, 580, 579, 577, 576, 575, 574, 573, 572, 570, 569, 568, 567, 566, 565, 564, 563,
    562, 561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 551, 550, 549, 548, 547, 547, 546, 545,
    544, 543, 542, 541, 540, 540, 539, 538, 537, 536, 536, 535, 534, 533, 532, 532, 531, 530, 529,
    528, 528, 527, 526, 525, 525, 524, 523, 522, 522, 521, 520, 520, 519,
];
const G2_DISCOUNTS: [u16; 128] = [
    1000, 1000, 923, 884, 855, 832, 812, 796, 782, 770, 759, 749, 740, 732, 724, 717, 711, 704,
    699, 693, 688, 683, 679, 674, 670, 666, 663, 659, 655, 652, 649, 646, 643, 640, 637, 634, 632,
    629, 627, 624, 622, 620, 618, 615, 613, 611, 609, 607, 606, 604, 602, 600, 598, 597, 595, 593,
    592, 590, 589, 587, 586, 584, 583, 582, 580, 579, 578, 576, 575, 574, 573, 571, 570, 569, 568,
    567, 566, 565, 563, 562, 561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 552, 551, 550, 549,
    548, 547, 546, 545, 545, 544, 543, 542, 541, 541, 540, 539, 538, 537, 537, 536, 535, 535, 534,
    533, 532, 532, 531, 530, 530, 529, 528, 528, 527, 526, 526, 525, 524, 524,
];

fn fp(encoded: &[u8]) -> Result<blst_fp, ()> {
    if encoded.len() != 64 || encoded[..16] != [0; 16] || &encoded[16..] >= MODULUS.as_slice() {
        return Err(());
    }
    let mut out = blst_fp::default();
    // The field parser reads a canonical 48-byte big-endian integer.
    unsafe { blst_fp_from_bendian(&mut out, encoded[16..].as_ptr()) };
    Ok(out)
}

fn fp2(encoded: &[u8]) -> Result<blst_fp2, ()> {
    Ok(blst_fp2 {
        fp: [fp(&encoded[..64])?, fp(&encoded[64..])?],
    })
}

fn g1(encoded: &[u8], subgroup: bool) -> Result<blst_p1_affine, ()> {
    let point = blst_p1_affine {
        x: fp(&encoded[..64])?,
        y: fp(&encoded[64..])?,
    };
    // blst accepts its canonical all-zero affine representation of infinity.
    unsafe {
        (blst_p1_affine_on_curve(&point) && (!subgroup || blst_p1_affine_in_g1(&point)))
            .then_some(point)
            .ok_or(())
    }
}

fn g2(encoded: &[u8], subgroup: bool) -> Result<blst_p2_affine, ()> {
    let point = blst_p2_affine {
        x: fp2(&encoded[..128])?,
        y: fp2(&encoded[128..])?,
    };
    unsafe {
        (blst_p2_affine_on_curve(&point) && (!subgroup || blst_p2_affine_in_g2(&point)))
            .then_some(point)
            .ok_or(())
    }
}

fn encode(coords: &[blst_fp]) -> Vec<u8> {
    let mut bytes = vec![0; coords.len() * 64];
    for (fp, field) in coords.iter().zip(bytes.chunks_exact_mut(64)) {
        // blst_bendian_from_fp writes exactly 48 bytes.
        unsafe { blst_bendian_from_fp(field[16..].as_mut_ptr(), fp) };
    }
    bytes
}

fn encode_g1(point: &blst_p1) -> Vec<u8> {
    let mut affine = blst_p1_affine::default();
    unsafe { blst_p1_to_affine(&mut affine, point) };
    encode(&[affine.x, affine.y])
}

fn encode_g2(point: &blst_p2) -> Vec<u8> {
    let mut affine = blst_p2_affine::default();
    unsafe { blst_p2_to_affine(&mut affine, point) };
    encode(&[
        affine.x.fp[0],
        affine.x.fp[1],
        affine.y.fp[0],
        affine.y.fp[1],
    ])
}

fn msm_inputs<P>(
    input: &[u8],
    width: usize,
    decode: fn(&[u8], bool) -> Result<P, ()>,
) -> Result<(Vec<P>, Vec<u8>), ()> {
    let mut points = Vec::new();
    let mut scalars = Vec::new();
    for pair in input.chunks_exact(width + 32) {
        let (coordinates, scalar) = pair.split_at(width);
        if coordinates.iter().all(|&b| b == 0) {
            continue;
        }
        let point = decode(coordinates, true)?;
        if scalar != [0; 32] {
            points.push(point);
            scalars.extend(scalar.iter().rev().copied());
        }
    }
    Ok((points, scalars))
}

fn msm_cost(n: usize, base_gas: u64, discounts: &[u16; 128]) -> u64 {
    let discount = discounts[n.min(128) - 1];
    u64::try_from(n as u128 * base_gas as u128 * discount as u128 / 1000).unwrap_or(u64::MAX)
}

fn pairing(input: &[u8]) -> Result<Vec<u8>, ()> {
    let mut acc = blst_fp12::default();
    for pair in input.chunks_exact(384) {
        let p = g1(&pair[..128], true)?;
        let q = g2(&pair[128..], true)?;
        if p != blst_p1_affine::default() && q != blst_p2_affine::default() {
            acc *= blst_fp12::miller_loop(&q, &p);
        }
    }
    let mut output = vec![0; 32];
    output[31] = u8::from(acc.final_exp() == blst_fp12::default());
    Ok(output)
}

pub(super) fn run(id: u16, input: &[u8], gas: u64) -> Output {
    match id {
        11 if input.len() == 256 => metered(gas, 375, || {
            let a = g1(&input[..128], false)?;
            let b = g1(&input[128..], false)?;
            let mut p = blst_p1::default();
            let mut sum = blst_p1::default();
            unsafe {
                blst_p1_from_affine(&mut p, &a);
                blst_p1_add_or_double_affine(&mut sum, &p, &b);
            }
            Ok(encode_g1(&sum))
        }),
        12 if !input.is_empty() && input.len().is_multiple_of(160) => metered(
            gas,
            msm_cost(input.len() / 160, 12000, &G1_DISCOUNTS),
            || {
                let (points, scalars) = msm_inputs(input, 128, g1)?;
                Ok(if points.is_empty() {
                    vec![0; 128]
                } else {
                    encode_g1(&points.mult(&scalars, 256))
                })
            },
        ),
        13 if input.len() == 512 => metered(gas, 600, || {
            let a = g2(&input[..256], false)?;
            let b = g2(&input[256..], false)?;
            let mut p = blst_p2::default();
            let mut sum = blst_p2::default();
            unsafe {
                blst_p2_from_affine(&mut p, &a);
                blst_p2_add_or_double_affine(&mut sum, &p, &b);
            }
            Ok(encode_g2(&sum))
        }),
        14 if !input.is_empty() && input.len().is_multiple_of(288) => metered(
            gas,
            msm_cost(input.len() / 288, 22500, &G2_DISCOUNTS),
            || {
                let (points, scalars) = msm_inputs(input, 256, g2)?;
                Ok(if points.is_empty() {
                    vec![0; 256]
                } else {
                    encode_g2(&points.mult(&scalars, 256))
                })
            },
        ),
        15 if !input.is_empty() && input.len().is_multiple_of(384) => {
            let cost = 37_700u64.saturating_add((input.len() as u64 / 384).saturating_mul(32_600));
            metered(gas, cost, || pairing(input))
        }
        16 if input.len() == 64 => metered(gas, 5500, || {
            let field = fp(input)?;
            let mut point = blst_p1::default();
            unsafe {
                blst_map_to_g1(&mut point, &field, std::ptr::null());
            }
            Ok(encode_g1(&point))
        }),
        17 if input.len() == 128 => metered(gas, 23800, || {
            let field = fp2(input)?;
            let mut point = blst_p2::default();
            unsafe {
                blst_map_to_g2(&mut point, &field, std::ptr::null());
            }
            Ok(encode_g2(&point))
        }),
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generator() -> Vec<u8> {
        let mut point = vec![0; 128];
        point[16..64].copy_from_slice(&alloy_primitives::hex!("17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"));
        point[80..].copy_from_slice(&alloy_primitives::hex!("08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1"));
        point
    }

    #[test]
    fn generator_plus_infinity_and_msm_with_scalar_one() {
        let point = generator();
        let mut add = point.clone();
        add.resize(256, 0);
        assert_eq!(run(11, &add, 375), Ok((375, point.clone())));
        assert_eq!(run(11, &add, 374), Err(()));
        let mut pairs = point.clone();
        pairs.resize(160, 0);
        pairs[159] = 1;
        pairs.resize(320, 0);
        assert_eq!(run(12, &pairs, 22_776), Ok((22_776, point)));
    }

    #[test]
    fn malformed_fields_and_subgroup_validation() {
        let mut bytes = [0; 64];
        bytes[16..].copy_from_slice(&MODULUS);
        assert_eq!(run(16, &bytes, 5500), Err(()));
        let mut point = [0; 256];
        point[127] = 2; // (0,2) has order three.
        assert_eq!(run(11, &point, 375), Ok((375, point[..128].to_vec())));
        assert_eq!(run(12, &point[..160], 12000), Err(()));
        for id in 11..=17 {
            assert_eq!(run(id, &[], u64::MAX), Err(()));
        }
    }

    #[test]
    fn eip_2537_field_map_vector() {
        // Ethereum EIP-2537, map_fp_to_G1_bls.json, bls_g1map_.
        let input = alloy_primitives::hex!(
            "00000000000000000000000000000000156c8a6a2c184569d69a76be144b5cdc5141d2d2ca4fe341f011e25e3969c55ad9e9b9ce2eb833c81a908e5fa4ac5f03"
        );
        let expected = alloy_primitives::hex!(
            "00000000000000000000000000000000184bb665c37ff561a89ec2122dd343f20e0f4cbcaec84e3c3052ea81d1834e192c426074b02ed3dca4e7676ce4ce48ba0000000000000000000000000000000004407b8d35af4dacc809927071fc0405218f1401a6d15af775810e4e460064bcc9468beeba82fdc751be70476c888bf3"
        );
        assert_eq!(run(16, &input, 5500), Ok((5500, expected.to_vec())));
    }

    #[test]
    fn neutral_pairing_and_map_to_g2_round_trip() {
        let mut one = vec![0; 32];
        one[31] = 1;
        assert_eq!(run(15, &[0; 384], 70300), Ok((70300, one)));
        let (_, mapped) = run(17, &[0; 128], 23800).unwrap();
        assert_ne!(mapped, vec![0; 256]);
        let mut input = mapped.clone();
        input.resize(288, 0);
        input[287] = 1;
        assert_eq!(run(14, &input, 22500), Ok((22500, mapped)));
    }
}
