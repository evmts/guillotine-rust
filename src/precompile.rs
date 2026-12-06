//! Mainnet precompile registry and fork-specific gas schedules.
use alloy_primitives::{Address, keccak256};
use sha2::{Digest, Sha256};

use crate::Fork;
mod blake;
mod bls;
mod bn;
mod modexp;

type Output = Result<(u64, Vec<u8>), ()>;

pub fn active(fork: Fork, address: Address) -> Option<u16> {
    let bytes = address.as_slice();
    if bytes[..18] != [0; 18] {
        return None;
    }
    let id = u16::from_be_bytes([bytes[18], bytes[19]]);
    let since = match id {
        1..=4 => Fork::Frontier,
        5..=8 => Fork::Byzantium,
        9 => Fork::Istanbul,
        10 => Fork::Cancun,
        11..=17 => Fork::Prague,
        256 => Fork::Osaka,
        _ => return None,
    };
    (fork >= since).then_some(id)
}

fn metered(gas: u64, cost: u64, f: impl FnOnce() -> Result<Vec<u8>, ()>) -> Output {
    if cost > gas {
        return Err(());
    }
    Ok((cost, f()?))
}

pub fn execute(fork: Fork, address: Address, input: &[u8], gas: u64) -> Option<Output> {
    let id = active(fork, address)?;
    let words = (input.len() as u64).div_ceil(32);
    Some(match id {
        1 => metered(gas, 3000, || Ok(ecrecover(input).unwrap_or_default())),
        2 => metered(gas, 60 + 12 * words, || Ok(Sha256::digest(input).to_vec())),
        3 => metered(gas, 600 + 120 * words, || {
            let mut word = vec![0; 32];
            word[12..].copy_from_slice(&ripemd::Ripemd160::digest(input));
            Ok(word)
        }),
        4 => metered(gas, 15 + 3 * words, || Ok(input.to_vec())),
        5 => modexp::run(fork, input, gas),
        6..=8 => bn::run(id, fork, input, gas),
        9 => blake::run(input, gas),
        10 => metered(gas, 50_000, || point_evaluation(input)),
        11..=17 => bls::run(id, input, gas),
        256 => metered(gas, 6900, || Ok(p256_verify(input).unwrap_or_default())),
        _ => unreachable!(),
    })
}

fn padded<const N: usize>(input: &[u8]) -> [u8; N] {
    let mut buf = [0; N];
    let n = N.min(input.len());
    buf[..n].copy_from_slice(&input[..n]);
    buf
}

fn ecrecover(input: &[u8]) -> Option<Vec<u8>> {
    use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
    use secp256k1::{Message, Secp256k1, VerifyOnly};
    static CONTEXT: std::sync::OnceLock<Secp256k1<VerifyOnly>> = std::sync::OnceLock::new();
    let data = padded::<128>(input);
    if data[32..63] != [0; 31] {
        return None;
    }
    let parity = match data[63] {
        27 => 0,
        28 => 1,
        _ => return None,
    };
    // Parsing rejects r or s at or above the group order. Recovery rejects
    // zero scalars and accepts either half of the s range, as the precompile
    // requires.
    let signature =
        RecoverableSignature::from_compact(&data[64..], RecoveryId::from_u8_masked(parity)).ok()?;
    let digest: [u8; 32] = data[..32].try_into().unwrap();
    let key = CONTEXT
        .get_or_init(Secp256k1::verification_only)
        .recover_ecdsa(Message::from_digest(digest), &signature)
        .ok()?;
    let mut output = keccak256(&key.serialize_uncompressed()[1..]).to_vec();
    output[..12].fill(0);
    Some(output)
}

fn p256_verify(input: &[u8]) -> Option<Vec<u8>> {
    use p256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
    if input.len() != 160 {
        return None;
    }
    let signature = Signature::from_slice(&input[32..96]).ok()?;
    let mut point = [4u8; 65];
    point[1..].copy_from_slice(&input[96..]);
    let key = VerifyingKey::from_sec1_bytes(&point).ok()?;
    key.verify_prehash(&input[..32], &signature).ok()?;
    let mut result = vec![0; 32];
    result[31] = 1;
    Some(result)
}

fn point_evaluation(input: &[u8]) -> Result<Vec<u8>, ()> {
    use c_kzg::{Bytes32, Bytes48, ethereum_kzg_settings};
    if input.len() != 192 {
        return Err(());
    }
    let mut versioned = Sha256::digest(&input[96..144]);
    versioned[0] = 1;
    if versioned[..] != input[..32] {
        return Err(());
    }
    let commit = Bytes48::from_bytes(&input[96..144]).map_err(|_| ())?;
    let z = Bytes32::from_bytes(&input[32..64]).map_err(|_| ())?;
    let y = Bytes32::from_bytes(&input[64..96]).map_err(|_| ())?;
    let proof = Bytes48::from_bytes(&input[144..]).map_err(|_| ())?;
    if !ethereum_kzg_settings(0)
        .verify_kzg_proof(&commit, &z, &y, &proof)
        .map_err(|_| ())?
    {
        return Err(());
    }
    let mut out = vec![0; 32];
    out[30] = 16;
    out.extend_from_slice(&alloy_primitives::hex!(
        "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"
    ));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn addr(n: u16) -> Address {
        let mut bytes = [0u8; 20];
        bytes[18..].copy_from_slice(&n.to_be_bytes());
        bytes.into()
    }

    #[test]
    fn activation_and_exact_gas() {
        assert!(execute(Fork::Homestead, addr(5), &[], u64::MAX).is_none());
        assert_eq!(execute(Fork::Osaka, addr(4), b"abc", 17), Some(Err(())));
        assert_eq!(
            execute(Fork::Osaka, addr(4), b"abc", 18),
            Some(Ok((18, b"abc".to_vec())))
        );
        assert_eq!(execute(Fork::Prague, addr(256), &[], 6900), None);
        assert_eq!(
            execute(Fork::Osaka, addr(256), &[], 6900),
            Some(Ok((6900, vec![])))
        );
    }
    #[test]
    fn hash_and_signature_outputs() {
        assert_eq!(
            hex::encode(
                execute(Fork::Frontier, addr(2), b"abc", 72)
                    .unwrap()
                    .unwrap()
                    .1
            ),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex::encode(
                execute(Fork::Frontier, addr(3), b"abc", 720)
                    .unwrap()
                    .unwrap()
                    .1
            ),
            "0000000000000000000000008eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
        );
        assert_eq!(
            execute(Fork::Frontier, addr(1), &[], 3000),
            Some(Ok((3000, vec![])))
        );
    }
    #[test]
    fn ecrecover_known_vector_high_s_and_invalid_scalars() {
        // The canonical precompile vector used by the execution specs.
        let mut input = hex::decode(concat!(
            "456e9aea5e197a1f1af7a3e85a3212fa4049a3ba34c2289b4c860fc0b0c64ef3",
            "000000000000000000000000000000000000000000000000000000000000001c",
            "9242685bf161793cc25603c231bc2f568eb630ea16aa137d2664ac8038825608",
            "4f8ae3bd7535248d0bd448298cc2e2071e56992d0774dc340c368ae950852ada"
        ))
        .unwrap();
        let run = |input: &[u8]| execute(Fork::Osaka, addr(1), input, 3000).unwrap().unwrap().1;
        assert_eq!(
            hex::encode(run(&input)),
            "0000000000000000000000007156526fbd7a3c72969b54f64e42c10fbb768c8a"
        );
        // Negating s and flipping the parity names the same key.
        let order = alloy_primitives::U256::from_be_slice(&alloy_primitives::hex!(
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
        ));
        let s = alloy_primitives::U256::from_be_slice(&input[96..]);
        let mut high = input.clone();
        high[96..].copy_from_slice(&(order - s).to_be_bytes::<32>());
        high[63] = 27;
        assert_eq!(run(&high), run(&input));
        // Scalars of zero or the group order, and other v values, give no output.
        input[96..].copy_from_slice(&order.to_be_bytes::<32>());
        assert!(run(&input).is_empty());
        input[96..].fill(0);
        assert!(run(&input).is_empty());
        high[63] = 29;
        assert!(run(&high).is_empty());
        high[63] = 27;
        high[32] = 1;
        assert!(run(&high).is_empty());
    }

    #[test]
    fn modular_exponentiation_repricing_and_padding() {
        let mut input = vec![0; 96];
        input[31] = 1;
        input[63] = 1;
        input[95] = 2;
        input.extend([2, 8, 1]); // Missing modulus byte is a right-padded zero.
        for (fork, cost) in [
            (Fork::Byzantium, 0),
            (Fork::Berlin, 200),
            (Fork::Osaka, 500),
        ] {
            assert_eq!(
                execute(fork, addr(5), &input, cost),
                Some(Ok((cost, vec![0, 0])))
            );
        }
        input.push(1);
        assert_eq!(
            execute(Fork::Osaka, addr(5), &input, 500),
            Some(Ok((500, vec![1, 0])))
        );
        input[30] = 4;
        input[31] = 1;
        assert_eq!(
            execute(Fork::Osaka, addr(5), &input, u64::MAX),
            Some(Err(()))
        );
    }
    #[test]
    fn bn_pairing_identity_and_invalid_coordinates() {
        let mut identity = vec![0; 32];
        identity[31] = 1;
        assert_eq!(
            execute(Fork::Istanbul, addr(8), &[], 45000),
            Some(Ok((45000, identity)))
        );
        assert_eq!(
            execute(Fork::Istanbul, addr(6), &[255; 128], 150),
            Some(Err(()))
        );
        assert_eq!(
            execute(Fork::Istanbul, addr(7), &[], 6000),
            Some(Ok((6000, vec![0; 64])))
        );
    }
    #[test]
    fn blake2b_abc() {
        let mut message = vec![0; 213];
        message[3] = 12;
        message[4..68].copy_from_slice(&hex::decode("48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b").unwrap());
        message[68..71].copy_from_slice(b"abc");
        message[196] = 3;
        message[212] = 1;
        assert_eq!(
            hex::encode(blake::run(&message, 12).unwrap().1),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
    }

    #[test]
    fn kzg_point_at_infinity() {
        // The zero polynomial has infinity as its commitment and evaluation proof.
        let mut input = [0u8; 192];
        input[96] = 0xc0;
        input[144] = 0xc0;
        let mut versioned = Sha256::digest(&input[96..144]);
        versioned[0] = 1;
        input[..32].copy_from_slice(&versioned);
        let out = execute(Fork::Cancun, addr(10), &input, 50000)
            .unwrap()
            .unwrap();
        assert_eq!(out.0, 50000);
        assert_eq!(out.1.len(), 64);
        assert_eq!(&out.1[30..32], &[16, 0]);
        input[95] = 1;
        assert_eq!(
            execute(Fork::Cancun, addr(10), &input, 50000),
            Some(Err(()))
        );
    }

    #[test]
    fn p256_valid_and_modified_message() {
        use p256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};
        let key = SigningKey::from_slice(&[42; 32]).unwrap();
        let mut input = vec![0x43; 32];
        let sig: Signature = key.sign_prehash(&input).unwrap();
        input.extend_from_slice(&sig.to_bytes());
        input.extend_from_slice(&key.verifying_key().to_encoded_point(false).as_bytes()[1..]);
        let output = p256_verify(&input).unwrap();
        assert_eq!(output[31], 1);
        input[0] ^= 1;
        assert_eq!(p256_verify(&input), None);
    }
}
