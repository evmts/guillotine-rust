//! KECCAK256 of an EVM memory region.
use alloy_primitives::{U256, keccak256, uint};

pub(crate) const EMPTY: U256 =
    uint!(0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470_U256);

pub(crate) fn memory_hash(data: &[u8]) -> U256 {
    if data.is_empty() {
        return EMPTY;
    }
    // alloy's asm-keccak backend loads 32/64-byte preimages directly into
    // permutation lanes and pads the final block in registers.
    U256::from_be_bytes(keccak256(data).0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_padding_position_matches_keccak256() {
        let data: Vec<_> = (0..=255).collect();
        for len in 0..=data.len() {
            assert_eq!(
                memory_hash(&data[..len]),
                U256::from_be_bytes(keccak256(&data[..len]).0)
            );
        }
    }
}
