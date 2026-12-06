//! Ethereum's hexary Merkle Patricia trie for state and storage commitments.

use crate::vm::World;
use alloy_primitives::{Address, B256, U256, keccak256};

fn rlp_payload(offset: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 9);
    if payload.len() < 56 {
        out.push(offset + payload.len() as u8);
    } else {
        let len = payload.len().to_be_bytes();
        let significant = &len[len.iter().position(|&byte| byte != 0).unwrap()..];
        out.push(offset + 55 + significant.len() as u8);
        out.extend_from_slice(significant);
    }
    out.extend_from_slice(payload);
    out
}

pub fn rlp_bytes(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        bytes.to_vec()
    } else {
        rlp_payload(0x80, bytes)
    }
}

pub fn rlp_list(encoded_items: &[Vec<u8>]) -> Vec<u8> {
    rlp_payload(0xc0, &encoded_items.concat())
}

pub fn rlp_uint(value: U256) -> Vec<u8> {
    let bytes = value.to_be_bytes::<32>();
    rlp_bytes(&bytes[32 - value.bit_len().div_ceil(8)..])
}

type Entry = (B256, Vec<u8>);

fn nibble(key: B256, index: usize) -> u8 {
    if index % 2 == 0 {
        key[index / 2] >> 4
    } else {
        key[index / 2] & 0xf
    }
}

fn compact(key: B256, start: usize, end: usize, leaf: bool) -> Vec<u8> {
    let odd = (end - start) % 2;
    let prefix = ((leaf as u8) * 2 + odd as u8) << 4;
    let mut path = Vec::with_capacity(1 + (end - start) / 2);
    path.push(if odd == 0 {
        prefix
    } else {
        prefix | nibble(key, start)
    });
    for i in (start + odd..end).step_by(2) {
        path.push((nibble(key, i) << 4) | nibble(key, i + 1));
    }
    rlp_bytes(&path)
}

fn child_reference(node: Vec<u8>) -> Vec<u8> {
    if node.len() < 32 {
        node
    } else {
        rlp_bytes(keccak256(node).as_slice())
    }
}

/// Keys are unique, sorted secure hashes, so branches have no terminal value.
fn encode_node(entries: &[Entry], depth: usize) -> Vec<u8> {
    let first = entries[0].0;
    if entries.len() == 1 {
        return rlp_list(&[compact(first, depth, 64, true), rlp_bytes(&entries[0].1)]);
    }
    let last = entries[entries.len() - 1].0;
    let mut split = depth;
    while split < 64 && nibble(first, split) == nibble(last, split) {
        split += 1;
    }
    if split > depth {
        return rlp_list(&[
            compact(first, depth, split, false),
            child_reference(encode_node(entries, split)),
        ]);
    }
    let mut children = vec![vec![0x80]; 17];
    let mut remaining = entries;
    while let Some((key, _)) = remaining.first() {
        let digit = nibble(*key, depth);
        let count = remaining.partition_point(|(key, _)| nibble(*key, depth) == digit);
        children[digit as usize] = child_reference(encode_node(&remaining[..count], depth + 1));
        remaining = &remaining[count..];
    }
    rlp_list(&children)
}

fn trie_root(mut entries: Vec<Entry>) -> B256 {
    if entries.is_empty() {
        return keccak256([0x80]);
    }
    entries.sort_unstable_by_key(|(key, _)| *key);
    keccak256(encode_node(&entries, 0))
}

pub fn state_root(world: &World) -> B256 {
    trie_root(
        world
            .iter()
            .map(|(address, account)| {
                let storage = trie_root(
                    account
                        .storage
                        .iter()
                        .filter(|(_, value)| **value != U256::ZERO)
                        .map(|(key, value)| (keccak256(key.to_be_bytes::<32>()), rlp_uint(*value)))
                        .collect(),
                );
                let account_rlp = rlp_list(&[
                    rlp_uint(U256::from(account.nonce)),
                    rlp_uint(account.balance),
                    rlp_bytes(storage.as_slice()),
                    rlp_bytes(keccak256(&account.code).as_slice()),
                ]);
                (keccak256(address.as_slice()), account_rlp)
            })
            .collect(),
    )
}

/// Concatenated RLP log entries. Checkpoints refer to byte offsets, including
/// when a nested call reverts after emitting several events.
#[derive(Debug, Default)]
pub struct EncodedLogs(pub(crate) Vec<u8>);

fn header_len(len: usize) -> usize {
    if len < 56 {
        1
    } else {
        1 + (usize::BITS - len.leading_zeros()).div_ceil(8) as usize
    }
}

fn append_header(out: &mut Vec<u8>, prefix: u8, len: usize) {
    if len < 56 {
        out.push(prefix + len as u8);
    } else {
        let width = header_len(len) - 1;
        out.push(prefix + 55 + width as u8);
        out.extend_from_slice(&len.to_be_bytes()[size_of::<usize>() - width..]);
    }
}

impl EncodedLogs {
    pub(crate) fn append(&mut self, address: Address, topics: &[B256], data: &[u8]) {
        let topics_len = 33 * topics.len();
        let scalar = data.len() == 1 && data[0] < 128;
        let data_len = data.len() + if scalar { 0 } else { header_len(data.len()) };
        let len = 21 + header_len(topics_len) + topics_len + data_len;
        let out = &mut self.0;
        out.reserve(header_len(len) + len);
        append_header(out, 0xc0, len);
        out.push(0x94);
        out.extend_from_slice(address.as_slice());
        append_header(out, 0xc0, topics_len);
        for topic in topics {
            out.push(0xa0);
            out.extend_from_slice(topic.as_slice());
        }
        if !scalar {
            append_header(out, 0x80, data.len());
        }
        out.extend_from_slice(data);
    }

    pub fn hash(&self) -> B256 {
        if self.0.is_empty() {
            return keccak256([0xc0]);
        }
        let mut header = Vec::with_capacity(9);
        append_header(&mut header, 0xc0, self.0.len());
        let mut hash = alloy_primitives::Keccak256::new();
        hash.update(header);
        hash.update(&self.0);
        hash.finalize()
    }
}

pub fn logs_hash(logs: &[(Address, Vec<B256>, Vec<u8>)]) -> B256 {
    let mut encoded = EncodedLogs::default();
    for (address, topics, data) in logs {
        encoded.append(*address, topics, data);
    }
    encoded.hash()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rlp_encodes_zero_and_single_byte_scalars() {
        assert_eq!(rlp_uint(U256::ZERO), [0x80]);
        assert_eq!(rlp_bytes(&[0]), [0]);
        assert_eq!(rlp_uint(U256::from(127)), [0x7f]);
        assert_eq!(rlp_uint(U256::from(128)), [0x81, 0x80]);
        assert_eq!(rlp_uint(U256::from(256)), [0x82, 1, 0]);
    }

    #[test]
    fn long_strings_and_lists_encode_length_in_big_endian() {
        assert_eq!(&rlp_bytes(&[0; 55])[..1], &[0xb7]);
        assert_eq!(&rlp_bytes(&[0; 56])[..2], &[0xb8, 56]);
        assert_eq!(&rlp_list(&[vec![0; 256]])[..3], &[0xf9, 1, 0]);
    }

    #[test]
    fn trie_encodes_embedded_leaf_branch_and_hashed_extension() {
        let key = B256::ZERO;
        let mut other = key;
        other[31] = 1;
        let entries = vec![(key, vec![0x77]), (other, vec![0x78])];
        // Both leaves are three bytes after divergence at the final nibble.
        let mut branch = vec![0xd5, 0xc2, 0x20, 0x77, 0xc2, 0x20, 0x78];
        branch.extend_from_slice(&[0x80; 15]);
        let mut expected = vec![0xf7, 0xa0, 0x10];
        expected.extend_from_slice(&[0; 31]);
        expected.extend(branch);
        assert_eq!(encode_node(&entries, 0), expected);
        assert_eq!(child_reference(vec![0x81; 31]), vec![0x81; 31]);
        assert_eq!(
            child_reference(vec![0x81; 32]),
            rlp_bytes(keccak256([0x81; 32]).as_slice())
        );
    }

    #[test]
    fn empty_commitments() {
        assert_eq!(
            logs_hash(&[]).to_string(),
            "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347"
        );
        assert_eq!(
            state_root(&World::default()).to_string(),
            "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
        );
    }
}
