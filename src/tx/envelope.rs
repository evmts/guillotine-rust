//! Canonical RLP decoding and sender recovery for EIP-2718 envelopes.
use super::{Authorization, InvalidTx, Transaction, error, require_active};
use crate::Fork;
use crate::trie::{rlp_list, rlp_uint};
use alloy_primitives::{Address, B256, U256, keccak256};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

const RLP: InvalidTx = error!(RLP_INVALID_HEADER);
const SIGNATURE: InvalidTx = error!(INVALID_SIGNATURE_VRS);

#[derive(Copy, Clone)]
struct Item<'a> {
    encoded: &'a [u8],
    payload: &'a [u8],
    list: bool,
}

impl<'a> Item<'a> {
    fn read(data: &'a [u8]) -> Result<Self, InvalidTx> {
        let first = *data.first().ok_or(error!(RLP_ERROR_EOF))?;
        let (header, length, list): (usize, usize, bool) = match first {
            0..=0x7f => (0, 1, false),
            0x80..=0xb7 => (1, (first - 0x80).into(), false),
            0xc0..=0xf7 => (1, (first - 0xc0).into(), true),
            _ => {
                let list = first >= 0xf8;
                let n = (first - if list { 0xf7 } else { 0xb7 }) as usize;
                let len_bytes = data.get(1..=n).ok_or(error!(RLP_ERROR_EOF))?;
                if len_bytes[0] == 0 {
                    return Err(error!(RLP_ERROR_SIZE_LEADING_ZEROS));
                }
                let len = len_bytes
                    .iter()
                    .try_fold(0usize, |acc, b| {
                        acc.checked_mul(256)
                            .and_then(|v| v.checked_add(usize::from(*b)))
                    })
                    .ok_or(RLP)?;
                if len < 56 {
                    return Err(error!(RLP_ERROR_SIZE));
                }
                (1 + n, len, list)
            }
        };
        let encoded = data
            .get(..header.checked_add(length).ok_or(RLP)?)
            .ok_or(RLP)?;
        let payload = &encoded[header..];
        if first == 0x81 && payload[0] < 0x80 {
            return Err(RLP);
        }
        Ok(Self {
            encoded,
            payload,
            list,
        })
    }

    fn items(self) -> Result<Vec<Self>, InvalidTx> {
        if !self.list {
            return Err(RLP);
        }
        let mut buf = self.payload;
        let mut result = Vec::new();
        while !buf.is_empty() {
            let item = Self::read(buf)?;
            buf = &buf[item.encoded.len()..];
            result.push(item);
        }
        Ok(result)
    }

    fn bytes(self) -> Result<&'a [u8], InvalidTx> {
        if self.list {
            Err(RLP)
        } else {
            Ok(self.payload)
        }
    }

    fn uint(self) -> Result<U256, InvalidTx> {
        let bytes = self.bytes()?;
        if bytes.len() > 32 || bytes.first() == Some(&0) {
            return Err(RLP);
        }
        Ok(U256::from_be_slice(bytes))
    }

    fn address(self) -> Result<Address, InvalidTx> {
        let bytes: [u8; 20] = self.bytes()?.try_into().map_err(|_| RLP)?;
        Ok(Address::from(bytes))
    }
}

pub(super) fn recover(
    message: &[u8],
    r: U256,
    s: U256,
    parity: u8,
    require_low_s: bool,
) -> Result<(Address, bool), InvalidTx> {
    if parity > 1 {
        return Err(SIGNATURE);
    }
    let mut signature = Signature::from_scalars(r.to_be_bytes::<32>(), s.to_be_bytes::<32>())
        .map_err(|_| SIGNATURE)?;
    let mut parity = parity != 0;
    let normalized = signature.normalize_s();
    let high_s = normalized.is_some();
    if let Some(low) = normalized {
        if require_low_s {
            return Err(SIGNATURE);
        }
        signature = low;
        parity = !parity;
    }
    let hash = keccak256(message);
    let key = VerifyingKey::recover_from_prehash(
        hash.as_slice(),
        &signature,
        RecoveryId::new(parity, false),
    )
    .map_err(|_| SIGNATURE)?;
    let point = key.to_encoded_point(false);
    Ok((
        Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..]),
        high_s,
    ))
}

fn access_list(item: Item<'_>) -> Result<Vec<(Address, Vec<U256>)>, InvalidTx> {
    item.items()?
        .into_iter()
        .map(|entry| {
            let [address, keys]: [_; 2] = entry.items()?.try_into().map_err(|_| RLP)?;
            let keys = keys
                .items()?
                .into_iter()
                .map(|key| {
                    let raw = key.bytes()?;
                    if raw.len() != 32 {
                        return Err(RLP);
                    }
                    Ok(U256::from_be_slice(raw))
                })
                .collect::<Result<_, _>>()?;
            Ok((address.address()?, keys))
        })
        .collect()
}

fn authorizations(item: Item<'_>) -> Result<Vec<Authorization>, InvalidTx> {
    item.items()?
        .into_iter()
        .map(|item| {
            let [chain, address, nonce, parity, r, s]: [_; 6] =
                item.items()?.try_into().map_err(|_| RLP)?;
            Ok(Authorization {
                chain_id: chain.uint()?,
                address: address.address()?,
                nonce: nonce.uint()?.try_into().map_err(|_| RLP)?,
                parity: parity.uint()?.try_into().map_err(|_| RLP)?,
                r: r.uint()?,
                s: s.uint()?,
            })
        })
        .collect()
}

impl Transaction {
    /// Decode and authenticate the wire transaction. Only the signed payload can
    /// determine the sender, including unprotected legacy and Frontier high-s signatures.
    pub fn decode(data: &[u8], fork: Fork, chain_id: U256) -> Result<Self, InvalidTx> {
        let head = *data.first().ok_or(RLP)?;
        let (kind, raw) = if head < 0x80 {
            if head == 0 {
                return Err(error!(TYPE_NOT_SUPPORTED));
            }
            (head, &data[1..])
        } else {
            (0, data)
        };
        require_active(kind, fork)?;
        let outer = Item::read(raw)?;
        if outer.encoded.len() != raw.len() {
            return Err(RLP);
        }
        let items = outer.items()?;
        match items.len().cmp(&[9, 11, 12, 14, 13][usize::from(kind)]) {
            std::cmp::Ordering::Less => return Err(error!(RLP_TOO_FEW_ELEMENTS)),
            std::cmp::Ordering::Greater => return Err(error!(RLP_TOO_MANY_ELEMENTS)),
            std::cmp::Ordering::Equal => {}
        }
        let sig_at = items.len() - 3;
        let v = items[sig_at].uint().map_err(|_| SIGNATURE)?;
        let r = items[sig_at + 1].uint().map_err(|_| SIGNATURE)?;
        let s = items[sig_at + 2].uint().map_err(|_| SIGNATURE)?;
        let mut fields: Vec<Vec<u8>> = items[..sig_at]
            .iter()
            .map(|it| it.encoded.to_vec())
            .collect();
        let parity = if kind == 0 {
            if v == U256::from(27) || v == U256::from(28) {
                (v - U256::from(27)).to::<u8>()
            } else if v >= U256::from(35) && fork >= Fork::Spurious {
                let protected = v - U256::from(35);
                if protected >> 1 != chain_id {
                    return Err(error!(INVALID_CHAINID));
                }
                fields.extend([rlp_uint(chain_id), vec![0x80], vec![0x80]]);
                (protected & U256::from(1)).to::<u8>()
            } else {
                return Err(SIGNATURE);
            }
        } else {
            if items[0].uint()? != chain_id {
                return Err(error!(INVALID_CHAINID));
            }
            if v > U256::from(1) {
                return Err(SIGNATURE);
            }
            v.to::<u8>()
        };
        let mut message = Vec::new();
        if kind != 0 {
            message.push(kind);
        }
        message.extend(rlp_list(&fields));
        let (sender, frontier_high_s) = recover(&message, r, s, parity, fork >= Fork::Homestead)?;
        let start = usize::from(kind != 0);
        let gas = start + if kind >= 2 { 3 } else { 2 };
        let to = if items[gas + 1].bytes()?.is_empty() {
            None
        } else {
            Some(items[gas + 1].address()?)
        };
        let mut tx = Self {
            kind,
            signed_chain: (kind != 0 || v >= U256::from(35)).then_some(chain_id),
            frontier_high_s,
            sender,
            nonce: items[start].uint()?,
            to,
            value: items[gas + 2].uint()?,
            gas_limit: items[gas].uint()?,
            max_fee: items[gas - 1].uint()?,
            priority_fee: items[start + 1].uint()?,
            data: items[gas + 3].bytes()?.to_vec(),
            access_list: Vec::new(),
            blob_hashes: Vec::new(),
            max_blob_fee: U256::ZERO,
            authorizations: Vec::new(),
        };
        if kind != 0 {
            tx.access_list = access_list(items[gas + 4])?;
        }
        if kind == 3 {
            tx.max_blob_fee = items[gas + 5].uint()?;
            tx.blob_hashes = items[gas + 6]
                .items()?
                .into_iter()
                .map(|item| {
                    let hash: [u8; 32] = item.bytes()?.try_into().map_err(|_| RLP)?;
                    Ok(B256::from(hash))
                })
                .collect::<Result<_, InvalidTx>>()?;
        }
        if kind == 4 {
            tx.authorizations = authorizations(items[gas + 5])
                .map_err(|_| error!(TYPE_4_INVALID_AUTHORIZATION_FORMAT))?;
        }
        Ok(tx)
    }
}
