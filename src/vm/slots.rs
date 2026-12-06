//! Per-transaction slot table. One probe finds a slot's current value, its
//! value at the start of the transaction, its transient value and its
//! EIP-2929 warmth. Undo records name a slot by index, so a revert never
//! hashes. Persistent values reach the world state when the transaction
//! finishes.
use alloy_primitives::{Address, U256, map::DefaultHashBuilder};
use hashbrown::HashTable;
use std::hash::BuildHasher;

pub(super) struct Slot {
    pub address: Address,
    pub key: U256,
    pub value: U256,
    pub original: U256,
    pub transient: U256,
    /// `value` and `original` have been read from the world state.
    pub loaded: bool,
    pub warm: bool,
    // A slot enters the secondary index on its first memo eviction.
    indexed: bool,
    pub storage_undo: usize,
    pub transient_undo: usize,
}

const MEMO: usize = 64;

pub(super) struct SlotTable {
    pub slots: Vec<Slot>,
    index: HashTable<u32>,
    hasher: DefaultHashBuilder,
    /// Direct-mapped cache of recently used slot indices.
    memo: [u32; MEMO],
}

impl Default for SlotTable {
    fn default() -> Self {
        Self {
            slots: Vec::new(),
            index: HashTable::new(),
            hasher: Default::default(),
            memo: [u32::MAX; MEMO],
        }
    }
}

impl SlotTable {
    /// Forget every slot and keep the allocations.
    pub fn clear(&mut self) {
        self.slots.clear();
        self.index.clear();
        self.memo = [u32::MAX; MEMO];
    }

    #[inline]
    fn line(address: Address, key: U256) -> usize {
        let [a, b, c, d] = *key.as_limbs();
        let tail = u64::from_le_bytes(address[12..].try_into().unwrap());
        let mixed = a ^ b.rotate_left(17) ^ c.rotate_left(31) ^ d.rotate_left(47) ^ tail;
        (mixed.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 58) as usize
    }

    /// An absent TLOAD reads zero and does not change transaction state.
    #[inline]
    pub fn get(&self, address: Address, key: U256) -> Option<usize> {
        if self.slots.is_empty() {
            return None;
        }
        let at = self.memo[Self::line(address, key)] as usize;
        if self
            .slots
            .get(at)
            .is_some_and(|s| s.key == key && s.address == address)
        {
            return Some(at);
        }
        if self.index.is_empty() {
            return None;
        }
        self.index
            .find(self.hasher.hash_one((address, key)), |at| {
                let s = &self.slots[*at as usize];
                s.address == address && s.key == key
            })
            .map(|at| *at as usize)
    }

    /// Index of the slot, creating an unloaded cold entry on first use.
    #[inline]
    pub fn find(&mut self, address: Address, key: U256) -> usize {
        let line = Self::line(address, key);
        let hit = self.memo[line] as usize;
        if let Some(slot) = self.slots.get(hit) {
            if slot.key == key && slot.address == address {
                return hit;
            }
        }
        self.find_slow(address, key, line)
    }

    #[inline(never)]
    fn find_slow(&mut self, address: Address, key: U256, line: usize) -> usize {
        let matches = |at: &u32| {
            let slot = &self.slots[*at as usize];
            slot.key == key && slot.address == address
        };
        let found = if self.index.is_empty() {
            None
        } else {
            self.index
                .find(self.hasher.hash_one((address, key)), matches)
                .copied()
        };
        if let Some(evicted) = self.slots.get_mut(self.memo[line] as usize) {
            if !evicted.indexed {
                evicted.indexed = true;
                let hash = self.hasher.hash_one((evicted.address, evicted.key));
                self.index.insert_unique(hash, self.memo[line], |at| {
                    let s = &self.slots[*at as usize];
                    self.hasher.hash_one((s.address, s.key))
                });
            }
        }
        let at = found.unwrap_or_else(|| {
            let at = self.slots.len() as u32;
            self.slots.push(Slot {
                address,
                key,
                value: U256::ZERO,
                original: U256::ZERO,
                transient: U256::ZERO,
                loaded: false,
                warm: false,
                indexed: false,
                storage_undo: 0,
                transient_undo: 0,
            });
            at
        });
        self.memo[line] = at;
        at as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indices_are_stable_across_memo_eviction() {
        let mut table = SlotTable::default();
        let address = Address::from([7; 20]);
        let first: Vec<_> = (0..1000u64)
            .map(|k| table.find(address, U256::from(k)))
            .collect();
        assert_eq!(first, (0..1000).collect::<Vec<_>>());
        for k in (0..1000u64).rev() {
            assert_eq!(table.find(address, U256::from(k)), k as usize);
        }
        assert_eq!(table.find(Address::from([8; 20]), U256::ZERO), 1000);
        assert_eq!(table.find(address, U256::from(1) << 200), 1001);
    }
}
