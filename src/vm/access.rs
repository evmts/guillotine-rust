//! Most transactions touch only a handful of storage slots and accounts. Keep
//! the common entries inline, with a hash set for larger access lists.
use alloy_primitives::map::HashSet;
use std::hash::Hash;

pub(super) struct AccessSet<T: Copy + Default + Eq + Hash, const N: usize> {
    inline: [T; N],
    len: usize,
    spill: HashSet<T>,
}
impl<T: Copy + Default + Eq + Hash, const N: usize> Default for AccessSet<T, N> {
    fn default() -> Self {
        Self {
            inline: [T::default(); N],
            len: 0,
            spill: HashSet::default(),
        }
    }
}
impl<T: Copy + Default + Eq + Hash, const N: usize> AccessSet<T, N> {
    #[inline]
    pub fn insert(&mut self, v: T) -> bool {
        if self.inline[..self.len].contains(&v) {
            return false;
        }
        if self.len < N {
            self.inline[self.len] = v;
            self.len += 1;
            true
        } else {
            self.spill.insert(v)
        }
    }
    pub fn remove(&mut self, v: &T) {
        // Accesses are undone in LIFO order. A spilled value is removed
        // before its earlier inline entries can be reverted.
        if !self.spill.is_empty() && self.spill.remove(v) {
            return;
        }
        debug_assert!(self.len > 0 && self.inline[self.len - 1] == *v);
        self.len -= 1;
    }
}
