//! Fixed EVM operand stack. Slot zero is a sentinel below the first word, so
//! an interpreter that caches the top word in registers can always spill to
//! and reload from the slot under the stack pointer.
use alloy_primitives::U256;
use std::mem::MaybeUninit;

pub(super) const LIMIT: usize = 1024;

pub(super) struct Stack {
    slots: Box<[MaybeUninit<U256>]>,
    len: usize,
}

impl Default for Stack {
    fn default() -> Self {
        let mut slots = Box::new_uninit_slice(LIMIT + 1);
        slots[0].write(U256::ZERO);
        Self { slots, len: 0 }
    }
}

impl Stack {
    /// Address of the first EVM word. `base().sub(1)` is the sentinel.
    #[inline(always)]
    pub fn base(&mut self) -> *mut U256 {
        // SAFETY: the allocation always holds LIMIT + 1 slots.
        unsafe { self.slots.as_mut_ptr().add(1).cast() }
    }
    #[inline(always)]
    pub fn len(&self) -> usize {
        self.len
    }
    /// SAFETY: every slot below `len` must be initialized and `len <= LIMIT`.
    #[inline(always)]
    pub unsafe fn set_len(&mut self, len: usize) {
        debug_assert!(len <= LIMIT);
        self.len = len;
    }
    pub fn clear(&mut self) {
        self.len = 0;
    }
    #[inline(always)]
    pub fn pop(&mut self) -> Result<U256, ()> {
        if self.len == 0 {
            return Err(());
        }
        self.len -= 1;
        // SAFETY: slots below the previous length are initialized.
        Ok(unsafe { self.base().add(self.len).read() })
    }
    #[inline(always)]
    pub fn push(&mut self, value: U256) -> Result<(), ()> {
        if self.len == LIMIT {
            return Err(());
        }
        // SAFETY: len < LIMIT keeps the write inside the allocation.
        unsafe { self.base().add(self.len).write(value) };
        self.len += 1;
        Ok(())
    }
    /// DUPn for n in 1..=16.
    #[inline(always)]
    pub fn dup(&mut self, n: usize) -> Result<(), ()> {
        if self.len < n {
            return Err(());
        }
        // SAFETY: the source index is below len.
        let value = unsafe { self.base().add(self.len - n).read() };
        self.push(value)
    }
    /// SWAPn for n in 1..=16.
    #[inline(always)]
    pub fn swap(&mut self, n: usize) -> Result<(), ()> {
        if self.len <= n {
            return Err(());
        }
        // SAFETY: both indices are below len and distinct.
        unsafe {
            let top = self.base().add(self.len - 1);
            std::ptr::swap(top, top.sub(n));
        }
        Ok(())
    }
}
