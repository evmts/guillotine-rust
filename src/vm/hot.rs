//! Tier 1 execution of a dispatch schedule.
//!
//! Machine state lives in locals: the stream cursor, the stack pointer, the
//! gas counter and the top stack word. `sp` addresses the home slot of the
//! cached top word. That slot is stale until the word is spilled. Words below
//! it are current. An empty stack parks `sp` on the sentinel slot.
//!
//! Each operation is one always-inlined function, wrapped in a handler that
//! ends by calling the handler of the next operation. The `nightly-tco`
//! build guarantees that call is a jump and passes the whole machine state
//! in registers. The stable build relies on the optimizer's sibling-call
//! elimination, keeps the top word in its home slot between operations, and
//! bounds native stack use at block headers in case the calls are real.
use super::analysis::{K, Word};
use super::stack::load;
use super::*;
use crate::word::{eq, is_zero, lt};

pub(in crate::vm) struct M {
    ip: *const Word,
    sp: *mut U256,
    gas: u64,
    t: U256,
}

const CONT: u32 = 0;
const FAIL: u32 = 1;
const DONE: u32 = 2;
/// The frame is in sync at a block header. Dispatch again from there.
#[cfg_attr(feature = "nightly-tco", allow(dead_code))]
const YIELD: u32 = 3;
/// Tier 0 has jumped often enough. The frame is in sync at a JUMPDEST.
const PROMOTE: u32 = 4;

/// Native stack a stable dispatch may consume before it unwinds to `run`.
/// Sibling calls normally consume none. A build that does not turn them into
/// jumps nests one native frame per operation instead.
#[cfg(not(feature = "nightly-tco"))]
const NATIVE_STACK_BUDGET: usize = 32 * 1024;

impl M {
    #[inline(always)]
    unsafe fn word(&self) -> u64 {
        unsafe { (*self.ip.add(1)).raw }
    }
    #[inline(always)]
    unsafe fn arg(&self) -> u32 {
        unsafe { (self.word() >> 32) as u32 }
    }
    #[inline(always)]
    unsafe fn advance(&mut self, kind: K) -> u32 {
        // Tier 0 passes a bytecode cursor through here and discards the
        // result, so the addition must not assume it stays in bounds.
        self.ip = self.ip.wrapping_add(1 + kind.has_operand() as usize);
        CONT
    }
    #[inline(always)]
    unsafe fn push(&mut self, value: U256) {
        unsafe {
            self.sp.write(self.t);
            self.sp = self.sp.add(1);
        }
        self.t = value;
    }
    /// Drop `count` words including the cached top.
    #[inline(always)]
    unsafe fn drop_words(&mut self, count: usize) {
        unsafe {
            self.sp = self.sp.sub(count);
            self.t = load(self.sp);
        }
    }
    #[inline(always)]
    unsafe fn height(&self, f: &mut Frame<'_>) -> usize {
        unsafe { (self.sp.offset_from(f.stack.base()) + 1) as usize }
    }
    /// Jump by the relative displacement in the operand. Zero is invalid.
    #[inline(always)]
    unsafe fn jump_static(&mut self) -> u32 {
        unsafe {
            let displacement = self.arg() as i32;
            if displacement == 0 {
                return FAIL;
            }
            self.ip = self.ip.offset(displacement as isize);
        }
        CONT
    }
    #[inline(always)]
    unsafe fn jump_dynamic(&mut self, f: &mut Frame<'_>, target: U256) -> u32 {
        let [pc, a, b, c] = *target.as_limbs();
        if a | b | c != 0 || pc > u32::MAX as u64 {
            return FAIL;
        }
        let offset = (pc as usize).wrapping_sub(f.jump_base);
        if offset < f.jump_len {
            let ip = unsafe { *f.jump_table.add(offset) };
            if ip != u32::MAX {
                self.ip = unsafe { f.items.add(ip as usize) };
                return CONT;
            }
        }
        if f.schedule.as_ref().unwrap().partial {
            if f.relink(pc as usize) {
                self.ip = unsafe { f.items.add(f.ip as usize) };
                return CONT;
            }
            if f.valid_jump(pc as usize) {
                return unsafe { leave_at(self, f, pc as usize) };
            }
        }
        FAIL
    }
}

#[inline(always)]
unsafe fn load_be(p: *const u8) -> U256 {
    unsafe {
        let limb = |at: usize| u64::from_be_bytes(p.add(at).cast::<[u8; 8]>().read_unaligned());
        U256::from_limbs([limb(24), limb(16), limb(8), limb(0)])
    }
}
#[inline(always)]
unsafe fn store_be(p: *mut u8, value: U256) {
    let [a, b, c, d] = *value.as_limbs();
    unsafe {
        p.cast::<[u8; 8]>().write_unaligned(d.to_be_bytes());
        p.add(8).cast::<[u8; 8]>().write_unaligned(c.to_be_bytes());
        p.add(16).cast::<[u8; 8]>().write_unaligned(b.to_be_bytes());
        p.add(24).cast::<[u8; 8]>().write_unaligned(a.to_be_bytes());
    }
}

#[cold]
#[inline(never)]
fn grow(memory: &mut Vec<u8>, gas: u64, offset: U256, size: usize) -> Result<u64, ()> {
    let mut gas = gas;
    memory_region(memory, &mut gas, offset, U256::from(size))?;
    Ok(gas)
}

/// Address of `size` bytes of memory at `offset`, expanding when needed.
#[inline(always)]
unsafe fn region(m: &mut M, f: &mut Frame<'_>, offset: U256, size: usize) -> Option<*mut u8> {
    let [at, a, b, c] = *offset.as_limbs();
    let len = f.memory.len() as u64;
    if a | b | c != 0 || len < size as u64 || at > len - size as u64 {
        m.gas = grow(&mut f.memory, m.gas, offset, size).ok()?;
    }
    Some(unsafe { f.memory.as_mut_ptr().add(at as usize) })
}

#[inline(always)]
unsafe fn hdr(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let w = m.word();
        let height = m.height(f) as u64;
        let need = (w >> 8) & 0xfff;
        let growth = (w >> 20) & 0xfff;
        let gas = w >> 32;
        if height < need || height + growth > 1024 || m.gas < gas {
            return FAIL;
        }
        #[cfg(not(feature = "nightly-tco"))]
        if native_sp() < f.native_floor {
            // Park on this header with nothing charged and unwind.
            m.sp.write(m.t);
            f.stack.set_len(height as usize);
            f.gas = m.gas;
            f.ip = m.ip.offset_from(f.items) as u32;
            return YIELD;
        }
        m.gas -= gas;
        m.advance(K::Hdr)
    }
}

/// Run one instruction in the general interpreter with the frame in sync.
#[inline(always)]
unsafe fn step(m: &mut M, f: &mut Frame<'_>, vm: &mut Vm<'_>) -> u32 {
    unsafe { step_mode::<0>(m, f, vm) }
}

#[inline(always)]
unsafe fn step_mode<const MODE: u8>(m: &mut M, f: &mut Frame<'_>, vm: &mut Vm<'_>) -> u32 {
    unsafe {
        let pc = m.arg() as usize;
        m.advance(K::Step);
        m.sp.write(m.t);
        let height = m.height(f);
        f.stack.set_len(height);
        f.gas = m.gas;
        f.pc = pc;
        f.ip = m.ip.offset_from(f.items) as u32;
        match f.step::<false, MODE>(vm) {
            Err(()) => FAIL,
            Ok(Some(exit)) => {
                f.pending = Some(exit);
                DONE
            }
            Ok(None) => {
                m.gas = f.gas;
                m.sp = f.stack.base().add(f.stack.len()).sub(1);
                m.t = load(m.sp);
                CONT
            }
        }
    }
}

#[inline(always)]
unsafe fn leave_at(m: &mut M, f: &mut Frame<'_>, pc: usize) -> u32 {
    unsafe {
        m.sp.write(m.t);
        let height = m.height(f);
        f.stack.set_len(height);
    }
    f.pc = pc;
    f.gas = m.gas;
    f.pending = Some(Exit::ContinueCold);
    DONE
}

#[inline(always)]
unsafe fn leave<const JUMP: bool>(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    let pc = unsafe { m.arg() } as usize;
    if f.relink(pc) {
        m.ip = unsafe { f.items.add(f.ip as usize) };
        return CONT;
    }
    if JUMP && !f.valid_jump(pc) {
        return FAIL;
    }
    unsafe { leave_at(m, f, pc) }
}

#[inline(always)]
unsafe fn jump(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let target = m.t;
        m.drop_words(1);
        m.jump_dynamic(f, target)
    }
}
#[inline(always)]
unsafe fn jumpi(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let target = m.t;
        let condition = load(m.sp.sub(1));
        m.drop_words(2);
        if is_zero(condition) {
            return m.advance(K::JumpI);
        }
        m.jump_dynamic(f, target)
    }
}
#[inline(always)]
unsafe fn jump_s(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe { m.jump_static() }
}
#[inline(always)]
unsafe fn jumpi_s(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let taken = !is_zero(m.t);
        m.drop_words(1);
        if taken {
            m.jump_static()
        } else {
            m.advance(K::JumpIS)
        }
    }
}
#[inline(always)]
unsafe fn iszero_jumpi(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let taken = is_zero(m.t);
        m.drop_words(1);
        if taken {
            m.jump_static()
        } else {
            m.advance(K::IszeroJumpI)
        }
    }
}
/// Compare the two top words, pop both, and branch on the result.
#[inline(always)]
unsafe fn compare_jumpi<const OP: u8>(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let (a, b) = (m.t, load(m.sp.sub(1)));
        m.drop_words(2);
        let taken = match OP {
            0x10 => lt(a, b),
            0x11 => lt(b, a),
            _ => eq(a, b),
        };
        if taken {
            m.jump_static()
        } else {
            // All fused compare-and-branch operations carry an operand.
            m.advance(K::LtJumpI)
        }
    }
}

#[inline(always)]
unsafe fn push_s(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let value = U256::from(m.arg());
        m.push(value);
        m.advance(K::PushS)
    }
}
#[inline(always)]
unsafe fn push_w(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let value = f.immediates.add(m.arg() as usize).read();
        m.push(value);
        m.advance(K::PushW)
    }
}
#[inline(always)]
unsafe fn pop(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        m.drop_words(1);
        m.advance(K::Pop)
    }
}
#[inline(always)]
unsafe fn pop_n(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let count = m.arg() as usize;
        m.drop_words(count);
        m.advance(K::PopN)
    }
}
/// SWAP1 POP removes the second word and keeps the top.
#[inline(always)]
unsafe fn nip(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        m.sp = m.sp.sub(1);
        m.advance(K::Nip)
    }
}
#[inline(always)]
unsafe fn dup<const N: usize>(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let value = if N == 1 { m.t } else { load(m.sp.sub(N - 1)) };
        m.push(value);
        m.advance(K::Dup1)
    }
}
#[inline(always)]
unsafe fn swap<const N: usize>(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let slot = m.sp.sub(N);
        let value = load(slot);
        slot.write(m.t);
        m.t = value;
        m.advance(K::Swap1)
    }
}

#[inline(always)]
unsafe fn binary_op<const OP: u8>(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        m.sp = m.sp.sub(1);
        m.t = binary(OP, m.t, load(m.sp));
        m.advance(K::Add)
    }
}
#[inline(always)]
unsafe fn ternary_op<const OP: u8>(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let b = load(m.sp.sub(1));
        let modulus = load(m.sp.sub(2));
        m.sp = m.sp.sub(2);
        m.t = ternary(OP, m.t, b, modulus);
        m.advance(K::AddMod)
    }
}
#[inline(always)]
unsafe fn unary_op<const OP: u8>(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        m.t = unary(OP, m.t);
        m.advance(K::Not)
    }
}
/// PUSH of a 32-bit immediate followed by a binary opcode.
#[inline(always)]
unsafe fn push_binary<const OP: u8>(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        m.t = binary(OP, U256::from(m.arg()), m.t);
        m.advance(K::PushAdd)
    }
}
#[inline(always)]
unsafe fn mask160(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    let [a, b, c, _] = *m.t.as_limbs();
    m.t = U256::from_limbs([a, b, c & u64::from(u32::MAX), 0]);
    unsafe { m.advance(K::Mask160) }
}

#[inline(always)]
unsafe fn peek(m: &M, below: usize) -> U256 {
    if below == 0 {
        m.t
    } else {
        unsafe { load(m.sp.sub(below)) }
    }
}

#[inline(always)]
unsafe fn push_run(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let count = m.word() as u8 as usize;
        let values = f.immediates.add(m.arg() as usize);
        m.sp.write(m.t);
        std::ptr::copy_nonoverlapping(values, m.sp.add(1), count - 1);
        m.sp = m.sp.add(count);
        m.t = *values.add(count - 1);
        m.advance(K::PushRun)
    }
}

#[inline(always)]
unsafe fn dup_imm_branch<const OP: u8>(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let args = m.word() as u32;
        let value = peek(m, (args & 255) as usize);
        let k = U256::from(args >> 8);
        let taken = match OP {
            0x10 => lt(k, value),
            0x11 => lt(value, k),
            _ => eq(k, value),
        };
        if taken {
            m.jump_static()
        } else {
            m.advance(K::DupImmLtJump)
        }
    }
}

#[inline(always)]
unsafe fn const_mod<const OP: u8, const DUP: bool>(
    m: &mut M,
    f: &mut Frame<'_>,
    _: &mut Vm<'_>,
) -> u32 {
    unsafe {
        let modulus = &f.schedule.as_ref().unwrap().moduli[m.arg() as usize];
        if DUP {
            let depths = m.word() as u16;
            let a = (depths & 255) as usize;
            let b = (depths >> 8) as usize;
            let first = if a == 0 {
                modulus.value
            } else {
                peek(m, a - 1)
            };
            let second = match b {
                0 => first,
                1 => modulus.value,
                _ => peek(m, b - 2),
            };
            m.push(modulus.eval::<OP>(second, first));
        } else {
            let second = load(m.sp.sub(1));
            m.sp = m.sp.sub(1);
            m.t = modulus.eval::<OP>(second, m.t);
        }
        m.advance(K::ConstDupAddMod)
    }
}

#[inline(always)]
unsafe fn countdown(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let args = m.word() as u16;
        let counter = m.sp.sub((args & 255) as usize);
        let next = load(counter).wrapping_sub(U256::from(args >> 8));
        counter.write(next);
        if !is_zero(next) {
            m.jump_static()
        } else {
            m.advance(K::Countdown)
        }
    }
}

#[inline(always)]
unsafe fn wide_binary<const OP: u8>(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        m.t = binary(OP, *f.immediates.add(m.arg() as usize), m.t);
        m.advance(K::WideAdd)
    }
}

#[inline(always)]
unsafe fn dup_shift_xor(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let arg = m.arg();
        let shift = U256::from(arg & 255);
        m.t ^= if arg >> 8 == 0x1b {
            crate::word::shl(m.t, shift)
        } else {
            crate::word::shr(m.t, shift)
        };
        m.advance(K::DupShiftXor)
    }
}

#[inline(always)]
unsafe fn msize(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        m.push(U256::from(f.memory.len()));
        m.advance(K::Msize)
    }
}

/// GAS is dispatched between metered blocks.
#[inline(always)]
unsafe fn gas_left(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        if m.gas < 2 || m.height(f) == 1024 {
            return FAIL;
        }
        m.gas -= 2;
        m.push(U256::from(m.gas));
        m.advance(K::Gas)
    }
}

/// The block header (or raw opcode guard) has charged the 30 static gas.
#[inline(always)]
unsafe fn hash_op(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let size = load(m.sp.sub(1));
        m.sp = m.sp.sub(1);
        m.t = if is_zero(size) {
            crate::hash::EMPTY
        } else {
            let Ok(n) = usize::try_from(size) else {
                return FAIL;
            };
            let Some(gas) = m.gas.checked_sub(6 * words(n)) else {
                return FAIL;
            };
            m.gas = gas;
            let Some(ptr) = region(m, f, m.t, n) else {
                return FAIL;
            };
            crate::hash::memory_hash(std::slice::from_raw_parts(ptr, n))
        };
        m.advance(K::Hash)
    }
}

#[inline(always)]
unsafe fn load_sar(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let Some(p) = region(m, f, m.t, 32) else {
            return FAIL;
        };
        let shift = m.arg();
        m.t = if shift >= 192 {
            let high = i64::from_be_bytes(p.cast::<[u8; 8]>().read_unaligned()) >> (shift - 192);
            let sign = (high >> 63) as u64;
            U256::from_limbs([high as u64, sign, sign, sign])
        } else {
            binary(0x1d, U256::from(shift), load_be(p))
        };
        m.advance(K::LoadSar)
    }
}

#[inline(always)]
unsafe fn dup_add_load(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let offset = m.t.wrapping_add(peek(m, m.arg() as usize));
        let Some(p) = region(m, f, offset, 32) else {
            return FAIL;
        };
        m.t = load_be(p);
        m.advance(K::DupAddLoad)
    }
}

#[inline(always)]
unsafe fn dup_swap_binary<const OP: u8>(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let second = m.sp.sub(1);
        let value = load(second);
        second.write(m.t);
        m.t = binary(OP, value, m.t);
        m.advance(K::DupSwapAdd)
    }
}

#[inline(always)]
unsafe fn const_div(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let divisor = &f.schedule.as_ref().unwrap().divisors[m.arg() as usize];
        m.t = divisor.divide(m.t).0;
        m.advance(K::ConstDiv)
    }
}

#[inline(always)]
unsafe fn dup_compare_jump<const OP: u8>(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let depths = m.word() as u16;
        let first = peek(m, (depths & 255) as usize);
        let n = (depths >> 8) as usize;
        let second = if n == 0 { first } else { peek(m, n - 1) };
        if !is_zero(binary(OP, second, first)) {
            m.jump_static()
        } else {
            m.advance(K::DupLtJump)
        }
    }
}

#[inline(always)]
unsafe fn mload(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let offset = m.t;
        let Some(p) = region(m, f, offset, 32) else {
            return FAIL;
        };
        m.t = load_be(p);
        m.advance(K::Mload)
    }
}
#[inline(always)]
unsafe fn mstore(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let offset = m.t;
        let Some(p) = region(m, f, offset, 32) else {
            return FAIL;
        };
        store_be(p, load(m.sp.sub(1)));
        m.drop_words(2);
        m.advance(K::Mstore)
    }
}
#[inline(always)]
unsafe fn mstore8(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let offset = m.t;
        let Some(p) = region(m, f, offset, 1) else {
            return FAIL;
        };
        p.write(load(m.sp.sub(1)).as_limbs()[0] as u8);
        m.drop_words(2);
        m.advance(K::Mstore8)
    }
}
#[inline(always)]
unsafe fn push_mload(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let offset = U256::from(m.arg());
        let Some(p) = region(m, f, offset, 32) else {
            return FAIL;
        };
        m.push(load_be(p));
        m.advance(K::PushMload)
    }
}
#[inline(always)]
unsafe fn push_mstore(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let offset = U256::from(m.arg());
        let Some(p) = region(m, f, offset, 32) else {
            return FAIL;
        };
        store_be(p, m.t);
        m.drop_words(1);
        m.advance(K::PushMstore)
    }
}

#[inline(always)]
unsafe fn calldataload(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    let [at, a, b, c] = *m.t.as_limbs();
    let input = f.input_bytes();
    m.t = if a | b | c == 0 && input.len() >= 32 && at <= (input.len() - 32) as u64 {
        // SAFETY: the 32 bytes at `at` are inside the input.
        unsafe { load_be(input.as_ptr().add(at as usize)) }
    } else {
        let mut bytes = [0; 32];
        copy_padded(&mut bytes, input, usize_sat(m.t));
        U256::from_be_bytes(bytes)
    };
    unsafe { m.advance(K::CallDataLoad) }
}
#[inline(always)]
unsafe fn calldatasize(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        m.push(U256::from(f.input_bytes().len()));
        m.advance(K::CallDataSize)
    }
}
#[inline(always)]
unsafe fn callvalue(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        m.push(f.ctx.value);
        m.advance(K::CallValue)
    }
}
#[inline(always)]
unsafe fn caller(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        m.push(as_word(f.ctx.caller));
        m.advance(K::Caller)
    }
}
#[inline(always)]
unsafe fn address(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        m.push(as_word(f.ctx.address));
        m.advance(K::Address)
    }
}

#[inline(always)]
unsafe fn sload(m: &mut M, f: &mut Frame<'_>, vm: &mut Vm<'_>) -> u32 {
    let at = vm.storage_slot(f.ctx.address, m.t);
    let cost = if vm.fork >= Fork::Berlin {
        if vm.warm_slot_at(at) { 2100 } else { 100 }
    } else if vm.fork >= Fork::Istanbul {
        800
    } else if vm.fork >= Fork::Tangerine {
        200
    } else {
        50
    };
    if m.gas < cost {
        return FAIL;
    }
    m.gas -= cost;
    m.t = vm.slots.slots[at].value;
    unsafe { m.advance(K::Sload) }
}
/// SSTORE sits between blocks, so it checks its own stack and sees exact gas.
#[inline(always)]
unsafe fn sstore_op(m: &mut M, f: &mut Frame<'_>, vm: &mut Vm<'_>) -> u32 {
    unsafe {
        if m.height(f) < 2 {
            return FAIL;
        }
        let (key, value) = (m.t, load(m.sp.sub(1)));
        m.drop_words(2);
        match sstore(vm, &f.ctx, key, value, m.gas) {
            Ok(gas) => m.gas = gas,
            Err(()) => return FAIL,
        }
        m.advance(K::Sstore)
    }
}
#[inline(always)]
unsafe fn tload(m: &mut M, f: &mut Frame<'_>, vm: &mut Vm<'_>) -> u32 {
    m.t = vm.transient(f.ctx.address, m.t);
    unsafe { m.advance(K::Tload) }
}
#[inline(always)]
unsafe fn tstore(m: &mut M, f: &mut Frame<'_>, vm: &mut Vm<'_>) -> u32 {
    if f.ctx.read_only {
        return FAIL;
    }
    unsafe {
        vm.set_transient(f.ctx.address, m.t, load(m.sp.sub(1)));
        m.drop_words(2);
        m.advance(K::Tstore)
    }
}

/// The operation table, handed to whichever dispatcher this build uses.
macro_rules! operations {
    ($dispatcher:ident, $($context:tt)*) => {
        $dispatcher! {
            $($context)*;
            Leave => leave::<false>,
            Land => leave::<true>,
            Hdr => hdr,
            Step => step,
            Jump => jump,
            JumpI => jumpi,
            JumpS => jump_s,
            JumpIS => jumpi_s,
            IszeroJumpI => iszero_jumpi,
            LtJumpI => compare_jumpi::<0x10>,
            GtJumpI => compare_jumpi::<0x11>,
            EqJumpI => compare_jumpi::<0x14>,
            PushRun => push_run,
            DupImmLtJump => dup_imm_branch::<0x10>,
            DupImmGtJump => dup_imm_branch::<0x11>,
            DupImmEqJump => dup_imm_branch::<0x14>,
            PushS => push_s,
            PushW => push_w,
            Pop => pop,
            PopN => pop_n,
            Nip => nip,
            Dup1 => dup::<1>,
            Dup2 => dup::<2>,
            Dup3 => dup::<3>,
            Dup4 => dup::<4>,
            Dup5 => dup::<5>,
            Dup6 => dup::<6>,
            Dup7 => dup::<7>,
            Dup8 => dup::<8>,
            Dup9 => dup::<9>,
            Dup10 => dup::<10>,
            Dup11 => dup::<11>,
            Dup12 => dup::<12>,
            Dup13 => dup::<13>,
            Dup14 => dup::<14>,
            Dup15 => dup::<15>,
            Dup16 => dup::<16>,
            Swap1 => swap::<1>,
            Swap2 => swap::<2>,
            Swap3 => swap::<3>,
            Swap4 => swap::<4>,
            Swap5 => swap::<5>,
            Swap6 => swap::<6>,
            Swap7 => swap::<7>,
            Swap8 => swap::<8>,
            Swap9 => swap::<9>,
            Swap10 => swap::<10>,
            Swap11 => swap::<11>,
            Swap12 => swap::<12>,
            Swap13 => swap::<13>,
            Swap14 => swap::<14>,
            Swap15 => swap::<15>,
            Swap16 => swap::<16>,
            Add => binary_op::<0x01>,
            Mul => binary_op::<0x02>,
            Sub => binary_op::<0x03>,
            Div => binary_op::<0x04>,
            Sdiv => binary_op::<0x05>,
            Mod => binary_op::<0x06>,
            Smod => binary_op::<0x07>,
            AddMod => ternary_op::<0x08>,
            MulMod => ternary_op::<0x09>,
            SignExtend => binary_op::<0x0b>,
            Lt => binary_op::<0x10>,
            Gt => binary_op::<0x11>,
            Slt => binary_op::<0x12>,
            Sgt => binary_op::<0x13>,
            Eq => binary_op::<0x14>,
            IsZero => unary_op::<0x15>,
            And => binary_op::<0x16>,
            Or => binary_op::<0x17>,
            Xor => binary_op::<0x18>,
            Not => unary_op::<0x19>,
            Byte => binary_op::<0x1a>,
            Shl => binary_op::<0x1b>,
            Shr => binary_op::<0x1c>,
            Sar => binary_op::<0x1d>,
            Clz => unary_op::<0x1e>,
            PushAdd => push_binary::<0x01>,
            PushSub => push_binary::<0x03>,
            PushMul => push_binary::<0x02>,
            PushDiv => push_binary::<0x04>,
            PushAnd => push_binary::<0x16>,
            PushOr => push_binary::<0x17>,
            PushShl => push_binary::<0x1b>,
            PushShr => push_binary::<0x1c>,
            PushLt => push_binary::<0x10>,
            PushGt => push_binary::<0x11>,
            PushEq => push_binary::<0x14>,
            Mask160 => mask160,
            ConstDupAddMod => const_mod::<8, true>,
            ConstDupMulMod => const_mod::<9, true>,
            ConstSwapAddMod => const_mod::<8, false>,
            ConstSwapMulMod => const_mod::<9, false>,
            Hash => hash_op,
            Msize => msize,
            Gas => gas_left,
            Countdown => countdown,
            WideAdd => wide_binary::<1>,
            WideAnd => wide_binary::<0x16>,
            WideOr => wide_binary::<0x17>,
            WideXor => wide_binary::<0x18>,
            PushXor => push_binary::<0x18>,
            DupShiftXor => dup_shift_xor,
            LoadSar => load_sar,
            DupAddLoad => dup_add_load,
            DupSwapAdd => dup_swap_binary::<1>,
            DupSwapMul => dup_swap_binary::<2>,
            ConstDiv => const_div,
            DupLtJump => dup_compare_jump::<0x10>,
            DupGtJump => dup_compare_jump::<0x11>,
            DupEqJump => dup_compare_jump::<0x14>,
            Mload => mload,
            Mstore => mstore,
            Mstore8 => mstore8,
            PushMload => push_mload,
            PushMstore => push_mstore,
            CallDataLoad => calldataload,
            CallDataSize => calldatasize,
            CallValue => callvalue,
            Caller => caller,
            Address => address,
            Sload => sload,
            Sstore => sstore_op,
            Tload => tload,
            Tstore => tstore,
        }
    };
}

/// A Tier 0 handler body: check the stack and charge static gas for one
/// opcode, run the shared operation, and step the bytecode cursor.
macro_rules! cold {
    ($opcode:literal, $body:expr) => {
        (|m: &mut M, f: &mut Frame<'_>, vm: &mut Vm<'_>| -> u32 {
            const SHAPE: (i32, i32, u64) = match super::super::analysis::shape($opcode) {
                Some(shape) => shape,
                None => panic!("opcode has no fixed shape"),
            };
            const NEED: usize = SHAPE.0 as usize;
            const GROW: usize = if SHAPE.1 > SHAPE.0 {
                (SHAPE.1 - SHAPE.0) as usize
            } else {
                0
            };
            // SAFETY: the checks below establish what the operation assumes.
            unsafe {
                let height = m.height(f);
                if height < NEED || height + GROW > 1024 || m.gas < SHAPE.2 {
                    return FAIL;
                }
                m.gas -= SHAPE.2;
                let pc = m.ip;
                let code = $body(m, f, vm);
                if code != CONT {
                    return code;
                }
                m.ip = pc.wrapping_byte_add(1);
                CONT
            }
        })
    };
}

/// Tier 0 handlers by name. `cold_table` maps opcodes to them per fork.
macro_rules! cold_operations {
    ($dispatcher:ident, $($context:tt)*) => {
        $dispatcher! {
            $($context)*;
            Hash => cold!(0x20, hash_op),
            Msize => cold!(0x59, msize),
            General => cold_general,
            Yield => cold_yield,
            Jump => cold_jump,
            JumpI => cold_jumpi,
            Pc => cold_pc,
            Jumpdest => cold!(0x5b, nop),
            Sstore => cold_sstore,
            Push0 => cold_push::<0>,
            Push1 => cold_push::<1>,
            Push2 => cold_push::<2>,
            Push3 => cold_push::<3>,
            Push4 => cold_push::<4>,
            Push5 => cold_push::<5>,
            Push6 => cold_push::<6>,
            Push7 => cold_push::<7>,
            Push8 => cold_push::<8>,
            Push9 => cold_push::<9>,
            Push10 => cold_push::<10>,
            Push11 => cold_push::<11>,
            Push12 => cold_push::<12>,
            Push13 => cold_push::<13>,
            Push14 => cold_push::<14>,
            Push15 => cold_push::<15>,
            Push16 => cold_push::<16>,
            Push17 => cold_push::<17>,
            Push18 => cold_push::<18>,
            Push19 => cold_push::<19>,
            Push20 => cold_push::<20>,
            Push21 => cold_push::<21>,
            Push22 => cold_push::<22>,
            Push23 => cold_push::<23>,
            Push24 => cold_push::<24>,
            Push25 => cold_push::<25>,
            Push26 => cold_push::<26>,
            Push27 => cold_push::<27>,
            Push28 => cold_push::<28>,
            Push29 => cold_push::<29>,
            Push30 => cold_push::<30>,
            Push31 => cold_push::<31>,
            Push32 => cold_push::<32>,
            Dup1 => cold!(0x80, dup::<1>),
            Dup2 => cold!(0x81, dup::<2>),
            Dup3 => cold!(0x82, dup::<3>),
            Dup4 => cold!(0x83, dup::<4>),
            Dup5 => cold!(0x84, dup::<5>),
            Dup6 => cold!(0x85, dup::<6>),
            Dup7 => cold!(0x86, dup::<7>),
            Dup8 => cold!(0x87, dup::<8>),
            Dup9 => cold!(0x88, dup::<9>),
            Dup10 => cold!(0x89, dup::<10>),
            Dup11 => cold!(0x8a, dup::<11>),
            Dup12 => cold!(0x8b, dup::<12>),
            Dup13 => cold!(0x8c, dup::<13>),
            Dup14 => cold!(0x8d, dup::<14>),
            Dup15 => cold!(0x8e, dup::<15>),
            Dup16 => cold!(0x8f, dup::<16>),
            Swap1 => cold!(0x90, swap::<1>),
            Swap2 => cold!(0x91, swap::<2>),
            Swap3 => cold!(0x92, swap::<3>),
            Swap4 => cold!(0x93, swap::<4>),
            Swap5 => cold!(0x94, swap::<5>),
            Swap6 => cold!(0x95, swap::<6>),
            Swap7 => cold!(0x96, swap::<7>),
            Swap8 => cold!(0x97, swap::<8>),
            Swap9 => cold!(0x98, swap::<9>),
            Swap10 => cold!(0x99, swap::<10>),
            Swap11 => cold!(0x9a, swap::<11>),
            Swap12 => cold!(0x9b, swap::<12>),
            Swap13 => cold!(0x9c, swap::<13>),
            Swap14 => cold!(0x9d, swap::<14>),
            Swap15 => cold!(0x9e, swap::<15>),
            Swap16 => cold!(0x9f, swap::<16>),
            Add => cold!(0x01, binary_op::<0x01>),
            Mul => cold!(0x02, binary_op::<0x02>),
            Sub => cold!(0x03, binary_op::<0x03>),
            Div => cold!(0x04, binary_op::<0x04>),
            Sdiv => cold!(0x05, binary_op::<0x05>),
            Mod => cold!(0x06, binary_op::<0x06>),
            Smod => cold!(0x07, binary_op::<0x07>),
            AddMod => cold!(0x08, ternary_op::<0x08>),
            MulMod => cold!(0x09, ternary_op::<0x09>),
            SignExtend => cold!(0x0b, binary_op::<0x0b>),
            Lt => cold!(0x10, binary_op::<0x10>),
            Gt => cold!(0x11, binary_op::<0x11>),
            Slt => cold!(0x12, binary_op::<0x12>),
            Sgt => cold!(0x13, binary_op::<0x13>),
            Eq => cold!(0x14, binary_op::<0x14>),
            IsZero => cold!(0x15, unary_op::<0x15>),
            And => cold!(0x16, binary_op::<0x16>),
            Or => cold!(0x17, binary_op::<0x17>),
            Xor => cold!(0x18, binary_op::<0x18>),
            Not => cold!(0x19, unary_op::<0x19>),
            Byte => cold!(0x1a, binary_op::<0x1a>),
            Shl => cold!(0x1b, binary_op::<0x1b>),
            Shr => cold!(0x1c, binary_op::<0x1c>),
            Sar => cold!(0x1d, binary_op::<0x1d>),
            Clz => cold!(0x1e, unary_op::<0x1e>),
            Pop => cold!(0x50, pop),
            Mload => cold!(0x51, mload),
            Mstore => cold!(0x52, mstore),
            Mstore8 => cold!(0x53, mstore8),
            CallDataLoad => cold!(0x35, calldataload),
            CallDataSize => cold!(0x36, calldatasize),
            CallValue => cold!(0x34, callvalue),
            Caller => cold!(0x33, caller),
            Address => cold!(0x30, address),
            Sload => cold!(0x54, sload),
            Tload => cold!(0x5c, tload),
            Tstore => cold!(0x5d, tstore),
        }
    };
}

#[cfg(feature = "nightly-tco")]
#[path = "threaded.rs"]
mod dispatcher;
#[cfg(not(feature = "nightly-tco"))]
#[path = "sibling.rs"]
mod dispatcher;
pub(in crate::vm) use dispatcher::Handler;

macro_rules! handler_of_kind {
    ($module:ident, $next:ident; $($kind:ident => $op:expr,)*) => {
        pub(in crate::vm) fn handler(kind: K) -> Handler {
            match kind {
                $(K::$kind => dispatcher::$module::$kind,)*
            }
        }
    };
}
operations!(handler_of_kind, handlers, next_scheduled);

/// The handler at the Tier 1 cursor.
#[inline(always)]
unsafe fn next_scheduled(m: &M, _: &Frame<'_>) -> Handler {
    unsafe { (*m.ip).handler }
}

/// The handler for the opcode at the Tier 0 cursor.
#[inline(always)]
unsafe fn next_cold(m: &M, f: &Frame<'_>) -> Handler {
    let pc = m.ip.cast::<u8>();
    // Stable sibling calls may nest, and Tier 0 has no block headers at
    // which to unwind, so every dispatch checks the native stack.
    #[cfg(not(feature = "nightly-tco"))]
    if native_sp() < f.native_floor {
        return dispatcher::cold::Yield;
    }
    if pc >= f.code_end {
        // Past the end of the code the general interpreter executes STOP.
        return dispatcher::cold::General;
    }
    // SAFETY: `pc` is inside the code and the table has 256 entries.
    unsafe { *f.cold_table.add(usize::from(*pc)) }
}

const FORKS: [Fork; 15] = [
    Fork::Frontier,
    Fork::Homestead,
    Fork::Tangerine,
    Fork::Spurious,
    Fork::Byzantium,
    Fork::Constantinople,
    Fork::Petersburg,
    Fork::Istanbul,
    Fork::Berlin,
    Fork::London,
    Fork::Paris,
    Fork::Shanghai,
    Fork::Cancun,
    Fork::Prague,
    Fork::Osaka,
];

/// Opcode handlers for a fork. Opcodes without a fixed shape, and opcodes
/// the fork does not define, go to the general interpreter.
fn cold_table(fork: Fork) -> *const Handler {
    use dispatcher::cold as c;
    static TABLES: std::sync::OnceLock<Vec<[Handler; 256]>> = std::sync::OnceLock::new();
    const PUSH: [Handler; 33] = [
        c::Push0,
        c::Push1,
        c::Push2,
        c::Push3,
        c::Push4,
        c::Push5,
        c::Push6,
        c::Push7,
        c::Push8,
        c::Push9,
        c::Push10,
        c::Push11,
        c::Push12,
        c::Push13,
        c::Push14,
        c::Push15,
        c::Push16,
        c::Push17,
        c::Push18,
        c::Push19,
        c::Push20,
        c::Push21,
        c::Push22,
        c::Push23,
        c::Push24,
        c::Push25,
        c::Push26,
        c::Push27,
        c::Push28,
        c::Push29,
        c::Push30,
        c::Push31,
        c::Push32,
    ];
    const DUP: [Handler; 16] = [
        c::Dup1,
        c::Dup2,
        c::Dup3,
        c::Dup4,
        c::Dup5,
        c::Dup6,
        c::Dup7,
        c::Dup8,
        c::Dup9,
        c::Dup10,
        c::Dup11,
        c::Dup12,
        c::Dup13,
        c::Dup14,
        c::Dup15,
        c::Dup16,
    ];
    const SWAP: [Handler; 16] = [
        c::Swap1,
        c::Swap2,
        c::Swap3,
        c::Swap4,
        c::Swap5,
        c::Swap6,
        c::Swap7,
        c::Swap8,
        c::Swap9,
        c::Swap10,
        c::Swap11,
        c::Swap12,
        c::Swap13,
        c::Swap14,
        c::Swap15,
        c::Swap16,
    ];
    let tables = TABLES.get_or_init(|| {
        FORKS
            .iter()
            .map(|fork| {
                std::array::from_fn(|op| {
                    let op = op as u8;
                    if op == 0x55 {
                        return c::Sstore as Handler;
                    }
                    if super::super::analysis::basic(op, *fork).is_none() {
                        return c::General;
                    }
                    match op {
                        0x20 => c::Hash,
                        0x59 => c::Msize,
                        0x01 => c::Add,
                        0x02 => c::Mul,
                        0x03 => c::Sub,
                        0x04 => c::Div,
                        0x05 => c::Sdiv,
                        0x06 => c::Mod,
                        0x07 => c::Smod,
                        0x08 => c::AddMod,
                        0x09 => c::MulMod,
                        0x0b => c::SignExtend,
                        0x10 => c::Lt,
                        0x11 => c::Gt,
                        0x12 => c::Slt,
                        0x13 => c::Sgt,
                        0x14 => c::Eq,
                        0x15 => c::IsZero,
                        0x16 => c::And,
                        0x17 => c::Or,
                        0x18 => c::Xor,
                        0x19 => c::Not,
                        0x1a => c::Byte,
                        0x1b => c::Shl,
                        0x1c => c::Shr,
                        0x1d => c::Sar,
                        0x1e => c::Clz,
                        0x30 => c::Address,
                        0x33 => c::Caller,
                        0x34 => c::CallValue,
                        0x35 => c::CallDataLoad,
                        0x36 => c::CallDataSize,
                        0x50 => c::Pop,
                        0x51 => c::Mload,
                        0x52 => c::Mstore,
                        0x53 => c::Mstore8,
                        0x54 => c::Sload,
                        0x56 => c::Jump,
                        0x57 => c::JumpI,
                        0x58 => c::Pc,
                        0x5b => c::Jumpdest,
                        0x5c => c::Tload,
                        0x5d => c::Tstore,
                        0x5f..=0x7f => PUSH[usize::from(op - 0x5f)],
                        0x80..=0x8f => DUP[usize::from(op - 0x80)],
                        0x90..=0x9f => SWAP[usize::from(op - 0x90)],
                        _ => c::General,
                    }
                })
            })
            .collect()
    });
    tables[fork as usize].as_ptr()
}

#[inline(always)]
unsafe fn nop(_: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    CONT
}

/// Run one instruction in the general interpreter from the Tier 0 cursor.
#[inline(always)]
unsafe fn cold_general(m: &mut M, f: &mut Frame<'_>, vm: &mut Vm<'_>) -> u32 {
    unsafe {
        cold_sync(m, f);
        match f.step_one(vm) {
            Err(()) => FAIL,
            Ok(Some(exit)) => {
                f.pending = Some(exit);
                DONE
            }
            Ok(None) => {
                m.gas = f.gas;
                m.sp = f.stack.base().add(f.stack.len()).sub(1);
                m.t = load(m.sp);
                m.ip = f.code_start.wrapping_add(f.pc).cast();
                CONT
            }
        }
    }
}
/// Write the machine state back to the frame.
#[inline(always)]
unsafe fn cold_sync(m: &mut M, f: &mut Frame<'_>) {
    unsafe {
        m.sp.write(m.t);
        let height = m.height(f);
        f.stack.set_len(height);
        f.gas = m.gas;
        f.pc = m.ip.cast::<u8>().offset_from(f.code_start) as usize;
    }
}
#[inline(always)]
unsafe fn cold_yield(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe { cold_sync(m, f) };
    YIELD
}
#[inline(always)]
unsafe fn cold_pc(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        if m.height(f) >= 1024 || m.gas < 2 {
            return FAIL;
        }
        m.gas -= 2;
        let pc = m.ip.cast::<u8>();
        m.push(U256::from(pc.offset_from(f.code_start) as usize));
        m.ip = pc.add(1).cast();
        CONT
    }
}
#[inline(always)]
unsafe fn cold_sstore(m: &mut M, f: &mut Frame<'_>, vm: &mut Vm<'_>) -> u32 {
    unsafe {
        let pc = m.ip;
        let code = sstore_op(m, f, vm);
        if code == CONT {
            m.ip = pc.wrapping_byte_add(1);
        }
        code
    }
}
#[inline(always)]
unsafe fn cold_push<const N: usize>(m: &mut M, f: &mut Frame<'_>, vm: &mut Vm<'_>) -> u32 {
    unsafe {
        let pc = m.ip.cast::<u8>();
        // The fast path reads 32 bytes after the opcode whatever the width.
        if (f.code_end as usize) - (pc as usize) < 33 {
            return cold_general(m, f, vm);
        }
        let gas = if N == 0 { 2 } else { 3 };
        if m.height(f) >= 1024 || m.gas < gas {
            return FAIL;
        }
        m.gas -= gas;
        let value = if N == 0 {
            U256::ZERO
        } else {
            crate::word::shr(load_be(pc.add(1)), U256::from(8 * (32 - N)))
        };
        m.push(value);
        m.ip = pc.add(1 + N).cast();
        CONT
    }
}
/// Land a Tier 0 jump, counting it towards promotion.
#[inline(always)]
unsafe fn cold_land(m: &mut M, f: &mut Frame<'_>, target: U256) -> u32 {
    let [pc, a, b, c] = *target.as_limbs();
    if a | b | c != 0 || pc > u32::MAX as u64 {
        return FAIL;
    }
    let pc = pc as usize;
    if !f.valid_jump(pc) {
        return FAIL;
    }
    m.ip = f.code_start.wrapping_add(pc).cast();
    if f.ready_for_tier(pc) {
        unsafe { cold_sync(m, f) };
        return PROMOTE;
    }
    CONT
}
#[inline(always)]
unsafe fn cold_jump(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        if m.height(f) < 1 || m.gas < 8 {
            return FAIL;
        }
        m.gas -= 8;
        let target = m.t;
        m.drop_words(1);
        cold_land(m, f, target)
    }
}
#[inline(always)]
unsafe fn cold_jumpi(m: &mut M, f: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        if m.height(f) < 2 || m.gas < 10 {
            return FAIL;
        }
        m.gas -= 10;
        let target = m.t;
        let condition = load(m.sp.sub(1));
        m.drop_words(2);
        if is_zero(condition) {
            m.ip = m.ip.wrapping_byte_add(1);
            return CONT;
        }
        cold_land(m, f, target)
    }
}

/// Current native stack pointer, or a close approximation of it.
#[cfg(not(feature = "nightly-tco"))]
#[inline(always)]
fn native_sp() -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        let sp: usize;
        // SAFETY: reads a register and touches neither memory nor flags.
        unsafe {
            std::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags));
        }
        sp
    }
    #[cfg(target_arch = "aarch64")]
    {
        let sp: usize;
        // SAFETY: as above.
        unsafe {
            std::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack, preserves_flags));
        }
        sp
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        #[inline(never)]
        fn probe() -> usize {
            let marker = 0u8;
            std::hint::black_box(&marker) as *const u8 as usize
        }
        probe()
    }
}

/// Run the frame's schedule from its saved cursor up to the next exit.
pub(super) fn run(f: &mut Frame<'_>, vm: &mut Vm<'_>) -> EvmResult<Exit> {
    loop {
        #[cfg(not(feature = "nightly-tco"))]
        {
            f.native_floor = native_sp().saturating_sub(NATIVE_STACK_BUDGET);
        }
        // SAFETY: the frame holds its schedule alive, `ip` names an operation
        // boundary, and the stack holds `len` initialized words above a
        // sentinel.
        let code = unsafe {
            let sp = f.stack.base().add(f.stack.len()).sub(1);
            let m = M {
                ip: f.items.add(f.ip as usize),
                sp,
                gas: f.gas,
                t: load(sp),
            };
            let first = next_scheduled(&m, f);
            dispatcher::enter(first, m, f, vm)
        };
        match code {
            DONE => return Ok(f.pending.take().expect("exit recorded by step")),
            YIELD => continue,
            _ => return Err(()),
        }
    }
}

/// Run raw bytecode from the frame's `pc` in Tier 0. Returns `None` when the
/// frame has earned promotion and is parked on a JUMPDEST.
pub(super) fn run_cold(f: &mut Frame<'_>, vm: &mut Vm<'_>) -> EvmResult<Option<Exit>> {
    f.cold_table = cold_table(vm.fork);
    loop {
        #[cfg(not(feature = "nightly-tco"))]
        {
            f.native_floor = native_sp().saturating_sub(NATIVE_STACK_BUDGET);
        }
        // SAFETY: the code bounds and handler table are set, and the stack
        // holds `len` initialized words above a sentinel.
        let code = unsafe {
            let sp = f.stack.base().add(f.stack.len()).sub(1);
            let m = M {
                ip: f.code_start.wrapping_add(f.pc).cast(),
                sp,
                gas: f.gas,
                t: load(sp),
            };
            let first = next_cold(&m, f);
            dispatcher::enter(first, m, f, vm)
        };
        match code {
            DONE => return Ok(Some(f.pending.take().expect("exit recorded by step"))),
            PROMOTE => return Ok(None),
            YIELD => continue,
            _ => return Err(()),
        }
    }
}

/// Execute the identical scheduled operation bodies one dispatch at a time.
/// Source spans exist only in schedules built for this replay.
pub(super) fn profile(f: &mut Frame<'_>, vm: &mut Vm<'_>) -> EvmResult<Exit> {
    macro_rules! run_kind {
        ($m:ident, $kind:ident; $($k:ident => $op:expr,)*) => {
            match $kind { $(K::$k => $op(&mut $m, f, vm),)* }
        }
    }
    unsafe {
        let sp = f.stack.base().add(f.stack.len()).sub(1);
        let mut machine = M {
            ip: f.items.add(f.ip as usize),
            sp,
            t: load(sp),
            gas: f.gas,
        };
        loop {
            let ip = machine.ip.offset_from(f.items) as usize;
            let kind = f.schedule.as_ref().unwrap().kinds[ip];
            if kind == K::Land
                && !f.known_region(machine.arg() as usize)
                && f.needs_proof(machine.arg() as usize)
            {
                vm.cache.recorder().proof();
            }
            if matches!(kind, K::Jump | K::JumpI)
                && (kind == K::Jump || !is_zero(load(machine.sp.sub(1))))
            {
                if let Ok(pc) = usize::try_from(machine.t) {
                    if f.schedule.as_ref().unwrap().target(pc).is_none()
                        && f.schedule.as_ref().unwrap().partial
                        && !f.known_region(pc)
                        && f.needs_proof(pc)
                    {
                        vm.cache.recorder().proof();
                    }
                }
            }
            vm.cache.recorder().scheduled(kind);
            let result = if kind == K::Step {
                step_mode::<2>(&mut machine, f, vm)
            } else {
                operations!(run_kind, machine, kind)
            };
            match result {
                CONT => (),
                DONE => return Ok(f.pending.take().expect("profiled frame exit")),
                _ => return Err(()),
            }
        }
    }
}
