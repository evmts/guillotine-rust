//! Tier 1 execution of a dispatch schedule.
//!
//! Machine state lives in locals: the stream cursor, the stack pointer, the
//! gas counter and the top stack word. `sp` addresses the home slot of the
//! cached top word. That slot is stale until the word is spilled. Words below
//! it are current. An empty stack parks `sp` on the sentinel slot.
//!
//! Each operation is one always-inlined function. The stable build inlines
//! them into a single dispatch loop. The `nightly-tco` build wraps each in a
//! `preserve_none` handler that tail-calls its successor, passing the
//! machine state in registers.
use super::analysis::{K, Word};
use super::*;
use crate::word::{eq, is_zero, lt};

pub(in crate::vm) struct M {
    ip: *const Word,
    sp: *mut U256,
    gas: u64,
    t: U256,
}

/// Position of the operand relative to the first word of an operation.
const OPERAND: usize = cfg!(feature = "nightly-tco") as usize;

const CONT: u32 = 0;
const FAIL: u32 = 1;
const DONE: u32 = 2;

impl M {
    #[inline(always)]
    unsafe fn word(&self) -> u64 {
        unsafe { (*self.ip.add(OPERAND)).raw }
    }
    #[inline(always)]
    unsafe fn arg(&self) -> u32 {
        unsafe { (self.word() >> 32) as u32 }
    }
    #[inline(always)]
    unsafe fn advance(&mut self, kind: K) -> u32 {
        unsafe {
            self.ip = self.ip.add(1 + (OPERAND & kind.has_operand() as usize));
        }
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
            self.t = self.sp.read();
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
    unsafe fn jump_dynamic(&mut self, f: &Frame<'_>, target: U256) -> u32 {
        let [pc, a, b, c] = *target.as_limbs();
        if a | b | c != 0 || pc >= f.jump_len as u64 {
            return FAIL;
        }
        unsafe {
            let ip = *f.jump_table.add(pc as usize);
            if ip == u32::MAX {
                return FAIL;
            }
            self.ip = f.items.add(ip as usize);
        }
        CONT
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
        m.gas -= gas;
        m.advance(K::Hdr)
    }
}

/// Run one instruction in the general interpreter with the frame in sync.
#[inline(always)]
unsafe fn step(m: &mut M, f: &mut Frame<'_>, vm: &mut Vm<'_>) -> u32 {
    unsafe {
        let pc = m.arg() as usize;
        m.advance(K::Step);
        m.sp.write(m.t);
        let height = m.height(f);
        f.stack.set_len(height);
        f.gas = m.gas;
        f.pc = pc;
        f.ip = m.ip.offset_from(f.items) as u32;
        match f.step_one(vm) {
            Err(()) => FAIL,
            Ok(Some(exit)) => {
                f.pending = Some(exit);
                DONE
            }
            Ok(None) => {
                m.gas = f.gas;
                m.sp = f.stack.base().add(f.stack.len()).sub(1);
                m.t = m.sp.read();
                CONT
            }
        }
    }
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
        let condition = m.sp.sub(1).read();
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
        let (a, b) = (m.t, m.sp.sub(1).read());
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
        let value = if N == 1 { m.t } else { m.sp.sub(N - 1).read() };
        m.push(value);
        m.advance(K::Dup1)
    }
}
#[inline(always)]
unsafe fn swap<const N: usize>(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let slot = m.sp.sub(N);
        let value = slot.read();
        slot.write(m.t);
        m.t = value;
        m.advance(K::Swap1)
    }
}

#[inline(always)]
unsafe fn binary_op<const OP: u8>(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        m.sp = m.sp.sub(1);
        m.t = binary(OP, m.t, m.sp.read());
        m.advance(K::Add)
    }
}
#[inline(always)]
unsafe fn ternary_op<const OP: u8>(m: &mut M, _: &mut Frame<'_>, _: &mut Vm<'_>) -> u32 {
    unsafe {
        let b = m.sp.sub(1).read();
        let modulus = m.sp.sub(2).read();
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
        store_be(p, m.sp.sub(1).read());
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
        p.write(m.sp.sub(1).read().as_limbs()[0] as u8);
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

/// The operation table, handed to whichever dispatcher this build uses.
macro_rules! operations {
    ($dispatcher:ident) => {
        $dispatcher! {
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
        }
    };
}

#[cfg(not(feature = "nightly-tco"))]
macro_rules! dispatch_loop {
    ($($kind:ident => $op:expr,)*) => {
        unsafe fn dispatch(mut m: M, f: &mut Frame<'_>, vm: &mut Vm<'_>) -> u32 {
            loop {
                // SAFETY: the analyzer writes a valid operation into the low
                // byte of every word, and every path ends in a `Step` exit.
                let code = unsafe {
                    let kind: K = std::mem::transmute((*m.ip).raw as u8);
                    match kind {
                        $(K::$kind => $op(&mut m, f, vm),)*
                    }
                };
                if code != CONT {
                    return code;
                }
            }
        }
    };
}
#[cfg(not(feature = "nightly-tco"))]
operations!(dispatch_loop);

#[cfg(feature = "nightly-tco")]
#[path = "threaded.rs"]
mod threaded;
#[cfg(feature = "nightly-tco")]
use threaded::dispatch;
#[cfg(feature = "nightly-tco")]
pub(in crate::vm) use threaded::{Handler, handler};

/// Run the frame's schedule from its saved cursor up to the next exit.
pub(super) fn run(f: &mut Frame<'_>, vm: &mut Vm<'_>) -> EvmResult<Exit> {
    // SAFETY: the frame holds its schedule alive, `ip` names an operation
    // boundary, and the stack holds `len` initialized words above a sentinel.
    let code = unsafe {
        let sp = f.stack.base().add(f.stack.len()).sub(1);
        let m = M {
            ip: f.items.add(f.ip as usize),
            sp,
            gas: f.gas,
            t: sp.read(),
        };
        dispatch(m, f, vm)
    };
    if code == DONE {
        Ok(f.pending.take().expect("exit recorded by step"))
    } else {
        Err(())
    }
}
