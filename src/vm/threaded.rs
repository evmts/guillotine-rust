use super::*;

// A materialized frame has all its words in the stack allocation. Arithmetic
// and PUSH handlers keep the top word in the dispatch arguments until another
// instruction requires the whole stack. Lower slots remain in the frame.
type Handler = extern "rust-preserve-none" fn(
    &mut Frame,
    &mut Vm,
    Option<&Schedule>,
    U256,
    bool,
) -> EvmResult<Exit>;

const fn table() -> [Handler; 256] {
    let mut table = [general as Handler; 256];
    macro_rules! binary_ops {
        ($($op:literal),*)=>{$(table[$op]=binary_handler::<$op>;)*}
    }
    binary_ops!(
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0b, 0x10, 0x11, 0x12, 0x13, 0x14, 0x16, 0x17,
        0x18, 0x1a, 0x1b, 0x1c, 0x1d
    );
    table[0x15] = unary_handler::<0x15>;
    table[0x19] = unary_handler::<0x19>;
    table[0x1e] = unary_handler::<0x1e>;
    let mut op = 0x5f;
    while op <= 0x7f {
        table[op] = push_handler;
        op += 1;
    }
    table
}
static HANDLERS: [Handler; 256] = table();

pub(super) fn dispatch(f: &mut Frame, vm: &mut Vm, s: Option<&Schedule>) -> EvmResult<Exit> {
    next(f, vm, s, U256::ZERO, false)
}

extern "rust-preserve-none" fn next(
    f: &mut Frame,
    vm: &mut Vm,
    s: Option<&Schedule>,
    tos: U256,
    cached: bool,
) -> EvmResult<Exit> {
    if let Some(schedule) = s {
        if let Some(block) = schedule.block(f.pc) {
            if cached {
                f.push(tos)?;
            }
            f.hot(schedule, block)?;
            become next(f, vm, s, U256::ZERO, false);
        }
    }
    let opcode = f.code.get(f.pc).copied().unwrap_or(0);
    let handler = HANDLERS[opcode as usize];
    become handler(f, vm, s, tos, cached);
}

extern "rust-preserve-none" fn general(
    f: &mut Frame,
    vm: &mut Vm,
    s: Option<&Schedule>,
    tos: U256,
    cached: bool,
) -> EvmResult<Exit> {
    if cached {
        f.push(tos)?;
    }
    match f.step(vm, false)? {
        Some(result) => Ok(result),
        None => become next(f, vm, s, U256::ZERO, false),
    }
}

extern "rust-preserve-none" fn push_handler(
    f: &mut Frame,
    vm: &mut Vm,
    s: Option<&Schedule>,
    tos: U256,
    cached: bool,
) -> EvmResult<Exit> {
    let op = f.code[f.pc];
    if op == 0x5f && vm.fork < Fork::Shanghai {
        return Err(());
    }
    if cached {
        f.push(tos)?;
    }
    if f.stack.len() == 1024 {
        return Err(());
    }
    let len = push_len(op);
    f.charge(if len == 0 { 2 } else { 3 })?;
    let value = immediate(&f.code, f.pc + 1, len);
    f.pc += 1 + len;
    become next(f, vm, s, value, true);
}

extern "rust-preserve-none" fn binary_handler<const OP: u8>(
    f: &mut Frame,
    vm: &mut Vm,
    s: Option<&Schedule>,
    tos: U256,
    cached: bool,
) -> EvmResult<Exit> {
    if (0x1b..=0x1d).contains(&OP) && vm.fork < Fork::Constantinople {
        return Err(());
    }
    f.charge(if matches!(OP, 0x02 | 0x04..=0x07 | 0x0b) {
        5
    } else {
        3
    })?;
    let a = if cached { tos } else { f.pop()? };
    let value = binary(OP, a, f.pop()?);
    f.pc += 1;
    become next(f, vm, s, value, true);
}

extern "rust-preserve-none" fn unary_handler<const OP: u8>(
    f: &mut Frame,
    vm: &mut Vm,
    s: Option<&Schedule>,
    tos: U256,
    cached: bool,
) -> EvmResult<Exit> {
    if OP == 0x1e && vm.fork < Fork::Osaka {
        return Err(());
    }
    f.charge(if OP == 0x1e { 5 } else { 3 })?;
    let a = if cached { tos } else { f.pop()? };
    f.pc += 1;
    become next(f, vm, s, unary(OP, a), true);
}

use super::analysis::{DispatchItem, Operation};

pub(in crate::vm) type HotHandler =
    extern "rust-preserve-none" fn(&mut VerifiedBlock, &[DispatchItem]) -> EvmResult<()>;

// Each compiled block contains [header, handler, operand, ..., end].
// Only the analyzer writes the immutable schedule. Handler words are never
// cast through integers, preserving function pointer type and provenance.
pub(super) fn hot_block(block: &mut VerifiedBlock, words: &[DispatchItem]) -> EvmResult<()> {
    let first = unsafe { words[0].handler };
    first(block, words)
}

pub(in crate::vm) extern "rust-preserve-none" fn hot_end(
    _: &mut VerifiedBlock,
    _: &[DispatchItem],
) -> EvmResult<()> {
    Ok(())
}

macro_rules! next_hot {
    ($block:expr,$words:expr) => {{
        let remaining = &$words[2..];
        // The final instruction is followed by a one-word end handler.
        let next = unsafe { remaining[0].handler };
        become next($block, remaining)
    }};
}

#[inline(always)]
fn operand(words: &[DispatchItem]) -> Operation {
    // A non-end handler always receives its own immutable operand at index 1.
    unsafe { words[1].operation }
}

extern "rust-preserve-none" fn hot_pop(
    block: &mut VerifiedBlock,
    words: &[DispatchItem],
) -> EvmResult<()> {
    let count = usize::from(operand(words).count);
    unsafe {
        block.top = block.top.sub(count);
    }
    next_hot!(block, words)
}

extern "rust-preserve-none" fn hot_branch(
    block: &mut VerifiedBlock,
    words: &[DispatchItem],
) -> EvmResult<()> {
    unsafe {
        block.static_branch(operand(words))?;
    }
    next_hot!(block, words)
}

extern "rust-preserve-none" fn hot_mask160(
    block: &mut VerifiedBlock,
    words: &[DispatchItem],
) -> EvmResult<()> {
    unsafe {
        let [a, b, c, _] = *block.fast_pop().as_limbs();
        block.fast_push(U256::from_limbs([a, b, c & u64::from(u32::MAX), 0]));
    }
    next_hot!(block, words)
}

#[inline(always)]
fn literal(block: &VerifiedBlock, item: Operation) -> U256 {
    if item.count == 0 {
        block.schedule.immediates[item.arg as usize]
    } else {
        U256::from(item.arg)
    }
}

extern "rust-preserve-none" fn hot_push(
    block: &mut VerifiedBlock,
    words: &[DispatchItem],
) -> EvmResult<()> {
    let v = literal(block, operand(words));
    unsafe {
        block.fast_push(v);
    }
    next_hot!(block, words)
}
extern "rust-preserve-none" fn hot_push_binary(
    block: &mut VerifiedBlock,
    words: &[DispatchItem],
) -> EvmResult<()> {
    let op = operand(words);
    let value = literal(block, op);
    unsafe {
        let b = block.fast_pop();
        block.fast_push(binary(op.pair, value, b));
    }
    next_hot!(block, words)
}
extern "rust-preserve-none" fn hot_pair(
    block: &mut VerifiedBlock,
    words: &[DispatchItem],
) -> EvmResult<()> {
    let op = operand(words);
    let value = literal(block, op);
    unsafe {
        block.fast_op(op.op, value)?;
        block.fast_op(op.pair, value)?;
    }
    next_hot!(block, words)
}
extern "rust-preserve-none" fn hot_single<const OP: u8>(
    block: &mut VerifiedBlock,
    words: &[DispatchItem],
) -> EvmResult<()> {
    let op = operand(words);
    // DUP and SWAP use their opcode to select the affected stack depth.
    let id = if OP == 0xff { op.op } else { OP };
    unsafe {
        block.fast_op(id, U256::from(op.arg))?;
    }
    next_hot!(block, words)
}

const fn singles() -> [HotHandler; 256] {
    let mut table = [hot_single::<0xff> as HotHandler; 256];
    macro_rules! bind {
        ($($op:literal),*)=>{$(table[$op]=hot_single::<$op>;)*}
    }
    bind!(
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0b, 0x10, 0x11, 0x12, 0x13, 0x14,
        0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x51, 0x52, 0x53, 0x56, 0x57,
        0x58, 0x5b
    );
    table
}
static SINGLES: [HotHandler; 256] = singles();

pub(in crate::vm) fn hot_handler(op: Operation) -> HotHandler {
    if op.op == 0x50 {
        hot_pop
    } else if matches!(op.pair, 0x56 | 0x57) || op.tail == 0x57 {
        hot_branch
    } else if op.tail == 0x16 {
        hot_mask160
    } else if (0x5f..=0x7f).contains(&op.op) {
        if op.pair == 0 {
            hot_push
        } else {
            hot_push_binary
        }
    } else if op.pair != 0 {
        hot_pair
    } else {
        SINGLES[op.op as usize]
    }
}
