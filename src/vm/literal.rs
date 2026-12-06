//! Constant evaluation of small straight-line memory initializers.
use super::{
    analysis::{basic, immediate, push_len},
    frame::memory_region,
};
use crate::Fork;
use alloy_primitives::U256;

pub(super) struct LiteralExit {
    pub gas: u64,
    pub output: Vec<u8>,
    pub success: bool,
}

impl LiteralExit {
    pub fn analyze(code: &[u8], fork: Fork) -> Option<Self> {
        if code.len() > 128 || !matches!(code.last(), Some(0xf3 | 0xfd)) {
            return None;
        }
        let mut stack = [U256::ZERO; 16];
        let mut height = 0;
        let mut memory = Vec::new();
        let mut gas = u64::MAX;
        let mut pc = 0;
        while pc < code.len() {
            let op = code[pc];
            pc += 1;
            match op {
                0x5f..=0x7f if height < stack.len() => {
                    gas -= basic(op, fork)?.2;
                    let width = push_len(op);
                    stack[height] = immediate(code, pc, width);
                    pc += width;
                    height += 1;
                }
                0x52 | 0x53 if height >= 2 => {
                    gas -= 3;
                    let offset = stack[height - 1];
                    let value = stack[height - 2];
                    height -= 2;
                    // Bound compiler memory usage independently of the gas limit.
                    if offset > U256::from(1024) {
                        return None;
                    }
                    let len = if op == 0x52 { 32 } else { 1 };
                    let r = memory_region(&mut memory, &mut gas, offset, U256::from(len)).ok()?;
                    if op == 0x52 {
                        memory[r].copy_from_slice(&value.to_be_bytes::<32>());
                    } else {
                        memory[r.start] = value.as_limbs()[0] as u8;
                    }
                }
                0xf3 | 0xfd if height >= 2 && (op == 0xf3 || fork >= Fork::Byzantium) => {
                    let (offset, len) = (stack[height - 1], stack[height - 2]);
                    if !len.is_zero() && (offset > U256::from(1024) || len > U256::from(1024)) {
                        return None;
                    }
                    let r = memory_region(&mut memory, &mut gas, offset, len).ok()?;
                    return Some(Self {
                        gas: u64::MAX - gas,
                        output: memory[r].to_vec(),
                        success: op == 0xf3,
                    });
                }
                _ => return None,
            }
        }
        None
    }
}
