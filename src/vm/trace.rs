//! Diagnostic state for one synchronous transaction replay.
use super::analysis::{K, basic};
use crate::Fork;
use alloy_primitives::{Address, U256, map::HashMap};
use serde_json::{Value, json};
use std::{
    io::{self, Write},
    time::Duration,
};

pub struct Recorder {
    writer: Option<Box<dyn Write + Send>>,
    error: Option<io::Error>,
    steps: u64,
    opcodes: [u64; 256],
    history: u32,
    trigrams: HashMap<u32, u64>,
    fusions: HashMap<&'static str, u64>,
    precompiles: std::collections::BTreeMap<String, u64>,
    raw_ops: u64,
    dispatches: u64,
    promotions: u64,
    blocks: u64,
    compilation: Duration,
    proofs: u64,
}

impl Recorder {
    pub fn profile() -> Self {
        Self {
            writer: None,
            error: None,
            steps: 0,
            opcodes: [0; 256],
            history: 0,
            trigrams: HashMap::default(),
            fusions: HashMap::default(),
            precompiles: Default::default(),
            raw_ops: 0,
            dispatches: 0,
            promotions: 0,
            blocks: 0,
            compilation: Duration::ZERO,
            proofs: 0,
        }
    }
    pub fn steps(writer: Box<dyn Write + Send>) -> Self {
        Self {
            writer: Some(writer),
            ..Self::profile()
        }
    }
    pub fn is_step_trace(&self) -> bool {
        self.writer.is_some()
    }
    pub fn step_count(&self) -> u64 {
        self.steps
    }
    pub fn finish_steps(&mut self, summary: &Value) -> io::Result<()> {
        if let Some(err) = self.error.take() {
            return Err(err);
        }
        let out = self.writer.as_mut().expect("step trace writer");
        serde_json::to_writer(&mut *out, summary)?;
        out.write_all(b"\n")?;
        out.flush()
    }
    pub(super) fn step(
        &mut self,
        pc: usize,
        op: u8,
        gas: u64,
        depth: u16,
        stack: &[U256],
        memory: usize,
        refund: i64,
        fork: Fork,
    ) {
        if self.error.is_some() {
            return;
        }
        let cost = basic(op, fork).map(|shape| shape.2).unwrap_or(match op {
            0x32 | 0x38 | 0x3a | 0x3d | 0x41..=0x46 | 0x48 | 0x4a | 0x59 | 0x5a => 2,
            0x40 => 20,
            0x47 => 5,
            0x49 => 3,
            _ => 0,
        });
        let record = json!({"step":self.steps, "pc":pc,"op":op,"opName":name(op,fork),"gas":gas,"gasCost":cost,
            "depth":depth+1,"stack":stack.iter().map(|v| format!("{v:#x}")).collect::<Vec<_>>(),
            "memSize":memory, "refund":refund.max(0) as u64, "tier":0});
        self.steps += 1;
        let out = self.writer.as_mut().expect("step trace writer");
        self.error = serde_json::to_writer(&mut *out, &record)
            .map_err(io::Error::from)
            .and_then(|_| out.write_all(b"\n"))
            .err();
    }
    pub(super) fn opcode(&mut self, op: u8) {
        // Undefined bytes share the canonical INVALID mnemonic in both
        // histograms. Step traces still carry the original byte.
        let op = if NAMES[usize::from(op)] == "INVALID" {
            0xfe
        } else {
            op
        };
        self.steps += 1;
        self.opcodes[usize::from(op)] += 1;
        self.history = ((self.history << 8) | u32::from(op)) & 0xffffff;
        if self.steps >= 3 {
            *self.trigrams.entry(self.history).or_default() += 1;
        }
    }
    pub(super) fn raw(&mut self) {
        self.raw_ops += 1;
        self.dispatches += 1;
    }
    pub(super) fn literal(&mut self, success: bool) {
        self.dispatches += 1;
        let name = if success {
            "LITERAL_RETURN"
        } else {
            "LITERAL_REVERT"
        };
        *self.fusions.entry(name).or_default() += 1;
    }
    pub(super) fn scheduled(&mut self, kind: K) {
        self.dispatches += 1;
        if let Some(name) = fusion_name(kind) {
            *self.fusions.entry(name).or_default() += 1;
        }
    }
    pub(super) fn precompile(&mut self, addr: Address) {
        let bytes = addr.as_slice();
        let id = u16::from_be_bytes([bytes[18], bytes[19]]);
        *self.precompiles.entry(format!("0x{id:02x}")).or_default() += 1;
    }
    pub(super) fn compiled(&mut self, blocks: usize, elapsed: Duration) {
        self.blocks += blocks as u64;
        self.compilation += elapsed;
    }
    pub(super) fn proof(&mut self) {
        self.proofs += 1;
    }
    pub(super) fn promotion(&mut self) {
        self.promotions += 1;
    }
    pub fn counters(&self, fork: Fork) -> Value {
        let table = &self.opcodes;
        let ranked = |mut v: Vec<(String, u64)>| {
            v.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            v
        };
        json!({
            "total_evm_ops":self.steps,"total_dispatches":self.dispatches,
            "tier0_ops":self.raw_ops,"tier1_ops":self.steps-self.raw_ops,"tier_promotions":self.promotions,
            "blocks_compiled":self.blocks,"compile_ns":self.compilation.as_nanos() as u64,"jumpdest_proofs":self.proofs,
            "sload_count":table[0x54],"sstore_count":table[0x55],"tload_count":table[0x5c],"tstore_count":table[0x5d],
            "keccak_count":table[0x20],"call_count":table[0xf1]+table[0xf2]+table[0xf4]+table[0xfa],
            "create_count":table[0xf0]+table[0xf5],"log_count":table[0xa0..=0xa4].iter().sum::<u64>(),
            "precompile_calls":self.precompiles,
            "top_opcodes":ranked((0..=255u8).filter(|&op|table[op as usize]>0).map(|op|(name(op,fork).into(),table[op as usize])).collect()),
            "top_fusions":ranked(self.fusions.iter().map(|(&k,&v)|(k.into(),v)).collect()),
            "top_trigrams":ranked(self.trigrams.iter().map(|(&k,&v)|(format!("{},{},{}",name((k>>16) as u8,fork),
                name((k>>8) as u8,fork),name(k as u8,fork)),v)).collect()),
        })
    }
}

fn fusion_name(k: K) -> Option<&'static str> {
    Some(match k {
        K::PushRun => "MULTI_PUSH",
        K::DupImmLtJump => "DUP_PUSH_LT_PUSH_JUMPI",
        K::DupImmGtJump => "DUP_PUSH_GT_PUSH_JUMPI",
        K::DupImmEqJump => "DUP_PUSH_EQ_PUSH_JUMPI",
        K::ConstDupAddMod => "PUSH_DUP_DUP_ADDMOD",
        K::ConstDupMulMod => "PUSH_DUP_DUP_MULMOD",
        K::ConstSwapAddMod => "PUSH_SWAP2_ADDMOD",
        K::ConstSwapMulMod => "PUSH_SWAP2_MULMOD",
        K::Countdown => "SWAP_PUSH_SWAP1_SUB_DUP1_SWAP_SWAP1_PUSH_JUMPI",
        K::PushXor | K::WideXor => "PUSH_XOR",
        K::WideAdd => "PUSH_WIDE_ADD",
        K::WideOr => "PUSH_WIDE_OR",
        K::WideAnd => "PUSH_WIDE_AND",
        K::DupShiftXor => "DUP1_PUSH_SHIFT_XOR",
        K::LoadSar => "MLOAD_PUSH_SAR",
        K::DupAddLoad => "DUP_ADD_MLOAD",
        K::DupSwapMul => "DUP1_SWAP2_MUL",
        K::DupSwapAdd => "DUP1_SWAP2_ADD",
        K::ConstDiv => "PUSH_SWAP1_DIV",
        K::DupLtJump => "DUP_DUP_LT_PUSH_JUMPI",
        K::DupGtJump => "DUP_DUP_GT_PUSH_JUMPI",
        K::DupEqJump => "DUP_DUP_EQ_PUSH_JUMPI",
        K::IszeroJumpI => "ISZERO_PUSH_JUMPI",
        K::LtJumpI => "LT_PUSH_JUMPI",
        K::GtJumpI => "GT_PUSH_JUMPI",
        K::EqJumpI => "EQ_PUSH_JUMPI",
        K::JumpS => "PUSH_JUMP",
        K::JumpIS => "PUSH_JUMPI",
        K::PopN => "MULTI_POP",
        K::Nip => "SWAP1_POP",
        K::Mask160 => "AND_MASK160",
        K::PushAdd => "PUSH_ADD",
        K::PushSub => "PUSH_SUB",
        K::PushMul => "PUSH_MUL",
        K::PushDiv => "PUSH_DIV",
        K::PushAnd => "PUSH_AND",
        K::PushOr => "PUSH_OR",
        K::PushShl => "PUSH_SHL",
        K::PushShr => "PUSH_SHR",
        K::PushLt => "PUSH_LT",
        K::PushGt => "PUSH_GT",
        K::PushEq => "PUSH_EQ",
        K::PushMload => "PUSH_MLOAD",
        K::PushMstore => "PUSH_MSTORE",
        _ => return None,
    })
}

fn name(op: u8, fork: Fork) -> &'static str {
    if op == 0x44 && fork < Fork::Paris {
        return "DIFFICULTY";
    }
    NAMES[op as usize]
}
#[rustfmt::skip]
const NAMES: [&str; 256] = [
    "STOP", "ADD", "MUL", "SUB", "DIV", "SDIV", "MOD", "SMOD",
    "ADDMOD", "MULMOD", "EXP", "SIGNEXTEND", "INVALID", "INVALID", "INVALID", "INVALID",
    "LT", "GT", "SLT", "SGT", "EQ", "ISZERO", "AND", "OR",
    "XOR", "NOT", "BYTE", "SHL", "SHR", "SAR", "CLZ", "INVALID",
    "KECCAK256", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID",
    "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID",
    "ADDRESS", "BALANCE", "ORIGIN", "CALLER", "CALLVALUE", "CALLDATALOAD", "CALLDATASIZE", "CALLDATACOPY",
    "CODESIZE", "CODECOPY", "GASPRICE", "EXTCODESIZE", "EXTCODECOPY", "RETURNDATASIZE", "RETURNDATACOPY", "EXTCODEHASH",
    "BLOCKHASH", "COINBASE", "TIMESTAMP", "NUMBER", "PREVRANDAO", "GASLIMIT", "CHAINID", "SELFBALANCE",
    "BASEFEE", "BLOBHASH", "BLOBBASEFEE", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID",
    "POP", "MLOAD", "MSTORE", "MSTORE8", "SLOAD", "SSTORE", "JUMP", "JUMPI",
    "PC", "MSIZE", "GAS", "JUMPDEST", "TLOAD", "TSTORE", "MCOPY", "PUSH0",
    "PUSH1", "PUSH2", "PUSH3", "PUSH4", "PUSH5", "PUSH6", "PUSH7", "PUSH8",
    "PUSH9", "PUSH10", "PUSH11", "PUSH12", "PUSH13", "PUSH14", "PUSH15", "PUSH16",
    "PUSH17", "PUSH18", "PUSH19", "PUSH20", "PUSH21", "PUSH22", "PUSH23", "PUSH24",
    "PUSH25", "PUSH26", "PUSH27", "PUSH28", "PUSH29", "PUSH30", "PUSH31", "PUSH32",
    "DUP1", "DUP2", "DUP3", "DUP4", "DUP5", "DUP6", "DUP7", "DUP8",
    "DUP9", "DUP10", "DUP11", "DUP12", "DUP13", "DUP14", "DUP15", "DUP16",
    "SWAP1", "SWAP2", "SWAP3", "SWAP4", "SWAP5", "SWAP6", "SWAP7", "SWAP8",
    "SWAP9", "SWAP10", "SWAP11", "SWAP12", "SWAP13", "SWAP14", "SWAP15", "SWAP16",
    "LOG0", "LOG1", "LOG2", "LOG3", "LOG4", "INVALID", "INVALID", "INVALID",
    "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID",
    "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID",
    "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID",
    "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID",
    "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID",
    "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID",
    "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID",
    "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID",
    "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID", "INVALID",
    "CREATE", "CALL", "CALLCODE", "RETURN", "DELEGATECALL", "CREATE2", "INVALID", "INVALID",
    "INVALID", "INVALID", "STATICCALL", "INVALID", "INVALID", "REVERT", "INVALID", "SELFDESTRUCT",
];

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn undefined_bytes_share_the_invalid_histogram_entry() {
        let mut recorder = Recorder::profile();
        for op in [0xfe, 0xef, 0x0c, 0xfe] {
            recorder.opcode(op);
        }
        let counters = recorder.counters(Fork::Osaka);
        assert_eq!(counters["top_opcodes"], json!([["INVALID", 4]]));
        assert_eq!(
            counters["top_trigrams"],
            json!([["INVALID,INVALID,INVALID", 2]])
        );
    }
}
