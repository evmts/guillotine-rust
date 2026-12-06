//! Decode straight-line regions once and meter each as a unit. Gas-observing
//! instructions and calls form boundaries so they see the exact gas remaining.
use super::*;
use std::collections::HashMap;

#[derive(Default)]
pub struct CodeCache {
    entries: HashMap<Address, Entry>,
    pub(super) frames: Vec<(Vec<U256>, Vec<u8>)>,
}
struct Entry {
    raw: Bytes,
    fork: Fork,
    schedule: Option<Arc<Schedule>>,
}

impl CodeCache {
    pub(super) fn enter(
        &mut self,
        at: Address,
        raw: &Bytes,
        fork: Fork,
    ) -> (Bytes, Option<Arc<Schedule>>) {
        if let Some(e) = self.entries.get_mut(&at) {
            if e.fork == fork
                && raw.len() == e.raw.len()
                && (raw.as_ptr() == e.raw.as_ptr() || raw == &e.raw)
            {
                let s = e
                    .schedule
                    .get_or_insert_with(|| Arc::new(Schedule::new(raw, fork)));
                return (e.raw.clone(), Some(s.clone()));
            }
        }

        self.entries.insert(
            at,
            Entry {
                raw: raw.clone(),
                fork,
                schedule: None,
            },
        );
        (raw.clone(), None)
    }
}

#[derive(Default)]
pub(super) struct JumpMap {
    pub scanned: usize,
    bits: Vec<u64>,
}
impl JumpMap {
    fn mark(&mut self, pc: usize) {
        self.bits.resize(self.bits.len().max(pc / 64 + 1), 0);
        self.bits[pc / 64] |= 1u64 << (pc % 64);
    }
    pub fn contains(&self, pc: usize) -> bool {
        self.bits
            .get(pc / 64)
            .is_some_and(|x| x & (1u64 << (pc % 64)) != 0)
    }
    pub fn scan_through(&mut self, code: &[u8], pc: usize) -> bool {
        if code.get(pc) != Some(&0x5b) {
            return false;
        }
        while self.scanned <= pc {
            let op = code[self.scanned];
            if op == 0x5b {
                self.mark(self.scanned);
            }
            self.scanned += 1 + push_len(op);
        }
        self.contains(pc)
    }
}
pub(super) fn push_len(op: u8) -> usize {
    if (0x60..0x80).contains(&op) {
        (op - 0x5f) as usize
    } else {
        0
    }
}
pub(super) fn immediate(code: &[u8], pc: usize, len: usize) -> U256 {
    // Most PUSH instructions carry a byte, a jump target or a selector.
    // Decode those widths directly from the instruction stream.
    let tail = &code[pc..];
    match (len, tail) {
        (0, _) => return U256::ZERO,
        (1, [a, ..]) => return U256::from(*a),
        (2, [a, b, ..]) => return U256::from(u16::from_be_bytes([*a, *b])),
        (3, [a, b, c, ..]) => return U256::from(u32::from_be_bytes([0, *a, *b, *c])),
        (4, [a, b, c, d, ..]) => return U256::from(u32::from_be_bytes([*a, *b, *c, *d])),
        _ => (),
    }
    let n = len.min(code.len() - pc);
    U256::from_be_slice(&code[pc..pc + n]) << (8 * (len - n))
}

// Narrow PUSH values and resolved jump targets live in arg. Wide PUSH
// values set count to zero and address a side table of full EVM words.
// pair and tail identify the constituent opcodes in a fused handler.
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Operation {
    pub arg: u32,
    pub op: u8,
    pub pair: u8,
    pub tail: u8,
    pub count: u8,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct Header {
    pub gas: u32,
    pub need: u16,
    pub growth: u16,
}

// A block starts with one header word followed by its decoded operations.
// Every bit pattern of both members is valid.
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) union DispatchItem {
    pub operation: Operation,
    pub header: Header,
    #[cfg(feature = "nightly-tco")]
    pub handler: super::frame::threaded::HotHandler,
}
const _: () = assert!(std::mem::size_of::<DispatchItem>() == 8);

pub(super) struct Block {
    pub start: u32,
    pub end: u32,
    pub next: usize,
}
pub(super) struct Schedule {
    pub items: Vec<DispatchItem>,
    blocks: Vec<Block>,
    block_at: Vec<u32>,
    pub immediates: Vec<U256>,
    pub jumps: JumpMap,
}

fn basic(op: u8, f: Fork) -> Option<(i32, i32, u64)> {
    let v = match op {
        0x01 | 0x03 | 0x10..=0x14 | 0x16..=0x18 | 0x1a => (2, 1, 3),
        0x02 | 0x04..=0x07 | 0x0b => (2, 1, 5),
        0x08 | 0x09 => (3, 1, 8),
        0x15 | 0x19 => (1, 1, 3),
        0x1b..=0x1d if f >= Fork::Constantinople => (2, 1, 3),
        0x1e if f >= Fork::Osaka => (1, 1, 5),
        0x50 => (1, 0, 2),
        0x51 => (1, 1, 3),
        0x52 | 0x53 => (2, 0, 3),
        0x56 => (1, 0, 8),
        0x57 => (2, 0, 10),
        0x58 => (0, 1, 2),
        0x5b => (0, 0, 1),
        0x5f if f >= Fork::Shanghai => (0, 1, 2),
        0x60..=0x7f => (0, 1, 3),
        0x80..=0x8f => {
            let n = i32::from(op - 0x7f);
            (n, n + 1, 3)
        }
        0x90..=0x9f => {
            let n = i32::from(op - 0x8e);
            (n, n, 3)
        }
        _ => return None,
    };
    Some(v)
}
fn fuse_bin(op: u8) -> bool {
    matches!(op,0x01..=0x07|0x10..=0x14|0x16..=0x18|0x1b..=0x1d)
}

impl Schedule {
    pub fn block(&self, pc: usize) -> Option<&Block> {
        self.block_at
            .get(pc)
            .and_then(|id| self.blocks.get(*id as usize))
    }

    pub fn new(code: &[u8], fork: Fork) -> Self {
        let mut s = Self {
            items: Vec::new(),
            blocks: Vec::new(),
            block_at: vec![u32::MAX; code.len()],
            immediates: Vec::new(),
            jumps: JumpMap::default(),
        };
        let mut pc = 0;
        let mut relocations = Vec::new();
        while pc < code.len() {
            let first = pc;
            let mut delta = 0;
            let mut lo = 0;
            let mut hi = 0;
            let mut gas = 0;
            if basic(code[pc], fork).is_none() {
                pc += 1 + push_len(code[pc]);
                continue;
            }
            let start = s.items.len();
            s.items.push(DispatchItem {
                header: Header::default(),
            });
            while pc < code.len() {
                let op = code[pc];
                if (op == 0x5b && first != pc) || pc - first >= 65_536 {
                    break;
                }
                let Some((take, give, cost)) = basic(op, fork) else {
                    break;
                };
                if op == 0x5b {
                    s.jumps.mark(pc);
                }
                lo = lo.min(delta - take);
                delta += give - take;
                hi = hi.max(delta);
                gas += cost;
                let n = push_len(op);
                let mut arg = pc as u32;
                let mut count = 1;
                if (0x5f..=0x7f).contains(&op) {
                    let value = immediate(code, pc + 1, n);
                    if let Ok(inline) = u32::try_from(value) {
                        arg = inline;
                    } else {
                        count = 0;
                        arg = s.immediates.len() as u32;
                        s.immediates.push(value);
                    }
                }
                let index = s.items.len() - 1;
                // The most recent word is always an operand, or the header
                // when the block is still empty.
                let prev = (index > start).then(|| unsafe { &mut s.items[index].operation });
                match prev {
                    Some(i) if i.op == 0x50 && op == 0x50 && i.count < 255 => i.count += 1,
                    Some(i)
                        if i.pair == 0
                            && (0x5f..=0x9f).contains(&i.op)
                            && (fuse_bin(op)
                                || (i.op == 0x81 && op == 0x52)
                                || (i.op <= 0x7f && matches!(op, 0x56 | 0x57))) =>
                    {
                        i.pair = op;
                        if matches!(op, 0x56 | 0x57) {
                            relocations.push(index);
                        }
                        if op == 0x16
                            && i.op <= 0x7f
                            && i.count == 0
                            && s.immediates[i.arg as usize]
                                == U256::from_limbs([u64::MAX, u64::MAX, u32::MAX as u64, 0])
                        {
                            i.tail = 0x16;
                        }
                    }
                    Some(i)
                        if i.pair == 0
                            && matches!(i.op, 0x10 | 0x11 | 0x14 | 0x15)
                            && (0x5f..=0x7f).contains(&op)
                            && code.get(pc + 1 + n) == Some(&0x57) =>
                    {
                        i.pair = op;
                        i.arg = arg;
                        i.count = count;
                    }
                    Some(i) if (0x5f..=0x7f).contains(&i.pair) && op == 0x57 => {
                        i.tail = op;
                        relocations.push(index);
                    }
                    _ => {
                        // Reserve the handler word before its operand. Fusion
                        // can still change the handler until this block closes.
                        #[cfg(feature = "nightly-tco")]
                        s.items.push(DispatchItem {
                            handler: super::frame::threaded::hot_end,
                        });
                        s.items.push(DispatchItem {
                            operation: Operation {
                                arg,
                                op,
                                pair: 0,
                                tail: 0,
                                count,
                            },
                        });
                    }
                }
                pc += 1 + n;
                if matches!(op, 0x56 | 0x57) {
                    break;
                }
            }
            s.items[start] = DispatchItem {
                header: Header {
                    gas: gas as u32,
                    need: (-lo).min(1025) as u16,
                    growth: hi.min(1025) as u16,
                },
            };
            #[cfg(feature = "nightly-tco")]
            {
                for pair in s.items[start + 1..].chunks_exact_mut(2) {
                    // Emission always appends a handler word and an operand.
                    let operation = unsafe { pair[1].operation };
                    pair[0] = DispatchItem {
                        handler: super::frame::threaded::hot_handler(operation),
                    };
                }
                s.items.push(DispatchItem {
                    handler: super::frame::threaded::hot_end,
                });
            }
            s.block_at[first] = s.blocks.len() as u32;
            s.blocks.push(Block {
                start: start as u32,
                end: s.items.len() as u32,
                next: pc,
            });
        }
        // Forward references are resolved once the scan has marked every valid
        // destination. An invalid immediate traps only on a taken edge.
        for index in relocations {
            // Relocations are collected only for fused jump operations.
            let item = unsafe { &mut s.items[index].operation };
            let target = (item.count != 0).then_some(item.arg);
            item.arg = target
                .filter(|pc| s.jumps.contains(*pc as usize))
                .unwrap_or(u32::MAX);
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lazy_map_crosses_push_data() {
        let code = [0x61, 0x5b, 0x5b, 0x5b, 0x60, 0x5b, 0x5b];
        let mut map = JumpMap::default();
        assert!(!map.scan_through(&code, 1));
        assert_eq!(map.scanned, 3);
        assert!(map.scan_through(&code, 6));
        assert!(map.scan_through(&code, 3));
        assert!(!map.scan_through(&code, 5));
    }
    #[test]
    fn push_data_padded_on_the_right() {
        assert_eq!(immediate(&[0x61, 0xab], 1, 2), U256::from(0xab00));
    }
}
