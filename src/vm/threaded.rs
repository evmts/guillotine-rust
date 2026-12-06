//! Tail-call dispatch for the `nightly-tco` build. Each operation becomes a
//! `preserve_none` handler whose arguments carry the machine state in
//! registers: stream cursor, stack pointer, gas, and the four limbs of the
//! top stack word. A handler ends by tail-calling the handler stored at the
//! cursor, so dispatch never returns to a loop and never grows the stack.
use super::*;

pub(in crate::vm) type Handler = extern "rust-preserve-none" fn(
    *const Word,
    *mut U256,
    u64,
    u64,
    u64,
    u64,
    u64,
    &mut Frame<'_>,
    &mut Vm<'_>,
) -> u32;

macro_rules! tail_handlers {
    ($($kind:ident => $op:expr,)*) => {
        #[allow(non_snake_case)]
        mod handlers {
            use super::*;
            $(
                pub(super) extern "rust-preserve-none" fn $kind(
                    ip: *const Word, sp: *mut U256, gas: u64,
                    t0: u64, t1: u64, t2: u64, t3: u64,
                    f: &mut Frame<'_>, vm: &mut Vm<'_>,
                ) -> u32 {
                    let mut m = M { ip, sp, gas, t: U256::from_limbs([t0, t1, t2, t3]) };
                    // SAFETY: the dispatcher upholds the machine invariants.
                    let code = unsafe { $op(&mut m, f, vm) };
                    if code != CONT {
                        return code;
                    }
                    // SAFETY: an operation leaves the cursor on a handler word.
                    let next = unsafe { (*m.ip).handler };
                    let [t0, t1, t2, t3] = m.t.into_limbs();
                    become next(m.ip, m.sp, m.gas, t0, t1, t2, t3, f, vm)
                }
            )*
        }

        pub(in crate::vm) fn handler(kind: K) -> Handler {
            match kind {
                $(K::$kind => handlers::$kind,)*
            }
        }
    };
}
operations!(tail_handlers);

pub(super) unsafe fn dispatch(m: M, f: &mut Frame<'_>, vm: &mut Vm<'_>) -> u32 {
    // SAFETY: the cursor starts on a handler word.
    let first = unsafe { (*m.ip).handler };
    let [t0, t1, t2, t3] = m.t.into_limbs();
    first(m.ip, m.sp, m.gas, t0, t1, t2, t3, f, vm)
}
