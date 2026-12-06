//! Tail-call dispatch for the `nightly-tco` build. Each operation becomes a
//! `preserve_none` handler whose arguments carry the machine state in
//! registers: cursor, stack pointer, gas, and the four limbs of the top
//! stack word. A handler ends by tail-calling its successor, so dispatch
//! never returns to a loop and never grows the native stack.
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

/// Generate module `$module` with one handler per operation. `$next` picks
/// the successor from the machine state.
macro_rules! tail_handlers {
    ($module:ident, $next:ident; $($kind:ident => $op:expr,)*) => {
        #[allow(non_snake_case, dead_code, unused_unsafe)]
        pub(super) mod $module {
            use super::*;
            $(
                pub(in crate::vm) extern "rust-preserve-none" fn $kind(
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
                    // SAFETY: the operation left the cursor on its successor.
                    let next = unsafe { $next(&m, f) };
                    let [t0, t1, t2, t3] = m.t.into_limbs();
                    become next(m.ip, m.sp, m.gas, t0, t1, t2, t3, f, vm)
                }
            )*
        }
    };
}
operations!(tail_handlers, handlers, next_scheduled);
cold_operations!(tail_handlers, cold, next_cold);

pub(super) unsafe fn enter(first: Handler, m: M, f: &mut Frame<'_>, vm: &mut Vm<'_>) -> u32 {
    let [t0, t1, t2, t3] = m.t.into_limbs();
    first(m.ip, m.sp, m.gas, t0, t1, t2, t3, f, vm)
}
