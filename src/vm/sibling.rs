//! Stable dispatch. Each handler finishes with a call in tail position to its
//! successor, with an identical signature and five register arguments.
//! Optimized builds compile that call to a jump, so dispatch is threaded
//! code. Rust does not guarantee the jump on stable. When the native stack
//! grows anyway, a guard unwinds to the run loop, which dispatches again
//! from the same cursor, so stack use stays bounded in every build.
use super::*;

pub(in crate::vm) type Handler =
    unsafe fn(*const Word, *mut U256, u64, &mut Frame<'_>, &mut Vm<'_>) -> u32;

/// Generate module `$module` with one handler per operation. `$next` picks
/// the successor from the machine state.
macro_rules! sibling_handlers {
    ($module:ident, $next:ident; $($kind:ident => $op:expr,)*) => {
        #[allow(non_snake_case, dead_code, unused_unsafe)]
        pub(super) mod $module {
            use super::*;
            $(
                pub(in crate::vm) unsafe fn $kind(
                    ip: *const Word, sp: *mut U256, gas: u64,
                    f: &mut Frame<'_>, vm: &mut Vm<'_>,
                ) -> u32 {
                    // SAFETY: the dispatcher upholds the machine invariants,
                    // and `sp` always addresses a slot of the stack.
                    unsafe {
                        let mut m = M { ip, sp, gas, t: load(sp) };
                        let code = $op(&mut m, f, vm);
                        if code != CONT {
                            return code;
                        }
                        m.sp.write(m.t);
                        let next = $next(&m, f);
                        next(m.ip, m.sp, m.gas, f, vm)
                    }
                }
            )*
        }
    };
}
operations!(sibling_handlers, handlers, next_scheduled);
cold_operations!(sibling_handlers, cold, next_cold);

pub(super) unsafe fn enter(first: Handler, m: M, f: &mut Frame<'_>, vm: &mut Vm<'_>) -> u32 {
    // SAFETY: the top word is already in its home slot.
    unsafe { first(m.ip, m.sp, m.gas, f, vm) }
}
