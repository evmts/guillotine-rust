//! Stable dispatch. Each handler finishes with a call in tail position to the
//! next handler, with an identical signature and five register arguments.
//! Optimized builds compile that call to a jump, so dispatch is threaded
//! code. Rust does not guarantee the jump on stable. When the native stack
//! grows anyway, the block header unwinds to `run`, which dispatches again
//! from the same cursor, so stack use stays bounded in every build.
use super::*;

pub(in crate::vm) type Handler =
    unsafe fn(*const Word, *mut U256, u64, &mut Frame<'_>, &mut Vm<'_>) -> u32;

macro_rules! sibling_handlers {
    ($($kind:ident => $op:expr,)*) => {
        #[allow(non_snake_case)]
        mod handlers {
            use super::*;
            $(
                pub(super) unsafe fn $kind(
                    ip: *const Word, sp: *mut U256, gas: u64,
                    f: &mut Frame<'_>, vm: &mut Vm<'_>,
                ) -> u32 {
                    // SAFETY: the dispatcher upholds the machine invariants,
                    // and `sp` always addresses a slot of the stack.
                    unsafe {
                        let mut m = M { ip, sp, gas, t: sp.read() };
                        let code = $op(&mut m, f, vm);
                        if code != CONT {
                            return code;
                        }
                        m.sp.write(m.t);
                        let next = (*m.ip).handler;
                        next(m.ip, m.sp, m.gas, f, vm)
                    }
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
operations!(sibling_handlers);

pub(super) unsafe fn dispatch(m: M, f: &mut Frame<'_>, vm: &mut Vm<'_>) -> u32 {
    // SAFETY: the cursor starts on a handler word and the top word is
    // already in its home slot.
    unsafe {
        let first = (*m.ip).handler;
        first(m.ip, m.sp, m.gas, f, vm)
    }
}
