//! 系统调用域的操作与对象约束。

use crate::ir::{ObjectKind, Op, Scope};
pub(super) const OPS: &[Op] = &[Op::Use];

pub(crate) fn compat(op: Op) -> &'static [ObjectKind] {
    match op {
        Op::Use => &[ObjectKind::Syscall],
        _ => &[],
    }
}

pub(crate) fn default_scope(_op: Op) -> Scope {
    Scope::Exact
}
