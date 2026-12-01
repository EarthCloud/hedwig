//! 进程域的操作与可执行对象约束。

use crate::ir::{ObjectKind, Op, Scope};
pub(super) const OPS: &[Op] = &[Op::Execute];

pub(crate) fn compat(op: Op) -> &'static [ObjectKind] {
    match op {
        Op::Execute => &[ObjectKind::Exe],
        _ => &[],
    }
}

pub(crate) fn default_scope(_op: Op) -> Scope {
    Scope::Exact
}
