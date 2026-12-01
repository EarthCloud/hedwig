//! 网络域的操作与端点约束。

use crate::ir::{ObjectKind, Op, Scope};
pub(super) const OPS: &[Op] = &[Op::Connect, Op::Bind];

pub(crate) fn compat(op: Op) -> &'static [ObjectKind] {
    match op {
        Op::Connect | Op::Bind => &[ObjectKind::Endpoint],
        _ => &[],
    }
}

pub(crate) fn default_scope(_op: Op) -> Scope {
    Scope::Exact
}
