//! 按域定义合法操作、对象类别和默认匹配范围。

mod fs;
mod net;
mod proc;
mod sys;

use crate::ir::{Domain, ObjectKind, Op, Scope};

impl Domain {
    pub fn ops(self) -> &'static [Op] {
        match self {
            Domain::Fs => fs::OPS,
            Domain::Net => net::OPS,
            Domain::Proc => proc::OPS,
            Domain::Sys => sys::OPS,
        }
    }
}

/// 返回指定域和操作可用于的对象类别。没有匹配时返回空切片。
pub fn compat(domain: Domain, op: Op) -> &'static [ObjectKind] {
    match domain {
        Domain::Fs => fs::compat(op),
        Domain::Net => net::compat(op),
        Domain::Proc => proc::compat(op),
        Domain::Sys => sys::compat(op),
    }
}

/// 返回创建能力时使用的精确或前缀范围。
pub fn default_scope(domain: Domain, op: Op) -> Scope {
    match domain {
        Domain::Fs => fs::default_scope(op),
        Domain::Net => net::default_scope(op),
        Domain::Proc => proc::default_scope(op),
        Domain::Sys => sys::default_scope(op),
    }
}
