//! 文件系统域的操作与对象约束。

use crate::ir::{ObjectKind, Op, Scope};
pub(super) const OPS: &[Op] = &[
    Op::Read,
    Op::Write,
    Op::Append,
    Op::Mkdir,
    Op::Remove,
    Op::Execute,
    Op::Meta,
    Op::Ref,
    Op::Truncate,
    Op::IoctlDev,
];

pub(crate) fn compat(op: Op) -> &'static [ObjectKind] {
    use ObjectKind::{Dev, Dir, Exe, File, Symlink};
    match op {
        Op::Read => &[File, Dir, Dev, Symlink, Exe],
        Op::Write => &[File, Dev, Exe],
        Op::Append => &[File, Dev],
        // 创建子项的权限绑定在父目录上。
        Op::Mkdir => &[Dir],
        Op::Remove => &[File, Dir, Dev, Symlink, Exe],
        // 目录上的执行权限表示遍历。
        Op::Execute => &[File, Dir, Exe],
        Op::Meta => &[File, Dir, Dev, Symlink, Exe],
        Op::Ref => &[File, Dir, Dev, Symlink, Exe],
        Op::Truncate => &[File, Dev, Exe],
        Op::IoctlDev => &[Dev],
        _ => &[],
    }
}

pub(crate) fn default_scope(op: Op) -> Scope {
    match op {
        Op::Truncate | Op::IoctlDev => Scope::Exact, // fd 绑定
        Op::Mkdir | Op::Remove | Op::Ref => Scope::Prefix,
        _ => Scope::Exact,
    }
}
