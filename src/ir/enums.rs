//! 能力 IR 的固定词表。稳定的字符串名称用于清单、规则和能力键。
//! 域操作与相容性由 [`crate::domain`] 定义，执行策略由 [`crate::policy`] 定义。

use std::fmt;

macro_rules! vocabulary {
    (
        $(#[$doc:meta])*
        pub enum $name:ident {
            $($variant:ident => $value:literal),+ $(,)?
        }
        $(all = $count:literal)?
    ) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
        pub enum $name {
            $(#[serde(rename = $value)] $variant),+
        }

        impl $name {
            vocabulary!(@all [$($variant),+] $($count)?);

            /// 返回用于能力键和清单的字符串。
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $value),+
                }
            }

            /// 识别词表中的字符串。
            pub fn parse(s: &str) -> Option<Self> {
                match s {
                    $($value => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
    (@all [$($variant:ident),+] $count:literal) => {
        /// 词表全部取值，按声明顺序排列。
        pub const ALL: [Self; $count] = [$(Self::$variant),+];
    };
    (@all [$($variant:ident),+]) => {};
}

vocabulary! {
    /// 能力涉及的资源类别。
    pub enum Domain {
        Fs => "fs",
        Net => "net",
        Proc => "proc",
        Sys => "sys",
    }
    all = 4
}

vocabulary! {
    /// 操作与域一起确定语义。各域共用一个枚举，以便在同一个集合中编译和比较能力。
    pub enum Op {
        Read => "read",
        Write => "write",
        Append => "append",
        Mkdir => "mkdir",
        Remove => "remove",
        Execute => "execute",
        Meta => "meta",
        Ref => "ref",
        Truncate => "truncate",
        IoctlDev => "ioctl_dev",
        Connect => "connect",
        Bind => "bind",
        Use => "use",
    }
}

vocabulary! {
    pub enum ObjectKind {
        File => "file",
        Dir => "dir",
        Dev => "dev",
        Symlink => "symlink",
        Endpoint => "endpoint",
        Exe => "exe",
        Syscall => "syscall",
    }
    all = 7
}

vocabulary! {
    /// 资源的匹配范围。通配在编译时展开，无法枚举的文件通配可退回目录前缀。
    pub enum Scope {
        Exact => "exact",
        Prefix => "prefix",
        Glob => "glob",
        Any => "any",
    }
}

vocabulary! {
    /// 能力的处置方式。文件拒绝用于收紧授权，执行和系统调用拒绝可直接投影。
    pub enum Mode {
        Allow => "allow",
        Deny => "deny",
        Audit => "audit",
    }
}

vocabulary! {
    pub enum Protocol {
        Tcp => "tcp",
        Udp => "udp",
        Unix => "unix",
        Any => "any",
    }
}

vocabulary! {
    /// 证据来自静态推断、显式意图或运行时观测。
    pub enum EvidenceKind {
        Static => "static",
        Intent => "intent",
        Observed => "observed",
    }
    all = 3
}
