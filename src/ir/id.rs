//! 根据域、对象、操作、范围和模式计算稳定的能力 ID。
//! 证据来源可以变化，能力身份保持不变。编译去重、运行时对账和持久化工单共用此 ID。

use std::fmt;

use super::object::Object;
use super::{Domain, Mode, Op, Scope};
use crate::sha256::sha256_hex;

/// SHA-256 摘要开头的十六个小写十六进制字符。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub struct CapabilityId(String);

impl CapabilityId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CapabilityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// 在序列化前转义反斜杠和 `|`，避免自由文本改变字段边界。
fn escape_field(s: &str) -> String {
    s.replace('\\', "\\\\").replace('|', "\\|")
}

/// 生成用于 ID 和豁免匹配的规范文本。操作集按词表顺序去重，缺省端口留空。
pub fn canonical(domain: Domain, object: &Object, ops: &[Op], scope: Scope, mode: Mode) -> String {
    let mut sorted: Vec<Op> = ops.to_vec();
    sorted.sort();
    sorted.dedup();
    let ops_s = sorted
        .iter()
        .map(|op| op.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let port = match object.port() {
        Some(p) => p.to_string(),
        None => String::new(),
    };
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        domain.as_str(),
        object.kind().as_str(),
        escape_field(object.path()),
        escape_field(object.host()),
        port,
        object.protocol().as_str(),
        escape_field(object.syscall()),
        ops_s,
        scope.as_str(),
        mode.as_str(),
    )
}

pub fn capability_id(
    domain: Domain,
    object: &Object,
    ops: &[Op],
    scope: Scope,
    mode: Mode,
) -> CapabilityId {
    let canon = canonical(domain, object, ops, scope, mode);
    CapabilityId(sha256_hex(canon.as_bytes())[..16].to_string())
}
