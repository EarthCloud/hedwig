//! 能力绑定资源对象、操作、范围、处置模式和证据。构造时检查域与对象的相容性并计算稳定 ID。

use std::fmt;

use super::enums::{Domain, Mode, Op, Scope};
use super::error::ModelError;
use super::id::{capability_id, CapabilityId};
use super::object::{Evidence, Object};
use crate::domain;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    domain: Domain,
    object: Object,
    ops: Vec<Op>, // 去重 + 按声明序排序（规范序）
    scope: Scope,
    mode: Mode,
    lineage: Vec<Evidence>,
    id: CapabilityId,
}

impl Capability {
    pub fn new(
        domain: Domain,
        object: Object,
        ops: impl IntoIterator<Item = Op>,
        scope: Scope,
        mode: Mode,
        lineage: Vec<Evidence>,
    ) -> Result<Self, ModelError> {
        let mut ops: Vec<Op> = ops.into_iter().collect();
        if ops.is_empty() {
            return Err(ModelError::EmptyOps);
        }
        ops.sort();
        ops.dedup();

        for op in &ops {
            if !domain.ops().contains(op) {
                return Err(ModelError::OpNotInDomain { domain, op: *op });
            }
            if !domain::compat(domain, *op).contains(&object.kind()) {
                return Err(ModelError::Incompatible {
                    domain,
                    op: *op,
                    kind: object.kind(),
                });
            }
        }
        if lineage.is_empty() {
            return Err(ModelError::EmptyLineage);
        }

        let id = capability_id(domain, &object, &ops, scope, mode);
        Ok(Self {
            domain,
            object,
            ops,
            scope,
            mode,
            lineage,
            id,
        })
    }

    pub fn single(
        domain: Domain,
        object: Object,
        op: Op,
        scope: Scope,
        mode: Mode,
        lineage: Vec<Evidence>,
    ) -> Result<Self, ModelError> {
        Self::new(domain, object, [op], scope, mode, lineage)
    }

    /// 替换证据而不改变能力身份，供编译阶段合并不同来源使用。
    pub fn with_lineage(&self, lineage: Vec<Evidence>) -> Result<Self, ModelError> {
        Self::new(
            self.domain,
            self.object.clone(),
            self.ops.clone(),
            self.scope,
            self.mode,
            lineage,
        )
    }

    pub fn domain(&self) -> Domain {
        self.domain
    }
    pub fn object(&self) -> &Object {
        &self.object
    }
    /// 返回已去重并按词表声明顺序排列的操作集。
    pub fn ops(&self) -> &[Op] {
        &self.ops
    }
    pub fn scope(&self) -> Scope {
        self.scope
    }
    pub fn mode(&self) -> Mode {
        self.mode
    }
    pub fn lineage(&self) -> &[Evidence] {
        &self.lineage
    }
    pub fn id(&self) -> &CapabilityId {
        &self.id
    }
}

impl fmt::Display for Capability {
    /// 使用与能力 ID 相同的规范字段格式。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&super::id::canonical(
            self.domain,
            &self.object,
            &self.ops,
            self.scope,
            self.mode,
        ))
    }
}
