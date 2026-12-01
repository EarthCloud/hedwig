//! 工单状态机与 SQLite 持久化，首次打开时兼容既有 NDJSON。

use crate::ir::{
    Capability, CapabilityId, Domain, Evidence, EvidenceKind, Mode, Object, ObjectKind, Op,
    Protocol, Scope,
};
use crate::observe::integrity::Diff;
use crate::policy::BASELINE_EXEC_DENY;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuggestionKind {
    /// 建议补充基线允许的能力。
    Grant,
    /// 观测命中拒绝基线时建议维持拒绝。
    Deny,
}

impl SuggestionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SuggestionKind::Grant => "grant",
            SuggestionKind::Deny => "deny",
        }
    }
}

/// 工单状态。已确认和已拒绝都是终态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuggestionStatus {
    Pending,
    Confirmed,
    Rejected,
}

impl SuggestionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            SuggestionStatus::Pending => "pending",
            SuggestionStatus::Confirmed => "confirmed",
            SuggestionStatus::Rejected => "rejected",
        }
    }
}

/// 标记越界值来自普通观测还是执行器拒绝事件。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TickOrigin {
    /// 普通越界观测。
    #[default]
    Overrun,
    /// 执行器拒绝的运行时值，可用于补充静态推断的缺口。
    DenyBlind,
}

impl TickOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            TickOrigin::Overrun => "overrun",
            TickOrigin::DenyBlind => "deny_blind",
        }
    }
}

/// 工单按能力 ID 保存，以便重复观测归入同一条记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suggestion {
    pub kind: SuggestionKind,
    pub capability: Capability,
    pub status: SuggestionStatus,
    pub origin: TickOrigin,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("工单存储错误: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("旧工单读取失败: {0}")]
    Read(#[from] std::io::Error),
    #[error("工单编码失败: {0}")]
    Encode(#[from] serde_json::Error),
    #[error("未知建议键: {0}")]
    UnknownSuggestion(String),
    #[error("建议已是终态: {0}")]
    AlreadyResolved(String),
    #[error("工单存储损坏: {0}")]
    Corrupt(String),
    #[error("不支持的工单数据库版本: {0}")]
    Version(i64),
}

pub struct SuggestionStore {
    db: Connection,
}

impl SuggestionStore {
    /// 首次打开时在同一事务内导入旧 NDJSON，并保留原文件。
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        let database = Self::database_path(path);
        let mut db = Connection::open(database)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        match tx.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))? {
            0 => {
                tx.execute_batch(
                    "CREATE TABLE suggestions (
                        id TEXT PRIMARY KEY,
                        status TEXT NOT NULL CHECK (status IN ('pending','confirmed','rejected')),
                        payload TEXT NOT NULL
                    )",
                )?;
                match std::fs::read_to_string(path.with_extension("ndjson")) {
                    Ok(text) => {
                        for (line, record) in text
                            .lines()
                            .enumerate()
                            .filter(|(_, s)| !s.trim().is_empty())
                        {
                            let parse = || -> Result<_, String> {
                                let old: LegacyRecord =
                                    serde_json::from_str(record).map_err(|e| e.to_string())?;
                                let cap = old.payload.capability()?;
                                Ok((old, cap))
                            };
                            let (old, cap) = parse().map_err(|e| {
                                StoreError::Corrupt(format!("旧工单第 {} 行: {e}", line + 1))
                            })?;
                            tx.execute(
                                "INSERT OR REPLACE INTO suggestions VALUES (?1, ?2, ?3)",
                                params![
                                    cap.id().as_str(),
                                    old.status.as_str(),
                                    serde_json::to_string(&old.payload)?
                                ],
                            )?;
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
                tx.pragma_update(None, "user_version", 1)?;
            }
            1 => {}
            version => return Err(StoreError::Version(version)),
        }
        tx.commit()?;
        Ok(Self { db })
    }

    pub fn database_path(path: &Path) -> PathBuf {
        if path.extension().is_some_and(|ext| ext == "ndjson") {
            path.with_extension("sqlite3")
        } else {
            path.into()
        }
    }

    pub fn propose(
        &mut self,
        diff: &Diff,
        denied_blind: &BTreeSet<String>,
    ) -> Result<Vec<Suggestion>, StoreError> {
        let observed: BTreeMap<_, _> = diff.observed.iter().map(|cap| (cap.id(), cap)).collect();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut produced = Vec::new();
        {
            let mut put = tx.prepare(
                "INSERT INTO suggestions VALUES (?1, 'pending', ?2)
                 ON CONFLICT(id) DO UPDATE SET payload = excluded.payload
                 WHERE suggestions.status = 'pending'",
            )?;
            for violation in &diff.violations {
                let Some(&cap) = observed.get(&violation.capability) else {
                    continue;
                };
                let suggestion = Suggestion {
                    kind: if is_baseline_deny(cap) {
                        SuggestionKind::Deny
                    } else {
                        SuggestionKind::Grant
                    },
                    capability: cap.clone(),
                    status: SuggestionStatus::Pending,
                    origin: if denied_blind.contains(cap.id().as_str()) {
                        TickOrigin::DenyBlind
                    } else {
                        TickOrigin::Overrun
                    },
                };
                if put.execute(params![
                    cap.id().as_str(),
                    serde_json::to_string(&Payload::from(&suggestion))?
                ])? != 0
                {
                    produced.push(suggestion);
                }
            }
        }
        tx.commit()?;
        Ok(produced)
    }

    pub fn pending(&self) -> Result<Vec<Suggestion>, StoreError> {
        let mut query = self
            .db
            .prepare("SELECT payload FROM suggestions WHERE status = 'pending' ORDER BY id")?;
        let rows = query.query_map([], |row| row.get::<_, String>(0))?;
        rows.map(|row| Payload::parse(&row?)?.suggestion(SuggestionStatus::Pending))
            .collect()
    }

    pub fn confirm(&mut self, id: &CapabilityId) -> Result<Capability, StoreError> {
        self.resolve(id.as_str(), SuggestionStatus::Confirmed)
    }

    pub fn reject(&mut self, id: &CapabilityId) -> Result<(), StoreError> {
        self.resolve(id.as_str(), SuggestionStatus::Rejected)
            .map(|_| ())
    }

    pub(crate) fn resolve(
        &mut self,
        id: &str,
        status: SuggestionStatus,
    ) -> Result<Capability, StoreError> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = tx
            .query_row(
                "SELECT status, payload FROM suggestions WHERE id = ?1",
                [id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        let Some((current, payload)) = row else {
            return Err(StoreError::UnknownSuggestion(id.into()));
        };
        if current != "pending" {
            return Err(StoreError::AlreadyResolved(id.into()));
        }
        let cap = Payload::parse(&payload)?
            .capability()
            .map_err(StoreError::Corrupt)?;
        tx.execute(
            "UPDATE suggestions SET status = ?1 WHERE id = ?2",
            params![status.as_str(), id],
        )?;
        tx.commit()?;
        Ok(cap)
    }
}

fn is_baseline_deny(cap: &Capability) -> bool {
    cap.domain() == Domain::Proc
        && cap.ops().contains(&Op::Execute)
        && BASELINE_EXEC_DENY.contains(&cap.object().path())
}

#[derive(serde::Deserialize)]
struct LegacyRecord {
    #[serde(rename = "seq")]
    _seq: u64,
    status: SuggestionStatus,
    #[serde(flatten)]
    payload: Payload,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Payload {
    s_type: SuggestionKind,
    #[serde(default)]
    origin: TickOrigin,
    capability: [String; 10],
    evidence: Vec<EvidencePart>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct EvidencePart {
    kind: String,
    loc: String,
}

impl From<&Suggestion> for Payload {
    fn from(value: &Suggestion) -> Self {
        Self {
            s_type: value.kind,
            origin: value.origin,
            capability: cap_fields(&value.capability),
            evidence: value
                .capability
                .lineage()
                .iter()
                .map(|part| EvidencePart {
                    kind: part.kind().as_str().into(),
                    loc: part.loc().into(),
                })
                .collect(),
        }
    }
}

impl Payload {
    fn parse(json: &str) -> Result<Self, StoreError> {
        serde_json::from_str(json).map_err(|e| StoreError::Corrupt(e.to_string()))
    }

    fn suggestion(self, status: SuggestionStatus) -> Result<Suggestion, StoreError> {
        let capability = self.capability().map_err(StoreError::Corrupt)?;
        Ok(Suggestion {
            kind: self.s_type,
            capability,
            status,
            origin: self.origin,
        })
    }

    fn capability(&self) -> Result<Capability, String> {
        let f = &self.capability;
        let domain = Domain::parse(&f[0]).ok_or_else(|| format!("非法域: {}", f[0]))?;
        let kind_obj = ObjectKind::parse(&f[1]).ok_or_else(|| format!("非法类别: {}", f[1]))?;
        let port: Option<u16> = if f[4].is_empty() {
            None
        } else {
            Some(
                f[4].parse::<u16>()
                    .map_err(|_| format!("非法端口: {}", f[4]))?,
            )
        };
        let protocol = Protocol::parse(&f[5]).ok_or_else(|| format!("非法协议: {}", f[5]))?;
        let ops: Vec<Op> = f[7]
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| Op::parse(s).ok_or_else(|| format!("非法操作: {s}")))
            .collect::<Result<_, _>>()?;
        let scope = Scope::parse(&f[8]).ok_or_else(|| format!("非法范围: {}", f[8]))?;
        let mode = Mode::parse(&f[9]).ok_or_else(|| format!("非法模式: {}", f[9]))?;

        let obj = Object::new(
            kind_obj,
            f[2].clone(),
            f[3].clone(),
            port,
            protocol,
            f[6].clone(),
        )
        .map_err(|e| format!("对象构造失败: {e}"))?;

        let mut evidence = Vec::new();
        for part in &self.evidence {
            let ek = EvidenceKind::parse(&part.kind)
                .ok_or_else(|| format!("非法证据种类: {}", part.kind))?;
            evidence.push(Evidence::new(ek, &part.loc).map_err(|e| e.to_string())?);
        }
        Capability::new(domain, obj, ops, scope, mode, evidence)
            .map_err(|e| format!("能力构造失败: {e}"))
    }
}

fn cap_fields(cap: &Capability) -> [String; 10] {
    let obj = cap.object();
    let port = match obj.port() {
        Some(p) => p.to_string(),
        None => String::new(),
    };
    let ops = cap
        .ops()
        .iter()
        .map(|o| o.as_str())
        .collect::<Vec<_>>()
        .join(",");
    [
        cap.domain().as_str().to_string(),
        obj.kind().as_str().to_string(),
        obj.path().to_string(),
        obj.host().to_string(),
        port,
        obj.protocol().as_str().to_string(),
        obj.syscall().to_string(),
        ops,
        cap.scope().as_str().to_string(),
        cap.mode().as_str().to_string(),
    ]
}
