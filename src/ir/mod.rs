//! 能力模型及构造校验。能力、对象、证据和稳定 ID 贯穿编译与对账。

pub mod capability;
pub mod enums;
pub mod error;
pub mod id;
pub mod object;

pub use capability::Capability;
pub use enums::{Domain, EvidenceKind, Mode, ObjectKind, Op, Protocol, Scope};
pub use error::ModelError;
pub use id::{canonical, capability_id, CapabilityId};
pub use object::{Evidence, Object};
