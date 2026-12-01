//! 能力的目标和证据。构造时校验资源位置和证据定位。

use std::fmt;

use super::enums::{EvidenceKind, ObjectKind, Protocol};
use super::error::ModelError;

/// 能力的来源类型和定位，供报告和对账追踪。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Evidence {
    kind: EvidenceKind,
    loc: String,
}

impl Evidence {
    /// `loc` 由调用方提供，例如 `file.py:42` 或 `log:12`。
    pub fn new(kind: EvidenceKind, loc: impl Into<String>) -> Result<Self, ModelError> {
        let loc = loc.into();
        if loc.trim().is_empty() {
            return Err(ModelError::EmptyEvidenceLoc);
        }
        Ok(Self { kind, loc })
    }

    pub fn kind(&self) -> EvidenceKind {
        self.kind
    }

    pub fn loc(&self) -> &str {
        &self.loc
    }
}

impl fmt::Display for Evidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.kind, self.loc)
    }
}

/// 能力指向的资源位置。Unix 端点使用路径，TCP 和 UDP 使用主机或端口，系统调用使用名称。
/// 构造校验限制各对象的定位字段，使同一资源有一致的能力 ID。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Object {
    kind: ObjectKind,
    path: String,
    host: String,
    port: Option<u16>,
    protocol: Protocol,
    syscall: String,
}

impl Object {
    pub fn new(
        kind: ObjectKind,
        path: impl Into<String>,
        host: impl Into<String>,
        port: Option<u16>,
        protocol: Protocol,
        syscall: impl Into<String>,
    ) -> Result<Self, ModelError> {
        let obj = Self {
            kind,
            path: path.into(),
            host: host.into(),
            port,
            protocol,
            syscall: syscall.into(),
        };
        obj.validate()?;
        Ok(obj)
    }

    pub fn at_path(kind: ObjectKind, path: impl Into<String>) -> Result<Self, ModelError> {
        Self::new(kind, path, "", None, Protocol::Any, "")
    }

    /// 为主机或端口端点构造对象。端口可以留空。
    pub fn endpoint(
        host: impl Into<String>,
        port: Option<u16>,
        protocol: Protocol,
    ) -> Result<Self, ModelError> {
        Self::new(ObjectKind::Endpoint, "", host, port, protocol, "")
    }

    pub fn unix_socket(path: impl Into<String>) -> Result<Self, ModelError> {
        Self::new(ObjectKind::Endpoint, path, "", None, Protocol::Unix, "")
    }

    pub fn for_syscall(name: impl Into<String>) -> Result<Self, ModelError> {
        Self::new(ObjectKind::Syscall, "", "", None, Protocol::Any, name)
    }

    fn validate(&self) -> Result<(), ModelError> {
        match self.kind {
            ObjectKind::Endpoint => {
                if self.protocol == Protocol::Unix {
                    if self.path.is_empty() {
                        return Err(ModelError::UnixEndpointNeedsPath);
                    }
                    if !self.host.is_empty() || self.port.is_some() {
                        return Err(ModelError::UnixEndpointHasHostOrPort);
                    }
                } else if self.host.is_empty() && self.port.is_none() {
                    return Err(ModelError::EndpointNeedsHostOrPort);
                } else if !self.path.is_empty() {
                    // 多余路径会参与能力键，即使协议本身不使用该字段。
                    return Err(ModelError::EndpointHasUnexpectedPath);
                }
            }
            ObjectKind::Syscall => {
                if self.syscall.is_empty() {
                    return Err(ModelError::SyscallNeedsName);
                }
                if !self.path.is_empty() || !self.host.is_empty() || self.port.is_some() {
                    return Err(ModelError::SyscallObjectHasLocation);
                }
            }
            _ => {
                if self.path.is_empty() {
                    return Err(ModelError::LocationNeedsPath);
                }
                if !self.host.is_empty() || self.port.is_some() {
                    return Err(ModelError::LocationHasHostOrPort);
                }
                if self.protocol != Protocol::Any {
                    return Err(ModelError::NonEndpointProtocol);
                }
            }
        }
        Ok(())
    }

    pub fn kind(&self) -> ObjectKind {
        self.kind
    }
    pub fn path(&self) -> &str {
        &self.path
    }
    pub fn host(&self) -> &str {
        &self.host
    }
    pub fn port(&self) -> Option<u16> {
        self.port
    }
    pub fn protocol(&self) -> Protocol {
        self.protocol
    }
    pub fn syscall(&self) -> &str {
        &self.syscall
    }
}

impl fmt::Display for Object {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            ObjectKind::Endpoint => match self.protocol {
                Protocol::Unix => write!(f, "unix:{}", self.path),
                p => match self.port {
                    Some(port) => write!(f, "{}:{}:{}", p, self.host, port),
                    None => write!(f, "{}:{}:*", p, self.host),
                },
            },
            ObjectKind::Syscall => write!(f, "syscall:{}", self.syscall),
            k => write!(f, "{}:{}", k, self.path),
        }
    }
}
