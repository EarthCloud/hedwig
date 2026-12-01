//! 将编译规则转换为其他执行器可读取的格式。

pub mod nono;

pub use nono::{to_nono, AdapterOutcome};
