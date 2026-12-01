//! 将越界观测转为待确认工单并保存到 SQLite。确认或拒绝只更新工单状态。
//! 调用方决定是否将确认结果纳入下一轮授权。

pub mod suggestions;

pub use suggestions::{StoreError, Suggestion, SuggestionKind, SuggestionStatus, SuggestionStore};
