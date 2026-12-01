//! 确定性的 JSON 排版，集合顺序由产物类型决定。

pub(crate) fn pretty(value: &impl serde::Serialize) -> serde_json::Result<String> {
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    Ok(text)
}
