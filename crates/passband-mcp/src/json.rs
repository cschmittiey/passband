//! Argument parsing for tool calls. Ids travel as lowercase hex, the same form
//! every `to_hex` in `passband-proto` writes.

use passband_proto::{NodeId, SpaceId, TopicId};
use serde_json::{Map, Value};

use crate::tools::ToolError;

pub(crate) fn obj(args: &Value) -> Result<&Map<String, Value>, ToolError> {
    args.as_object()
        .ok_or_else(|| ToolError::invalid("arguments must be a JSON object"))
}

pub(crate) fn str_arg<'a>(args: &'a Map<String, Value>, key: &str) -> Result<&'a str, ToolError> {
    opt_str(args, key)?.ok_or_else(|| ToolError::invalid(format!("`{key}` is required")))
}

pub(crate) fn opt_str<'a>(
    args: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(ToolError::invalid(format!("`{key}` must be a string"))),
    }
}

pub(crate) fn opt_i64(args: &Map<String, Value>, key: &str) -> Result<Option<i64>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_i64()
            .map(Some)
            .ok_or_else(|| ToolError::invalid(format!("`{key}` must be an integer"))),
    }
}

pub(crate) fn opt_bool(args: &Map<String, Value>, key: &str) -> Result<Option<bool>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(ToolError::invalid(format!("`{key}` must be a boolean"))),
    }
}

pub(crate) fn limit(args: &Map<String, Value>, default: u32, max: u32) -> Result<u32, ToolError> {
    match opt_i64(args, "limit")? {
        None => Ok(default),
        Some(n) if n >= 1 => Ok(u32::try_from(n).unwrap_or(max).min(max)),
        Some(_) => Err(ToolError::invalid("`limit` must be at least 1")),
    }
}

pub(crate) fn space(args: &Map<String, Value>, key: &str) -> Result<SpaceId, ToolError> {
    SpaceId::from_hex(str_arg(args, key)?)
        .map_err(|e| ToolError::invalid(format!("`{key}` is not a space id: {e}")))
}

pub(crate) fn node(args: &Map<String, Value>, key: &str) -> Result<NodeId, ToolError> {
    parse_node(str_arg(args, key)?, key)
}

pub(crate) fn parse_node(hex: &str, key: &str) -> Result<NodeId, ToolError> {
    NodeId::from_hex(hex).map_err(|e| ToolError::invalid(format!("`{key}` is not a node id: {e}")))
}

pub(crate) fn topic(args: &Map<String, Value>, key: &str) -> Result<TopicId, ToolError> {
    parse_topic(str_arg(args, key)?, key)
}

pub(crate) fn opt_topic(
    args: &Map<String, Value>,
    key: &str,
) -> Result<Option<TopicId>, ToolError> {
    opt_str(args, key)?
        .map(|hex| parse_topic(hex, key))
        .transpose()
}

pub(crate) fn parse_topic(hex: &str, key: &str) -> Result<TopicId, ToolError> {
    TopicId::from_hex(hex)
        .map_err(|e| ToolError::invalid(format!("`{key}` is not a topic id: {e}")))
}

pub(crate) fn nodes(args: &Map<String, Value>, key: &str) -> Result<Vec<NodeId>, ToolError> {
    match args.get(key) {
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .ok_or_else(|| ToolError::invalid(format!("`{key}` must hold strings")))
                    .and_then(|hex| parse_node(hex, key))
            })
            .collect(),
        None | Some(Value::Null) => Err(ToolError::invalid(format!("`{key}` is required"))),
        Some(_) => Err(ToolError::invalid(format!("`{key}` must be an array"))),
    }
}

pub(crate) fn opt_nodes(
    args: &Map<String, Value>,
    key: &str,
) -> Result<Option<Vec<NodeId>>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => nodes(args, key).map(Some),
    }
}

pub(crate) fn digest(hex: &str) -> Result<[u8; 32], ToolError> {
    let bad = || ToolError::invalid("`plan_digest` must be 64 hex characters");
    // Slicing below indexes bytes, so non-ASCII input would panic mid-character
    // and kill the stdio session. `from_str_radix` also accepts a leading `+`.
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let mut out = [0_u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| bad())?;
    }
    Ok(out)
}
