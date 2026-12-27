use serde_json::Value;

use crate::error::redact_text;

/// Recursively redacts known secret values in JSON strings while preserving
/// MCP protocol enum discriminators (`"type"` / `"role"`).
pub fn redact_json_value(val: &mut Value, secrets: &[&str]) {
    match val {
        Value::String(s) => {
            *s = redact_text(s, secrets);
        }
        Value::Array(arr) => {
            for elem in arr {
                redact_json_value(elem, secrets);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if matches!(k.as_str(), "type" | "role") && v.is_string() {
                    continue;
                }
                redact_json_value(v, secrets);
            }
        }
        _ => {}
    }
}
