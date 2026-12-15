use serde_json::{Map, Value};

use crate::cli::SchemaMode;
use crate::error::AppError;

fn extract_input_schema(schema: &Value) -> &Value {
    if let Some(inner) = schema.get("inputSchema")
        && inner.is_object()
    {
        return inner;
    }
    schema
}

fn strictify_schema(schema: &Value) -> Value {
    match schema {
        Value::Object(map) => {
            let mut out = Map::new();
            let is_obj = map.get("type").and_then(|v| v.as_str()) == Some("object")
                || map.contains_key("properties");
            for (k, v) in map {
                let transformed = match k.as_str() {
                    "properties" => match v {
                        Value::Object(props) => {
                            let mut next_props = Map::new();
                            for (pk, pv) in props {
                                next_props.insert(pk.clone(), strictify_schema(pv));
                            }
                            Value::Object(next_props)
                        }
                        other => other.clone(),
                    },
                    "items" | "additionalProperties" => strictify_schema(v),
                    "anyOf" | "oneOf" | "allOf" => match v {
                        Value::Array(arr) => {
                            Value::Array(arr.iter().map(strictify_schema).collect())
                        }
                        other => other.clone(),
                    },
                    _ => v.clone(),
                };
                out.insert(k.clone(), transformed);
            }
            if is_obj && !out.contains_key("additionalProperties") {
                out.insert("additionalProperties".to_string(), Value::Bool(false));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

pub fn validate_tool_arguments(
    tool_name: &str,
    schema: &Value,
    args: &Value,
    mode: SchemaMode,
) -> Result<(), AppError> {
    if mode == SchemaMode::Ignore {
        return Ok(());
    }
    let base = extract_input_schema(schema);
    let effective = match mode {
        SchemaMode::Strict => strictify_schema(base),
        SchemaMode::Compatible => base.clone(),
        SchemaMode::Ignore => return Ok(()),
    };
    let validator = jsonschema::validator_for(&effective).map_err(|e| {
        AppError::usage(
            format!("Invalid JSON Schema for tool `{tool_name}`: {e}"),
            Some("Check the `--schema` JSON file or pass `--schema-mode ignore`.".into()),
        )
    })?;
    let errors: Vec<String> = validator
        .iter_errors(args)
        .take(5)
        .map(|err| format!("{}: {}", err.instance_path(), err))
        .collect();
    if !errors.is_empty() {
        return Err(AppError::usage(
            format!(
                "Arguments for tool `{tool_name}` failed schema validation ({mode:?}): {}",
                errors.join("; ")
            ),
            Some(format!(
                "Inspect the expected schema with `tea-mcp tool get {tool_name}` or adjust arguments."
            )),
        ));
    }
    Ok(())
}

pub fn validate_tool_schema_compat(
    tool_name: &str,
    expected: &Value,
    actual: &Value,
    mode: SchemaMode,
) -> Result<(), AppError> {
    if mode == SchemaMode::Ignore {
        return Ok(());
    }
    let exp = extract_input_schema(expected);
    let act = extract_input_schema(actual);
    if mode == SchemaMode::Strict {
        if exp != act {
            return Err(AppError::usage(
                format!("Tool `{tool_name}` schema does not strictly match expected schema."),
                Some("Pass `--schema-mode compatible` or update the expected schema file.".into()),
            ));
        }
        return Ok(());
    }

    let exp_props = exp.get("properties").and_then(|v| v.as_object());
    let act_props = act.get("properties").and_then(|v| v.as_object());
    if let Some(ep) = exp_props {
        let Some(ap) = act_props else {
            return Err(AppError::usage(
                format!("Tool `{tool_name}` actual schema is missing `properties`."),
                None,
            ));
        };
        for (prop_name, prop_def) in ep {
            let Some(act_def) = ap.get(prop_name) else {
                return Err(AppError::usage(
                    format!("Tool `{tool_name}` actual schema removed property `{prop_name}`."),
                    None,
                ));
            };
            if let (Some(et), Some(at)) = (prop_def.get("type"), act_def.get("type"))
                && et != at
            {
                return Err(AppError::usage(
                    format!(
                        "Tool `{tool_name}` property `{prop_name}` type drifted from {et} to {at}."
                    ),
                    None,
                ));
            }
        }
    }

    if let Some(act_req) = act.get("required").and_then(|v| v.as_array()) {
        for req in act_req {
            if let Some(name) = req.as_str() {
                let known = exp_props.is_some_and(|p| p.contains_key(name));
                if !known {
                    return Err(AppError::usage(
                        format!(
                            "Tool `{tool_name}` introduced new required property `{name}` absent from expected schema."
                        ),
                        None,
                    ));
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn schema_validation_strict_compatible_and_ignore_modes() {
        let schema = json!({
            "type": "object",
            "properties": {
                "query": { "type": "string" },
                "limit": { "type": "integer" }
            },
            "required": ["query"]
        });

        let missing_required = json!({ "limit": 5 });
        let err =
            validate_tool_arguments("search", &schema, &missing_required, SchemaMode::Compatible)
                .expect_err("missing required property must fail in compatible mode");
        assert_eq!(err.exit.as_u8(), 1);

        let extra_prop = json!({ "query": "rust", "extra": true });
        validate_tool_arguments("search", &schema, &extra_prop, SchemaMode::Compatible)
            .expect("extra property allowed in compatible mode");

        let strict_err =
            validate_tool_arguments("search", &schema, &extra_prop, SchemaMode::Strict)
                .expect_err("extra property must be rejected in strict mode");
        assert_eq!(strict_err.exit.as_u8(), 1);

        validate_tool_arguments("search", &schema, &missing_required, SchemaMode::Ignore)
            .expect("ignore mode skips validation");

        let drifted_server = json!({
            "type": "object",
            "properties": {
                "query": { "type": "integer" }
            },
            "required": ["query"]
        });
        let compat_err =
            validate_tool_schema_compat("search", &schema, &drifted_server, SchemaMode::Compatible)
                .expect_err("incompatible type drift must fail");
        assert_eq!(compat_err.exit.as_u8(), 1);
    }
}
