use crate::error::AppError;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorMode {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone)]
pub struct OutputConfig {
    pub json: bool,
    pub fields: Option<Vec<String>>,
    pub max_chars: Option<usize>,
    pub color: ColorMode,
    pub is_tty: bool,
    pub no_color_env: bool,
}

impl OutputConfig {
    pub fn use_color(&self) -> bool {
        match self.color {
            ColorMode::Always => true,
            ColorMode::Never => false,
            ColorMode::Auto => self.is_tty && !self.no_color_env,
        }
    }
}

/// Filter a JSON object or array of objects strictly by a command's declared field whitelist.
pub fn project_json_fields(
    mut value: Value,
    fields: Option<&[String]>,
    allowed: &[&str],
) -> Result<Value, AppError> {
    let Some(requested) = fields else {
        return Ok(value);
    };
    if requested.is_empty() {
        return Ok(value);
    }
    let unknown: Vec<&str> = requested
        .iter()
        .map(String::as_str)
        .filter(|f| !allowed.contains(f))
        .collect();
    if !unknown.is_empty() {
        return Err(AppError::usage(
            format!("Unknown JSON field(s): {}", unknown.join(", ")),
            Some(format!("Allowed fields: {}", allowed.join(", "))),
        ));
    }

    let project = |item: &mut Value| {
        if let Value::Object(map) = item {
            map.retain(|key, _| requested.contains(key));
        }
    };
    match &mut value {
        Value::Array(items) => items.iter_mut().for_each(project),
        other => project(other),
    }
    Ok(value)
}

/// Format timestamps deterministically in ISO-8601 UTC (required for non-TTY & JSON).
pub fn format_timestamp(ts: DateTime<Utc>, _is_tty: bool) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Truncate human text when `--max-chars` is set (explicitly ignored in `--json` mode).
pub fn truncate_human(text: &str, cfg: &OutputConfig) -> String {
    if cfg.json {
        return text.to_string();
    }
    let Some(limit) = cfg.max_chars else {
        return text.to_string();
    };
    let count = text.chars().count();
    if count <= limit {
        return text.to_string();
    }
    let truncated: String = text.chars().take(limit).collect();
    format!("{truncated}... (truncated, {count} chars total)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn project_json_fields_filters_whitelisted_fields_and_rejects_unknown() {
        let data = json!([
            {"name": "apify", "status": "live", "target": "https://mcp.apify.com"},
            {"name": "fs", "status": "crashed", "target": "stdio://fs"}
        ]);
        let allowed = &["name", "status", "target"];
        let out = project_json_fields(
            data.clone(),
            Some(&["name".into(), "status".into()]),
            allowed,
        )
        .unwrap();
        assert_eq!(
            out,
            json!([
                {"name": "apify", "status": "live"},
                {"name": "fs", "status": "crashed"}
            ])
        );

        let err = project_json_fields(data, Some(&["bogus".into()]), allowed).unwrap_err();
        assert_eq!(err.exit.as_u8(), 1);
        assert!(err.message.contains("bogus"));
        assert!(err.hint.unwrap().contains("name"));
    }

    #[test]
    fn projection_only_filters_top_level_objects_and_keeps_missing_fields_absent() {
        let data = json!([
            {"keep": {"nested": [1, 2]}, "drop": true},
            {"drop": false},
            [{"drop": true}],
            null
        ]);
        let fields = ["keep".into(), "keep".into()];
        let out = project_json_fields(data, Some(&fields), &["keep"]).unwrap();
        assert_eq!(
            out,
            json!([{"keep": {"nested": [1, 2]}}, {}, [{"drop": true}], null])
        );
    }

    #[test]
    fn non_tty_and_no_color_disable_ansi_and_use_iso8601_utc() {
        let cfg = OutputConfig {
            json: false,
            fields: None,
            max_chars: Some(10),
            color: ColorMode::Auto,
            is_tty: false,
            no_color_env: true,
        };
        assert!(!cfg.use_color());
        let ts = DateTime::parse_from_rfc3339("2026-12-14T16:50:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(format_timestamp(ts, false), "2026-12-14T16:50:00Z");
        let truncated = truncate_human("0123456789abcdef", &cfg);
        assert!(truncated.starts_with("0123456789..."));

        let json_cfg = OutputConfig { json: true, ..cfg };
        assert_eq!(
            truncate_human("0123456789abcdef", &json_cfg),
            "0123456789abcdef"
        );
    }
}
