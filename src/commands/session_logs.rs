use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};

use crate::bridge::protocol::BridgeLogEntry;
use crate::cli::SessionLogsArgs;
use crate::error::AppError;

use super::CommandContext;

pub fn parse_since_cutoff(raw: &str) -> Result<DateTime<Utc>, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::usage(
            "Empty `--since` value.",
            Some("Provide an RFC3339 timestamp (e.g. 2026-12-14T18:00:00Z) or relative duration (e.g. 5m, 1h, 30s).".into()),
        ));
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(dt.with_timezone(&Utc));
    }
    let mut chars = trimmed.chars();
    if let Some(unit) = chars.next_back() {
        let num_part = chars.as_str();
        if !num_part.is_empty()
            && let Ok(n) = num_part.parse::<i64>()
            && n >= 0
        {
            let delta = match unit {
                's' | 'S' => ChronoDuration::try_seconds(n),
                'm' | 'M' => ChronoDuration::try_minutes(n),
                'h' | 'H' => ChronoDuration::try_hours(n),
                'd' | 'D' => ChronoDuration::try_days(n),
                _ => None,
            };
            if let Some(cutoff) = delta.and_then(|d| Utc::now().checked_sub_signed(d)) {
                return Ok(cutoff);
            }
        }
    }
    Err(AppError::usage(
        format!("Invalid `--since` value `{raw}`."),
        Some(
            "Use an RFC3339 timestamp (e.g. `2026-12-14T18:00:00Z`) or relative duration (`30s`, `5m`, `2h`, `1d`)."
                .into(),
        ),
    ))
}

fn entry_matches_cutoff(entry: &BridgeLogEntry, cutoff: Option<DateTime<Utc>>) -> bool {
    let Some(min_ts) = cutoff else {
        return true;
    };
    DateTime::parse_from_rfc3339(&entry.timestamp)
        .map(|dt| dt.with_timezone(&Utc) >= min_ts)
        .unwrap_or(false)
}

fn tail_entries(content: &str, cutoff: Option<DateTime<Utc>>, limit: usize) -> Vec<BridgeLogEntry> {
    let mut entries: Vec<_> = content
        .lines()
        .rev()
        .filter_map(|line| serde_json::from_str(line).ok())
        .filter(|entry| entry_matches_cutoff(entry, cutoff))
        .take(limit)
        .collect();
    entries.reverse();
    entries
}

fn collect_new_log_lines<'a>(content: &'a str, seen_lines: &mut usize) -> Vec<&'a str> {
    let mut lines = content.lines();
    // A shorter file means the log rotated. Start again at its first line.
    if *seen_lines > 0 && lines.nth(*seen_lines - 1).is_none() {
        *seen_lines = 0;
        lines = content.lines();
    }
    let delta: Vec<_> = lines.collect();
    *seen_lines += delta.len();
    delta
}

pub async fn run_logs(ctx: &CommandContext, args: SessionLogsArgs) -> Result<(), AppError> {
    let cutoff = match args.since.as_deref() {
        Some(raw) => Some(parse_since_cutoff(raw)?),
        None => None,
    };
    let session = ctx.resolve_session(args.name.as_deref())?;
    let log_path = ctx.paths.session_log_file(&session);
    let content = std::fs::read_to_string(&log_path).unwrap_or_default();
    let entries = tail_entries(&content, cutoff, args.lines);
    if ctx.output.json {
        let val = serde_json::to_value(&entries)
            .map_err(|e| AppError::server(format!("Serialize logs failed: {e}"), None))?;
        ctx.emit_json(val, &["timestamp", "level", "message"])?;
    } else {
        for e in &entries {
            println!("{} [{}] {}", e.timestamp, e.level, e.message);
        }
    }
    if args.follow {
        let mut seen_lines = content.lines().count();
        drop(content);
        drop(entries);
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let next = std::fs::read_to_string(&log_path).unwrap_or_default();
            for line in collect_new_log_lines(&next, &mut seen_lines) {
                if let Ok(e) = serde_json::from_str::<BridgeLogEntry>(line)
                    && entry_matches_cutoff(&e, cutoff)
                {
                    if ctx.output.json {
                        if let Ok(val) = serde_json::to_value(&e) {
                            let _ = ctx.emit_json(val, &["timestamp", "level", "message"]);
                        }
                    } else {
                        println!("{} [{}] {}", e.timestamp, e.level, e.message);
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_since_cutoff_accepts_rfc3339_and_relative_and_rejects_invalid() {
        let dt = parse_since_cutoff("2026-12-14T18:00:00Z").unwrap();
        assert_eq!(dt.to_rfc3339(), "2026-12-14T18:00:00+00:00");
        assert!(parse_since_cutoff("5m").is_ok());
        assert!(parse_since_cutoff("2h").is_ok());
        assert!(parse_since_cutoff("30s").is_ok());
        assert!(parse_since_cutoff("1d").is_ok());
        let err = parse_since_cutoff("not-a-time").unwrap_err();
        assert_eq!(err.exit.as_u8(), 1);
    }

    #[test]
    fn parse_since_cutoff_rejects_multibyte_utf8_and_overflow_without_panicking() {
        for bad in ["5分", "é", "9999999999999999d", "1000000000d", "-5m"] {
            let err = parse_since_cutoff(bad).unwrap_err();
            assert_eq!(
                err.exit.as_u8(),
                1,
                "`{bad}` must fail with usage exit code 1"
            );
        }
    }

    #[test]
    fn tail_limits_valid_matches_in_file_order_even_with_out_of_order_timestamps() {
        let content = r#"{"timestamp":"2026-12-14T19:00:00Z","level":"info","message":"earlier"}
{"timestamp":"2026-12-14T18:00:00Z","level":"info","message":"at cutoff"}
{"timestamp":"2026-12-14T17:59:59Z","level":"info","message":"too old"}
invalid json
{"timestamp":"2026-12-14T18:01:00Z","level":"info","message":"last"}"#;
        let cutoff = parse_since_cutoff("2026-12-14T18:00:00Z").unwrap();
        let entries = tail_entries(content, Some(cutoff), 2);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].message, "at cutoff");
        assert_eq!(entries[1].message, "last");
        assert!(tail_entries(content, None, 0).is_empty());
        assert_eq!(tail_entries(content, None, usize::MAX).len(), 4);
    }

    #[test]
    fn collect_new_log_lines_resets_cursor_after_log_rotation() {
        let mut seen = 0;
        let first = collect_new_log_lines("l1\nl2\nl3\n", &mut seen);
        assert_eq!(first, vec!["l1", "l2", "l3"]);
        assert_eq!(seen, 3);

        // No new lines
        assert!(collect_new_log_lines("l1\nl2\nl3\n", &mut seen).is_empty());

        // Appended line
        let second = collect_new_log_lines("l1\nl2\nl3\nl4\n", &mut seen);
        assert_eq!(second, vec!["l4"]);
        assert_eq!(seen, 4);

        // Rotated / truncated file (fewer lines than seen) -> must emit post-rotation lines
        let rotated = collect_new_log_lines("r1\nr2\n", &mut seen);
        assert_eq!(rotated, vec!["r1", "r2"]);
        assert_eq!(seen, 2);
    }
}
