use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use same_file::Handle;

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

fn log_entries(
    content: &[u8],
    cutoff: Option<DateTime<Utc>>,
) -> impl DoubleEndedIterator<Item = BridgeLogEntry> + '_ {
    content
        .split(|&b| b == b'\n')
        .filter(|line| !line.is_empty())
        .filter_map(|line| serde_json::from_slice(line).ok())
        .filter(move |entry| entry_matches_cutoff(entry, cutoff))
}

fn tail_entries(
    content: &[u8],
    cutoff: Option<DateTime<Utc>>,
    limit: usize,
) -> Vec<BridgeLogEntry> {
    let mut entries: Vec<_> = log_entries(content, cutoff).rev().take(limit).collect();
    entries.reverse();
    entries
}

// A bridge can truncate in place and grow back past the old offset between
// polls. Check both ends of the consumed range, not just a repeated suffix.
const OVERLAP: usize = 256;

#[derive(Default)]
struct LogCursor {
    file: Option<Handle>,
    offset: u64,
    head: Vec<u8>,
    overlap: Vec<u8>,
    partial: Vec<u8>,
}

impl LogCursor {
    fn poll(&mut self, path: &Path) -> Vec<u8> {
        match self.read(path) {
            Ok(data) => data,
            Err(err) => {
                // Follow has always waited through unavailable logs. Release any
                // delete-pending Windows handle, retaining the position on transient I/O.
                if err.kind() == io::ErrorKind::NotFound {
                    *self = Self::default();
                } else {
                    self.file = None;
                }
                Vec::new()
            }
        }
    }

    fn read(&mut self, path: &Path) -> io::Result<Vec<u8>> {
        let mut handle = Handle::from_file(File::open(path)?)?;
        let replaced = self.file.as_ref().is_some_and(|prev| prev != &handle);
        let file = handle.as_file_mut();
        let mut start = self.offset - self.overlap.len() as u64;
        let resume = !replaced && (start == 0 || self.matches_head(file)?);
        if !resume {
            start = 0;
        }
        file.seek(SeekFrom::Start(start))?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;
        let skip = if resume && data.starts_with(&self.overlap) {
            self.overlap.len()
        } else {
            if start != 0 {
                file.rewind()?;
                start = 0;
                data.clear();
                file.read_to_end(&mut data)?;
            }
            self.partial.clear();
            0
        };
        self.file = Some(handle);
        self.offset = start + data.len() as u64;
        if start == 0 {
            self.head.clear();
            self.head
                .extend_from_slice(&data[..data.len().min(OVERLAP)]);
        }
        self.overlap.clear();
        self.overlap
            .extend_from_slice(&data[data.len().saturating_sub(OVERLAP)..]);
        if data.len() == skip {
            return Ok(Vec::new());
        }
        data.drain(..skip);
        Ok(self.complete_lines(data))
    }

    fn matches_head(&self, file: &mut File) -> io::Result<bool> {
        if file.metadata()?.len() < self.offset {
            return Ok(false);
        }
        let mut head = [0; OVERLAP];
        file.read_exact(&mut head)?;
        Ok(head == self.head.as_slice())
    }

    fn complete_lines(&mut self, mut data: Vec<u8>) -> Vec<u8> {
        if !self.partial.is_empty() {
            self.partial.append(&mut data);
            data = std::mem::take(&mut self.partial);
        }
        // Keep split UTF-8 and JSON intact, but accept a valid final record
        // without a trailing newline just like a one-shot log read.
        let end = data.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        if end < data.len() && serde_json::from_slice::<BridgeLogEntry>(&data[end..]).is_err() {
            self.partial = data.split_off(end);
        }
        data
    }
}

pub async fn run_logs(ctx: &CommandContext, args: SessionLogsArgs) -> Result<(), AppError> {
    let cutoff = match args.since.as_deref() {
        Some(raw) => Some(parse_since_cutoff(raw)?),
        None => None,
    };
    let session = ctx.resolve_session(args.name.as_deref())?;
    let log_path = ctx.paths.session_log_file(&session);
    let mut cursor = LogCursor::default();
    let content = if args.follow {
        cursor.poll(&log_path)
    } else {
        std::fs::read_to_string(&log_path)
            .unwrap_or_default()
            .into_bytes()
    };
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
        drop(content);
        drop(entries);
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let next = cursor.poll(&log_path);
            for e in log_entries(&next, cutoff) {
                if ctx.output.json {
                    let val = serde_json::to_value(&e).map_err(|e| {
                        AppError::server(format!("Serialize logs failed: {e}"), None)
                    })?;
                    ctx.emit_json(val, &["timestamp", "level", "message"])?;
                } else {
                    println!("{} [{}] {}", e.timestamp, e.level, e.message);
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
        let content = br#"{"timestamp":"2026-12-14T19:00:00Z","level":"info","message":"earlier"}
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
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.log");
        let mut cursor = LogCursor::default();
        assert!(cursor.poll(&path).is_empty());
        std::fs::write(&path, "l1\nl2\nl3\n").unwrap();
        assert_eq!(cursor.poll(&path), b"l1\nl2\nl3\n");
        assert_eq!(cursor.offset, 9);
        assert!(cursor.poll(&path).is_empty());

        append(&path, b"l4\n");
        assert_eq!(cursor.poll(&path), b"l4\n");
        assert_eq!(cursor.offset, 12);

        std::fs::write(&path, "r1\nr2\n").unwrap();
        assert_eq!(cursor.poll(&path), b"r1\nr2\n");
        assert_eq!(cursor.offset, 6);
    }

    fn append(path: &Path, bytes: &[u8]) {
        use std::io::Write;
        File::options()
            .append(true)
            .open(path)
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }

    #[test]
    fn follow_handles_split_utf8_and_discards_partial_lines_on_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.log");
        let mut cursor = LogCursor::default();
        let entry = r#"{"timestamp":"now","level":"info","message":"茶"}"#;
        let split = entry.find('茶').unwrap() + 1;
        std::fs::write(&path, &entry.as_bytes()[..split]).unwrap();
        assert!(cursor.read(&path).unwrap().is_empty());
        assert!(cursor.read(&path).unwrap().is_empty());
        append(&path, &entry.as_bytes()[split..]);
        assert_eq!(cursor.read(&path).unwrap(), entry.as_bytes());
        append(&path, b"\nnext\nunfinished");
        assert_eq!(cursor.read(&path).unwrap(), b"\nnext\n");
        std::fs::rename(&path, dir.path().join("old.log")).unwrap();
        std::fs::write(&path, "new\n").unwrap();
        assert_eq!(cursor.read(&path).unwrap(), b"new\n");
    }

    #[test]
    fn follow_resumes_after_read_errors_and_log_deletion() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.log");
        let saved = dir.path().join("saved.log");
        let mut cursor = LogCursor::default();
        std::fs::write(&path, "old\npartial").unwrap();
        assert_eq!(cursor.poll(&path), b"old\n");
        std::fs::rename(&path, &saved).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(cursor.poll(&path).is_empty());
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(saved, &path).unwrap();
        append(&path, b" line\n");
        assert_eq!(cursor.poll(&path), b"partial line\n");
        std::fs::remove_file(&path).unwrap();
        assert!(cursor.poll(&path).is_empty());
        std::fs::write(&path, "new\n").unwrap();
        assert_eq!(cursor.poll(&path), b"new\n");
        assert!(cursor.poll(&path).is_empty());
    }

    #[test]
    fn follow_skips_invalid_utf8_in_both_initial_and_appended_records() {
        let good = br#"{"timestamp":"now","level":"info","message":"good"}"#;
        let mut data = good.to_vec();
        data.push(b'\n');
        data.extend_from_slice(good);
        let invalid = data.len() - 3;
        data[invalid] = 0xff;
        let tail = tail_entries(&data, None, 1);
        assert_eq!(tail[0].message, "good");
        assert_eq!(log_entries(&data, None).count(), 1);
    }

    #[test]
    fn follow_recognizes_same_size_truncation_with_a_repeated_suffix() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.log");
        let mut cursor = LogCursor::default();
        let line = |message: &str| {
            format!(r#"{{"timestamp":"now","level":"info","message":"{message}"}}"#) + "\n"
        };
        let first = line("old");
        let suffix = "a".repeat(300);
        let old = first.clone() + &line(&suffix);
        let new = line(&("b".repeat(first.len()) + &suffix));
        assert_eq!(old.len(), new.len());
        std::fs::write(&path, &old).unwrap();
        assert_eq!(cursor.read(&path).unwrap(), old.as_bytes());
        std::fs::write(&path, &new).unwrap();
        assert_eq!(cursor.read(&path).unwrap(), new.as_bytes());
        assert!(cursor.read(&path).unwrap().is_empty());
    }

    #[test]
    fn follow_detects_regrowth_and_replacement_with_identical_overlap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.log");
        let mut cursor = LogCursor::default();
        let first = "a\n".repeat(OVERLAP);
        std::fs::write(&path, &first).unwrap();
        assert_eq!(cursor.read(&path).unwrap(), first.as_bytes());
        append(&path, b"extra\n");
        assert_eq!(cursor.read(&path).unwrap(), b"extra\n");
        for n in [first.len() + 6, first.len() * 2] {
            let data = format!("{}\n", "b".repeat(n - 1));
            std::fs::write(&path, &data).unwrap();
            assert_eq!(cursor.read(&path).unwrap(), data.as_bytes());
        }
        std::fs::rename(&path, dir.path().join("old.log")).unwrap();
        let replacement = format!("{}\nnew\n", "b".repeat(first.len() * 2 - 1));
        std::fs::write(&path, &replacement).unwrap();
        assert_eq!(cursor.read(&path).unwrap(), replacement.as_bytes());
        assert!(cursor.read(&path).unwrap().is_empty());
    }
}
