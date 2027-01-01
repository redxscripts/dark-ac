//! Scheduled task inspection by reading the Task Scheduler XML files (read-only).

use darkac_core::{CollectionIssue, ScheduledTaskInfo};
use std::path::{Path, PathBuf};

fn decode_task_xml(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else if bytes.len() >= 3 && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf {
        String::from_utf8_lossy(&bytes[3..]).to_string()
    } else {
        String::from_utf8_lossy(bytes).to_string()
    }
}

/// Text between `<tag>` and `</tag>`. If `last` is true, returns the last match.
pub fn tag_text(xml: &str, tag: &str, last: bool) -> Option<String> {
    let open_plain = format!("<{}>", tag);
    let open_attr_prefix = format!("<{} ", tag);
    let close = format!("</{}>", tag);
    let mut search_from = 0usize;
    let mut result = None;
    while let Some(rel) = xml[search_from..].find(&close) {
        let close_pos = search_from + rel;
        // Find the nearest opening tag before this close tag.
        let before = &xml[..close_pos];
        let open_pos = before
            .rfind(&open_plain)
            .map(|p| (p, open_plain.len()))
            .or_else(|| {
                before
                    .rfind(&open_attr_prefix)
                    .map(|p| (p, p + before[p..].find('>').map(|x| x + 1).unwrap_or(0)))
            });
        let Some((start, open_len)) = open_pos else {
            break;
        };
        let content_start = start + open_len;
        if content_start <= close_pos {
            result = Some(xml[content_start..close_pos].trim().to_string());
        }
        search_from = close_pos + close.len();
        if !last {
            break;
        }
    }
    result
}

fn parse_task_file(xml: &str, full_path: &Path, rel_name: &str) -> ScheduledTaskInfo {
    let command = tag_text(xml, "Command", false).unwrap_or_default();
    let arguments = tag_text(xml, "Arguments", false).unwrap_or_default();
    let author = tag_text(xml, "Author", false).unwrap_or_default();
    let hidden = tag_text(xml, "Hidden", false)
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let run_level = tag_text(xml, "RunLevel", false).unwrap_or_default();
    let user_id = tag_text(xml, "UserId", false).unwrap_or_default();
    let mut flags = Vec::new();
    if hidden {
        flags.push("hidden".to_string());
    }
    if run_level.eq_ignore_ascii_case("HighestAvailable") {
        flags.push("highest privileges".to_string());
    }
    if command.trim().is_empty() {
        flags.push("no command".to_string());
    }
    if !user_id.is_empty() {
        flags.push(format!("runs as {}", user_id));
    }
    if !author.is_empty() {
        flags.push(format!("author {}", author));
    }
    ScheduledTaskInfo {
        name: rel_name.to_string(),
        path: full_path.to_string_lossy().to_string(),
        command,
        arguments,
        author,
        hidden,
        flags,
    }
}

fn walk(
    dir: &Path,
    root: &Path,
    depth: u32,
    out: &mut Vec<ScheduledTaskInfo>,
    budget: &mut usize,
    failures: &mut usize,
) {
    if depth > 8 || *budget == 0 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        *failures += 1;
        return;
    };
    for entry in rd.flatten() {
        if *budget == 0 {
            break;
        }
        let path = entry.path();
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_dir() {
            walk(&path, root, depth + 1, out, budget, failures);
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        if size > 2 * 1024 * 1024 {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            *failures += 1;
            continue;
        };
        let xml = decode_task_xml(&bytes);
        let rel = path.strip_prefix(root).unwrap_or(&path);
        let rel_name = format!("\\{}", rel.to_string_lossy().replace('/', "\\"));
        out.push(parse_task_file(&xml, &path, &rel_name));
        *budget -= 1;
    }
}

/// Read scheduled task definitions from the Task Scheduler store.
pub fn collect_scheduled_tasks() -> (Vec<ScheduledTaskInfo>, Vec<CollectionIssue>) {
    let root: PathBuf =
        PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()))
            .join("System32\\Tasks");
    let mut tasks = Vec::new();
    let mut issues = Vec::new();
    let mut budget = 2500usize;
    let mut failures = 0usize;
    if !root.is_dir() {
        issues.push(CollectionIssue::unavailable(
            "scheduled_tasks",
            &root.to_string_lossy(),
            "Task Scheduler store folder was not found.",
        ));
        return (tasks, issues);
    }
    walk(&root, &root, 0, &mut tasks, &mut budget, &mut failures);
    if failures > 0 {
        issues.push(CollectionIssue::degraded(
            "scheduled_tasks",
            &root.to_string_lossy(),
            format!(
                "{} task files could not be read (access denied or vanished).",
                failures
            ),
            true,
        ));
    }
    (tasks, issues)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_task_xml_fields() {
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>PC\user</Author></RegistrationInfo>
  <Triggers><LogonTrigger><UserId>PC\user</UserId></LogonTrigger></Triggers>
  <Settings><Hidden>true</Hidden><RunLevel>HighestAvailable</RunLevel></Settings>
  <Actions Context="Author"><Exec><Command>powershell.exe</Command><Arguments>-w hidden -enc AAA</Arguments></Exec></Actions>
</Task>"#;
        let info = parse_task_file(
            xml,
            Path::new("C:\\Windows\\System32\\Tasks\\Probe"),
            "\\Probe",
        );
        assert_eq!(info.command, "powershell.exe");
        assert_eq!(info.arguments, "-w hidden -enc AAA");
        assert_eq!(info.author, "PC\\user");
        assert!(info.hidden);
        assert!(info.flags.iter().any(|f| f == "hidden"));
        assert!(info.flags.iter().any(|f| f == "highest privileges"));
    }

    #[test]
    fn decodes_utf16_task_files() {
        let mut bytes = vec![0xff, 0xfe];
        for u in "<Command>x.exe</Command>".encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        let s = decode_task_xml(&bytes);
        assert_eq!(tag_text(&s, "Command", false).as_deref(), Some("x.exe"));
    }

    #[test]
    fn collects_local_tasks_when_present() {
        let (tasks, issues) = collect_scheduled_tasks();
        // The Task Scheduler store is normally readable only with administrator rights.
        // A standard user must get a recorded collection issue instead of silent emptiness.
        if tasks.is_empty() {
            assert!(
                !issues.is_empty(),
                "empty task list must be reported as a collection issue"
            );
        } else {
            assert!(
                tasks.iter().all(|t| t.name.starts_with('\\')),
                "task names use the Task Scheduler path form"
            );
        }
    }
}
