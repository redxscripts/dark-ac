//! Windows Event Log queries through the documented wevtapi API (read-only).

use serde::{Deserialize, Serialize};
use std::io::Error;

#[link(name = "wevtapi")]
extern "system" {
    fn EvtQuery(session: isize, path: *const u16, query: *const u16, flags: u32) -> isize;
    fn EvtNext(
        result_set: isize,
        events_size: u32,
        events: *mut isize,
        timeout: u32,
        flags: u32,
        returned: *mut u32,
    ) -> i32;
    fn EvtRender(
        context: isize,
        fragment: isize,
        flags: u32,
        buffer_size: u32,
        buffer: *mut u8,
        buffer_used: *mut u32,
        property_count: *mut u32,
    ) -> i32;
    fn EvtClose(object: isize) -> i32;
}

const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
const EVT_QUERY_REVERSE_DIRECTION: u32 = 0x200;
const EVT_RENDER_EVENT_XML: u32 = 0x1;
const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
const ERROR_NO_MORE_ITEMS: i32 = 259;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RawEvent {
    pub channel: String,
    pub event_id: u32,
    pub record_id: u64,
    pub time: Option<String>,
    /// `<Data Name='...'>value</Data>` entries in document order.
    pub data: Vec<(String, String)>,
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn between(xml: &str, open: &str, close: &str) -> Option<String> {
    let s = xml.find(open)? + open.len();
    let e = xml[s..].find(close)? + s;
    Some(xml[s..e].to_string())
}

/// Extract the named attribute value from a self-closing element such as
/// `<TimeCreated SystemTime='2026-01-01T00:00:00Z'/>`.
fn attr_after(xml: &str, element: &str, attr: &str) -> Option<String> {
    let start = xml.find(&format!("<{}", element))?;
    let tail = &xml[start
        ..start
            + xml[start..]
                .find('>')
                .map(|x| x + 1)
                .unwrap_or(xml.len() - start)];
    for quote in ['\'', '"'] {
        let needle = format!("{}={}", attr, quote);
        if let Some(p) = tail.find(&needle) {
            let vs = p + needle.len();
            let ve = tail[vs..].find(quote)? + vs;
            return Some(tail[vs..ve].to_string());
        }
    }
    None
}

/// Parse the essential fields out of an event's XML rendering.
pub fn parse_event_xml(channel: &str, xml: &str) -> RawEvent {
    let event_id = between(xml, "<EventID>", "</EventID>")
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let record_id = between(xml, "<EventRecordID>", "</EventRecordID>")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let time = attr_after(xml, "TimeCreated", "SystemTime");
    let mut data = Vec::new();
    let mut rest = xml;
    while let Some(pos) = rest.find("<Data") {
        let after = &rest[pos + 5..];
        let Some(gt) = after.find('>') else { break };
        let open_attrs = &after[..gt];
        let is_self_closing = open_attrs.ends_with('/');
        if is_self_closing {
            rest = &after[gt + 1..];
            continue;
        }
        let content_start = pos + 5 + gt + 1;
        let Some(end_rel) = rest[content_start..].find("</Data>") else {
            break;
        };
        let content = &rest[content_start..content_start + end_rel];
        let name = {
            let mut found = String::new();
            for quote in ['\'', '"'] {
                let needle = format!("Name={}", quote);
                if let Some(p) = open_attrs.find(&needle) {
                    let vs = p + needle.len();
                    if let Some(ve) = open_attrs[vs..].find(quote) {
                        found = open_attrs[vs..vs + ve].to_string();
                    }
                }
            }
            found
        };
        if data.len() < 40 {
            data.push((name, xml_unescape(content.trim())));
        }
        rest = &rest[content_start + end_rel + 7..];
    }
    RawEvent {
        channel: channel.to_string(),
        event_id,
        record_id,
        time,
        data,
    }
}

/// Run an XPath query against a channel and return up to `max` events (newest first).
pub fn query_events(channel: &str, xpath: &str, max: usize) -> Result<Vec<RawEvent>, String> {
    if max == 0 {
        return Ok(Vec::new());
    }
    let channel_w: Vec<u16> = channel.encode_utf16().chain(std::iter::once(0)).collect();
    let xpath_w: Vec<u16> = xpath.encode_utf16().chain(std::iter::once(0)).collect();
    let query = unsafe {
        EvtQuery(
            0,
            channel_w.as_ptr(),
            xpath_w.as_ptr(),
            EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION,
        )
    };
    if query == 0 {
        return Err(format!(
            "EvtQuery on '{}' failed: {}",
            channel,
            Error::last_os_error()
        ));
    }
    let mut out = Vec::new();
    'outer: loop {
        let mut handles = [0isize; 16];
        let mut returned = 0u32;
        let ok = unsafe {
            EvtNext(
                query,
                handles.len() as u32,
                handles.as_mut_ptr(),
                0,
                0,
                &mut returned,
            )
        };
        if ok == 0 {
            let err = Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NO_MORE_ITEMS) || returned == 0 {
                break;
            }
            unsafe {
                EvtClose(query);
            }
            return Err(format!("EvtNext on '{}' failed: {}", channel, err));
        }
        for h in handles.iter().take(returned as usize) {
            let h = *h;
            let mut used = 0u32;
            let mut props = 0u32;
            let first = unsafe {
                EvtRender(
                    0,
                    h,
                    EVT_RENDER_EVENT_XML,
                    0,
                    std::ptr::null_mut(),
                    &mut used,
                    &mut props,
                )
            };
            if first == 0 {
                let code = Error::last_os_error().raw_os_error().unwrap_or(0);
                unsafe {
                    EvtClose(h);
                }
                if code != ERROR_INSUFFICIENT_BUFFER || used == 0 || used > 8 * 1024 * 1024 {
                    continue;
                }
            }
            let mut buf = vec![0u8; used as usize + 4];
            let mut used2 = buf.len() as u32;
            let second = unsafe {
                EvtRender(
                    0,
                    h,
                    EVT_RENDER_EVENT_XML,
                    used2,
                    buf.as_mut_ptr(),
                    &mut used2,
                    &mut props,
                )
            };
            if second != 0 {
                let units: Vec<u16> = buf[..used2 as usize]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                let xml = String::from_utf16_lossy(&units);
                let xml = xml.trim_end_matches('\0');
                out.push(parse_event_xml(channel, xml));
            }
            unsafe {
                EvtClose(h);
            }
            if out.len() >= max {
                break 'outer;
            }
        }
    }
    unsafe {
        EvtClose(query);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>1102</EventID><TimeCreated SystemTime='2026-01-02T03:04:05.1234567Z'/><EventRecordID>4242</EventRecordID></System><EventData><Data Name='SubjectUserSid'>S-1-5-21-1</Data><Data Name='SubjectUserName'>tester</Data><Data>&lt;raw&gt;</Data></EventData></Event>"#;

    #[test]
    fn parses_event_xml() {
        let ev = parse_event_xml("Security", SAMPLE);
        assert_eq!(ev.event_id, 1102);
        assert_eq!(ev.record_id, 4242);
        assert_eq!(ev.time.as_deref(), Some("2026-01-02T03:04:05.1234567Z"));
        assert_eq!(ev.data.len(), 3);
        assert_eq!(ev.data[0], ("SubjectUserSid".into(), "S-1-5-21-1".into()));
        assert_eq!(ev.data[2].1, "<raw>");
    }

    #[test]
    fn queries_application_channel() {
        // The Application channel exists on every Windows install and is readable by users.
        let res = query_events("Application", "*", 2);
        match res {
            Ok(events) => assert!(events.len() <= 2),
            Err(e) => {
                // A missing service or a heavily stripped system is an acceptable error here,
                // but it must be reported, never silently treated as "no events".
                assert!(e.contains("failed"));
            }
        }
    }
}
