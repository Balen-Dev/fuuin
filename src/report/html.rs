//! The report page: the evidence embedded as one JSON object in a fixed
//! template.

use crate::report::folder::Folder;
use crate::report::signs::HOUSEKEEPING;
use crate::report::verdict::ReportJson;
use crate::ui::report::sanitize;
use serde_json::{Value, json};

/// The page, with [`PLACEHOLDER`] where the data object goes.
pub const TEMPLATE: &str = include_str!("template.html");
/// The marker inside the template's data script that the JSON replaces.
pub const PLACEHOLDER: &str = "/*__FUUIN_DATA__*/";

/// `json` with `<`, `>`, `&`, U+2028 and U+2029 written as `\u` escapes,
/// so it can sit inside a `<script>` element without closing it or
/// opening a comment. The result is still JSON with the same strings.
pub fn escape_for_script(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

/// Replaces every string in `v`, object keys included, with its
/// sanitised form (control and bidi characters as U+FFFD).
pub fn sanitize_value(v: &mut Value) {
    match v {
        Value::String(s) => *s = sanitize(s),
        Value::Array(items) => items.iter_mut().for_each(sanitize_value),
        Value::Object(map) => {
            let old = std::mem::take(map);
            for (k, mut item) in old {
                sanitize_value(&mut item);
                map.insert(sanitize(&k), item);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// The object the page renders from; absent files are `null`. Every
/// string is sanitised except the console text, which `clean_console`
/// already cleaned and which keeps its newlines and tabs.
pub fn data_object(f: &Folder, r: &ReportJson) -> Value {
    let mut data = json!({
        "report": r,
        "meta": f.meta,
        "virustotal": f.virustotal,
        "memory": f.memory,
        "filesystem": f.filesystem,
        "connections": f.connections,
        "dns": f.dns,
        "commands": f.commands,
        "console": f.console,
        "files": f.files,
        "housekeeping": HOUSEKEEPING,
    });
    sanitize_value(&mut data);
    if let Some(c) = &f.console {
        data["console"]["text"] = Value::String(c.text.clone());
    }
    data
}

/// The page for `f` and its report `r`.
pub fn render_html(f: &Folder, r: &ReportJson) -> String {
    let json = data_object(f, r).to_string();
    TEMPLATE.replacen(PLACEHOLDER, &escape_for_script(&json), 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::fixture;
    use crate::report::folder::read_folder;
    use crate::report::verdict::build;
    use std::fs;

    const DATA_OPEN: &str = r#"<script id="fuuin-data" type="application/json">"#;

    #[test]
    fn escape_blocks_every_breakout() {
        let s =
            escape_for_script(r#"{"a":"</script><!-- "}"#.replace("\\u2028", "\u{2028}").as_str());
        assert!(!s.contains('<') && !s.contains('>') && !s.contains('&'));
        assert!(!s.contains('\u{2028}') && !s.contains('\u{2029}'));
        assert_eq!(
            serde_json::from_str::<Value>(&s).unwrap()["a"],
            "</script><!--\u{2028}"
        );
        let s = escape_for_script("\"a&b\u{2029}\"");
        assert_eq!(serde_json::from_str::<Value>(&s).unwrap(), "a&b\u{2029}");
    }

    #[test]
    fn template_has_one_placeholder() {
        assert_eq!(TEMPLATE.matches(PLACEHOLDER).count(), 1);
        assert!(TEMPLATE.contains(&format!("{DATA_OPEN}{PLACEHOLDER}</script>")));
    }

    #[test]
    fn sanitize_value_reaches_keys_and_nested_strings() {
        let mut v = serde_json::json!({"k\u{202E}": ["a\u{0}b", {"x": "\u{2066}"}], "n": 1});
        sanitize_value(&mut v);
        assert_eq!(
            v,
            serde_json::json!({"k\u{FFFD}": ["a\u{FFFD}b", {"x": "\u{FFFD}"}], "n": 1})
        );
    }

    #[test]
    fn busy_page_is_safe_and_self_contained() {
        let dir = fixture("busy");
        let f = read_folder(&dir).unwrap();
        let r = build(&f, 1_795_341_600);
        let page = render_html(&f, &r);

        assert_eq!(
            page.matches("</script>").count(),
            TEMPLATE.matches("</script>").count()
        );
        assert!(!page.contains("<img"));
        assert!(!page.contains(PLACEHOLDER));
        for bad in ["http://", "https://", "src=\"", "href=\""] {
            assert_eq!(page.matches(bad).count(), 0, "{bad}");
            assert!(!TEMPLATE.contains(bad), "{bad}");
        }
        assert!(TEMPLATE.contains("Content-Security-Policy"));
        for bad in ["innerHTML", "onerror", "onclick"] {
            assert!(!TEMPLATE.contains(bad), "{bad}");
        }

        let start = page.find(DATA_OPEN).unwrap() + DATA_OPEN.len();
        let end = start + page[start..].find("</script>").unwrap();
        assert!(!page[start..end].contains('<'));
        let data: Value = serde_json::from_str(&page[start..end]).unwrap();
        assert_eq!(data["report"]["verdict"]["band"], "critical");
        let text = data["console"]["text"].as_str().unwrap();
        assert!(
            text.contains("</script><img src=x onerror=alert(1)>\n"),
            "{text}"
        );
        assert!(text.contains('\n') && !text.contains('\u{202E}'));
        assert_eq!(data["console"]["cut_bytes"], 0);
        for key in [
            "meta",
            "virustotal",
            "memory",
            "filesystem",
            "connections",
            "dns",
        ] {
            assert!(data[key].is_object(), "{key}");
        }
        assert!(data["commands"].is_array());
        assert!(data["files"].as_array().unwrap().len() >= 9);
        assert_eq!(
            data["housekeeping"].as_array().unwrap().len(),
            crate::report::signs::HOUSEKEEPING.len()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn absent_files_are_null() {
        let dir = fixture("clean");
        let f = read_folder(&dir).unwrap();
        let data = data_object(&f, &build(&f, 0));
        assert!(data["memory"].is_null() && data["virustotal"].is_null());
        assert!(data["dns"].is_object() && data["console"].is_object());
        let _ = fs::remove_dir_all(&dir);
    }
}
