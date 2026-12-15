//! Output formats: WhatWeb-style brief lines, a verbose report, JSON and
//! XML.

use serde_json::{Map, Value, json};

use crate::engine::Detection;
use crate::rules::RuleSet;
use crate::scan::{PageResult, Report};

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const BLUE: &str = "\x1b[1;34m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const RED: &str = "\x1b[31m";
const CYAN: &str = "\x1b[36m";

fn paint(s: &str, code: &str, color: bool) -> String {
    if color {
        format!("{code}{s}{RESET}")
    } else {
        s.to_string()
    }
}

fn status_text(p: &PageResult) -> String {
    if p.reason.is_empty() {
        p.status.to_string()
    } else {
        format!("{} {}", p.status, p.reason)
    }
}

/// One plugin as `Name[versions][strings]`.
pub fn brief_plugin(d: &Detection, color: bool) -> String {
    let mut s = paint(&d.name, BOLD, color);
    if !d.versions.is_empty() {
        s.push('[');
        s.push_str(&paint(&d.versions.join(","), GREEN, color));
        s.push(']');
    }
    if !d.strings.is_empty() {
        s.push('[');
        s.push_str(&paint(&d.strings.join(","), CYAN, color));
        s.push(']');
    }
    s
}

fn with_ip(p: &PageResult) -> Vec<Detection> {
    let mut all = p.plugins.clone();
    if let Some(ip) = &p.ip {
        all.push(Detection {
            name: "IP".into(),
            category: "General".into(),
            versions: vec![],
            strings: vec![ip.clone()],
            certainty: 100,
            implied: false,
        });
        all.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    }
    all
}

/// The brief line for one response:
/// `http://host/ [200 OK] HTTPServer[nginx/1.25.3], Title[Home]`.
pub fn brief_line(p: &PageResult, color: bool) -> String {
    let code = match p.status {
        200..=299 => GREEN,
        300..=399 => YELLOW,
        _ => RED,
    };
    let plugins: Vec<String> = with_ip(p).iter().map(|d| brief_plugin(d, color)).collect();
    let mut line = format!(
        "{} [{}]",
        paint(&p.url, BLUE, color),
        paint(&status_text(p), code, color)
    );
    if !plugins.is_empty() {
        line.push(' ');
        line.push_str(&plugins.join(", "));
    }
    line
}

/// The error line for a target that could not be scanned.
pub fn error_line(target: &str, error: &str, color: bool) -> String {
    format!(
        "{} {}",
        paint(&format!("ERROR Opening: {target}"), RED, color),
        error
    )
}

/// The brief lines for a report, one per response, and the error if any.
pub fn brief(r: &Report, color: bool) -> (Vec<String>, Option<String>) {
    let lines = r.pages.iter().map(|p| brief_line(p, color)).collect();
    let err = r.error.as_ref().map(|e| {
        let at = r
            .pages
            .last()
            .map(|_| r.target.as_str())
            .unwrap_or(&r.target);
        error_line(at, e, color)
    });
    (lines, err)
}

/// The verbose report for one response.
pub fn verbose(p: &PageResult, rules: &RuleSet, color: bool) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "WhatWeb-rs report for {}\n",
        paint(&p.url, BLUE, color)
    ));
    s.push_str(&format!("Status    : {}\n", status_text(p)));
    let title = p
        .plugins
        .iter()
        .find(|d| d.name == "Title")
        .and_then(|d| d.strings.first())
        .map(String::as_str)
        .unwrap_or("<None>");
    s.push_str(&format!("Title     : {title}\n"));
    s.push_str(&format!(
        "IP        : {}\n",
        p.ip.as_deref().unwrap_or("<Unknown>")
    ));
    let names: Vec<String> = with_ip(p).iter().map(|d| brief_plugin(d, color)).collect();
    s.push_str(&format!("Summary   : {}\n\n", names.join(", ")));
    s.push_str("Detected Plugins:\n");
    for d in &p.plugins {
        s.push_str(&format!("[ {} ]\n", paint(&d.name, BOLD, color)));
        if let Some(pl) = rules.get(&d.name)
            && !pl.description.is_empty()
        {
            s.push_str(&format!("\t{}\n", pl.description));
        }
        s.push('\n');
        for v in &d.versions {
            s.push_str(&format!("\tVersion      : {}\n", paint(v, GREEN, color)));
        }
        for v in &d.strings {
            s.push_str(&format!("\tString       : {}\n", paint(v, CYAN, color)));
        }
        s.push_str(&format!("\tCategory     : {}\n", d.category));
        if d.certainty < 100 {
            s.push_str(&format!("\tCertainty    : {}%\n", d.certainty));
        }
        if d.implied {
            s.push_str("\tImplied by another plugin\n");
        }
        if let Some(w) = rules
            .get(&d.name)
            .map(|p| &p.website)
            .filter(|w| !w.is_empty())
        {
            s.push_str(&format!("\tWebsite      : {w}\n"));
        }
        s.push('\n');
    }
    s
}

/// The JSON object for one response.
pub fn json_page(p: &PageResult) -> Value {
    let mut plugins = Map::new();
    for d in &p.plugins {
        let mut o = Map::new();
        o.insert("category".into(), json!(d.category));
        o.insert("certainty".into(), json!(d.certainty));
        if !d.versions.is_empty() {
            o.insert("version".into(), json!(d.versions));
        }
        if !d.strings.is_empty() {
            o.insert("string".into(), json!(d.strings));
        }
        if d.implied {
            o.insert("implied".into(), json!(true));
        }
        plugins.insert(d.name.clone(), Value::Object(o));
    }
    json!({
        "target": p.url,
        "http_status": p.status,
        "status": p.reason,
        "ip": p.ip,
        "plugins": plugins,
    })
}

/// The JSON entries for a report: one per response, then one for the
/// error if there was one.
pub fn json_report(r: &Report) -> Vec<Value> {
    let mut v: Vec<Value> = r.pages.iter().map(json_page).collect();
    if let Some(e) = &r.error {
        v.push(json!({"target": r.target, "error": e}));
    }
    v
}

fn xml_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            c if (c as u32) < 0x20 && c != '\t' && c != '\n' && c != '\r' => {}
            c => o.push(c),
        }
    }
    o
}

/// The XML document for all reports.
pub fn xml(reports: &[Report]) -> String {
    let mut s = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<log>\n");
    for r in reports {
        for p in &r.pages {
            s.push_str("<target>\n");
            s.push_str(&format!("\t<uri>{}</uri>\n", xml_escape(&p.url)));
            s.push_str(&format!("\t<http-status>{}</http-status>\n", p.status));
            if let Some(ip) = &p.ip {
                s.push_str(&format!("\t<ip>{}</ip>\n", xml_escape(ip)));
            }
            for d in &p.plugins {
                s.push_str("\t<plugin>\n");
                s.push_str(&format!("\t\t<name>{}</name>\n", xml_escape(&d.name)));
                s.push_str(&format!(
                    "\t\t<category>{}</category>\n",
                    xml_escape(&d.category)
                ));
                for v in &d.versions {
                    s.push_str(&format!("\t\t<version>{}</version>\n", xml_escape(v)));
                }
                for v in &d.strings {
                    s.push_str(&format!("\t\t<string>{}</string>\n", xml_escape(v)));
                }
                s.push_str(&format!("\t\t<certainty>{}</certainty>\n", d.certainty));
                s.push_str("\t</plugin>\n");
            }
            s.push_str("</target>\n");
        }
        if let Some(e) = &r.error {
            s.push_str(&format!(
                "<target>\n\t<uri>{}</uri>\n\t<error>{}</error>\n</target>\n",
                xml_escape(&r.target),
                xml_escape(e)
            ));
        }
    }
    s.push_str("</log>\n");
    s
}

/// The --list-plugins table.
pub fn plugin_list(rules: &RuleSet) -> String {
    let width = rules
        .plugins
        .iter()
        .map(|p| p.name.len())
        .max()
        .unwrap_or(4)
        .max(6);
    let mut s = format!("{:<width$}  {:<22} Description\n", "Plugin", "Category");
    for p in &rules.plugins {
        s.push_str(&format!(
            "{:<width$}  {:<22} {}\n",
            p.name, p.category, p.description
        ));
    }
    s.push_str(&format!("\n{} plugins\n", rules.plugins.len()));
    s
}

/// The --info-plugins text for the plugins matching `search`.
pub fn plugin_info(rules: &RuleSet, search: &str) -> String {
    let mut s = String::new();
    let found = rules.search(search);
    for p in &found {
        s.push_str(&format!("Plugin:      {}\n", p.name));
        s.push_str(&format!("Category:    {}\n", p.category));
        if !p.description.is_empty() {
            s.push_str(&format!("Description: {}\n", p.description));
        }
        if !p.website.is_empty() {
            s.push_str(&format!("Website:     {}\n", p.website));
        }
        if !p.implies.is_empty() {
            s.push_str(&format!("Implies:     {}\n", p.implies.join(", ")));
        }
        s.push_str(&format!("Rule file:   {}\n", p.file));
        s.push_str("Matches:\n");
        for m in &p.matchers {
            let mut d = format!("  {}", m.source.as_str());
            if let Some(n) = &m.name {
                d.push_str(&format!(" {n}"));
            }
            if let Some(path) = &m.path {
                d.push_str(&format!(" {path}"));
            }
            if m.absent {
                d.push_str(" absent");
            }
            if let Some(t) = &m.text {
                d.push_str(&format!(" text {t:?}"));
            }
            if m.regex.as_str() != r"(?s)\A(.*)\z" {
                d.push_str(&format!(" regex {:?}", m.regex.as_str()));
            }
            if let Some(h) = m.mmh3 {
                d.push_str(&format!(" mmh3 {h}"));
            }
            if let Some(h) = &m.md5 {
                d.push_str(&format!(" md5 {h}"));
            }
            if m.source.aggressive() {
                d.push_str(" (aggression 3)");
            }
            if m.certainty < 100 {
                d.push_str(&format!(" certainty {}", m.certainty));
            }
            s.push_str(&d);
            s.push('\n');
        }
        s.push('\n');
    }
    s.push_str(&format!(
        "{} of {} plugins\n",
        found.len(),
        rules.plugins.len()
    ));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn det(name: &str, v: &[&str], s: &[&str]) -> Detection {
        Detection {
            name: name.into(),
            category: "Test".into(),
            versions: v.iter().map(|x| x.to_string()).collect(),
            strings: s.iter().map(|x| x.to_string()).collect(),
            certainty: 100,
            implied: false,
        }
    }

    fn page() -> PageResult {
        PageResult {
            url: "http://127.0.0.1:8080/".into(),
            status: 200,
            reason: "OK".into(),
            ip: Some("127.0.0.1".into()),
            plugins: vec![
                det("HTTPServer", &[], &["nginx/1.25.3"]),
                det("nginx", &["1.25.3"], &[]),
                Detection {
                    certainty: 75,
                    implied: true,
                    ..det("PHP", &[], &[])
                },
                det("Title", &[], &["Hi & <bye>"]),
            ],
        }
    }

    #[test]
    fn brief_format() {
        assert_eq!(
            brief_line(&page(), false),
            "http://127.0.0.1:8080/ [200 OK] HTTPServer[nginx/1.25.3], IP[127.0.0.1], nginx[1.25.3], PHP, Title[Hi & <bye>]"
        );
        let c = brief_line(&page(), true);
        assert!(c.contains("\x1b[1;34mhttp://127.0.0.1:8080/\x1b[0m"));
        assert!(c.contains("\x1b[32m200 OK"));
        let mut p = page();
        p.status = 301;
        p.reason = String::new();
        p.plugins.clear();
        p.ip = None;
        assert_eq!(brief_line(&p, false), "http://127.0.0.1:8080/ [301]");
        assert!(brief_line(&p, true).contains("\x1b[33m301"));
        p.status = 500;
        assert!(brief_line(&p, true).contains("\x1b[31m500"));
    }

    #[test]
    fn brief_report_and_error() {
        let r = Report {
            target: "http://x/".into(),
            pages: vec![page()],
            error: Some("Timed out".into()),
        };
        let (lines, err) = brief(&r, false);
        assert_eq!(lines.len(), 1);
        assert_eq!(err.unwrap(), "ERROR Opening: http://x/ Timed out");
    }

    #[test]
    fn verbose_report() {
        let rules = RuleSet::builtin().unwrap();
        let v = verbose(&page(), &rules, false);
        assert!(v.contains("Status    : 200 OK"));
        assert!(v.contains("Title     : Hi & <bye>"));
        assert!(v.contains("[ nginx ]"));
        assert!(v.contains("\tVersion      : 1.25.3"));
        assert!(v.contains("Certainty    : 75%"));
        assert!(v.contains("Implied by another plugin"));
        assert!(v.contains("Website      : https://nginx.org/"));
        let mut p = page();
        p.plugins.clear();
        p.ip = None;
        let v = verbose(&p, &rules, true);
        assert!(v.contains("Title     : <None>"));
        assert!(v.contains("IP        : <Unknown>"));
    }

    #[test]
    fn json_and_xml() {
        let r = Report {
            target: "http://x/".into(),
            pages: vec![page()],
            error: Some("Timed out".into()),
        };
        let j = json_report(&r);
        assert_eq!(j.len(), 2);
        assert_eq!(j[0]["http_status"], 200);
        assert_eq!(j[0]["plugins"]["nginx"]["version"][0], "1.25.3");
        assert_eq!(j[0]["plugins"]["PHP"]["implied"], true);
        assert!(j[0]["plugins"]["PHP"].get("version").is_none());
        assert_eq!(j[1]["error"], "Timed out");
        let x = xml(&[r]);
        assert!(x.starts_with("<?xml"));
        assert!(x.contains("<string>Hi &amp; &lt;bye&gt;</string>"));
        assert!(x.contains("<error>Timed out</error>"));
        assert_eq!(xml_escape("a\"'\u{1}b\t"), "a&quot;&apos;b\t");
    }

    #[test]
    fn plugin_listing() {
        let rules = RuleSet::builtin().unwrap();
        let l = plugin_list(&rules);
        assert!(l.contains("WordPress"));
        assert!(l.ends_with(&format!("{} plugins\n", rules.plugins.len())));
        let i = plugin_info(&rules, "wordpress");
        assert!(i.contains("Plugin:      WordPress"));
        assert!(i.contains("(aggression 3)"));
        assert!(i.contains("meta generator"));
        let i = plugin_info(&rules, "nothing-like-this");
        assert!(i.starts_with("0 of"));
    }
}
