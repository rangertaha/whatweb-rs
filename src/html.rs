//! The few parts of an HTML page the rules look at: the title, meta tags,
//! script sources, link targets and a meta refresh. A handful of regular
//! expressions is enough for that; pages that hide these in scripts are
//! still covered by the body rules.

use std::sync::LazyLock;

use regex::Regex;

static TITLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<title\b[^>]*>(.*?)</title\s*>").unwrap());
static TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<(meta|script|link)\b((?:[^>"']|"[^"]*"|'[^']*')*)>"#).unwrap()
});
static ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?"#)
        .unwrap()
});
static SPACE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").unwrap());

/// A meta tag: `name`, `property` or `http-equiv` (lower-cased) and its
/// content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    pub name: String,
    pub content: String,
}

/// A link tag's `rel` (lower-cased) and `href`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub rel: String,
    pub href: String,
}

/// What the rules use from a page.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Page {
    pub title: Option<String>,
    pub metas: Vec<Meta>,
    pub scripts: Vec<String>,
    pub links: Vec<Link>,
}

/// Replaces the common character references.
pub fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let end = rest.find(';').filter(|e| *e <= 10);
        let Some(end) = end else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let ent = &rest[1..end];
        let ch = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            _ => {
                if let Some(h) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
                    u32::from_str_radix(h, 16).ok().and_then(char::from_u32)
                } else if let Some(d) = ent.strip_prefix('#') {
                    d.parse().ok().and_then(char::from_u32)
                } else {
                    None
                }
            }
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The attributes of a tag, names lower-cased, values decoded.
pub fn attributes(tag: &str) -> Vec<(String, String)> {
    ATTR.captures_iter(tag)
        .map(|c| {
            let v = c
                .get(2)
                .or_else(|| c.get(3))
                .or_else(|| c.get(4))
                .map(|m| decode_entities(m.as_str()))
                .unwrap_or_default();
            (c[1].to_ascii_lowercase(), v)
        })
        .collect()
}

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// Pulls the title, meta tags, script sources and links out of `body`.
pub fn parse(body: &str) -> Page {
    let mut page = Page {
        title: TITLE.captures(body).map(|c| {
            let t = decode_entities(&c[1]);
            SPACE.replace_all(t.trim(), " ").into_owned()
        }),
        ..Page::default()
    };
    for c in TAG.captures_iter(body) {
        let attrs = attributes(&c[2]);
        match c[1].to_ascii_lowercase().as_str() {
            "meta" => {
                let name = attr(&attrs, "name")
                    .or_else(|| attr(&attrs, "property"))
                    .or_else(|| attr(&attrs, "http-equiv"));
                if let (Some(n), Some(content)) = (name, attr(&attrs, "content")) {
                    page.metas.push(Meta {
                        name: n.to_ascii_lowercase(),
                        content: content.to_string(),
                    });
                }
            }
            "script" => {
                if let Some(src) = attr(&attrs, "src") {
                    page.scripts.push(src.to_string());
                }
            }
            _ => {
                if let Some(href) = attr(&attrs, "href") {
                    page.links.push(Link {
                        rel: attr(&attrs, "rel").unwrap_or("").to_ascii_lowercase(),
                        href: href.to_string(),
                    });
                }
            }
        }
    }
    page
}

impl Page {
    /// The target of a `<meta http-equiv="refresh">`, if there is one.
    pub fn meta_refresh(&self) -> Option<String> {
        let m = self.metas.iter().find(|m| m.name == "refresh")?;
        let lower = m.content.to_ascii_lowercase();
        let i = lower.find("url=")?;
        let url = m.content[i + 4..]
            .trim()
            .trim_matches(['\'', '"'])
            .trim()
            .to_string();
        (!url.is_empty()).then_some(url)
    }

    /// The favicon link, if the page names one.
    pub fn icon(&self) -> Option<&str> {
        self.links
            .iter()
            .find(|l| l.rel.split_whitespace().any(|r| r == "icon"))
            .map(|l| l.href.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = r#"<!DOCTYPE html><html><head>
<TITLE>
  Hello &amp;   world </TITLE>
<meta name="Generator" content="WordPress 6.4.2">
<meta property='og:title' content='Hi'>
<meta http-equiv="refresh" content="0; URL='/next'">
<meta charset=utf-8>
<link rel="shortcut icon" href="/static/fav.ico">
<link rel=stylesheet href=/a.css?x=1&amp;y=2>
<script src="/js/jquery-3.7.1.min.js"></script>
<script>var a = "<script src='/not.js'>";</script>
<script data-x="a>b" src="/b.js"></script>
</head></html>"#;

    #[test]
    fn parses_page_parts() {
        let p = parse(PAGE);
        assert_eq!(p.title.as_deref(), Some("Hello & world"));
        assert_eq!(p.metas[0].name, "generator");
        assert_eq!(p.metas[0].content, "WordPress 6.4.2");
        assert_eq!(p.metas[1].name, "og:title");
        assert_eq!(p.meta_refresh().as_deref(), Some("/next"));
        assert_eq!(p.icon(), Some("/static/fav.ico"));
        assert_eq!(p.links[1].href, "/a.css?x=1&y=2");
        assert!(p.scripts.contains(&"/js/jquery-3.7.1.min.js".to_string()));
        assert!(p.scripts.contains(&"/b.js".to_string()));
    }

    #[test]
    fn no_title_no_refresh() {
        let p = parse("<html><body>plain</body></html>");
        assert_eq!(p.title, None);
        assert_eq!(p.meta_refresh(), None);
        assert_eq!(p.icon(), None);
        let p = parse(r#"<meta http-equiv="refresh" content="5">"#);
        assert_eq!(p.meta_refresh(), None);
    }

    #[test]
    fn entities() {
        assert_eq!(
            decode_entities("a &lt;b&gt; &#65;&#x42; &bogus; & x"),
            "a <b> AB &bogus; & x"
        );
        assert_eq!(decode_entities("&quot;&apos;&nbsp;"), "\"' ");
        assert_eq!(decode_entities("&#xZZ;"), "&#xZZ;");
    }
}
