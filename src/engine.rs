//! Runs the rules over what was fetched for a target and collects the
//! plugins that matched, with their versions, strings and certainty.

use std::borrow::Cow;
use std::collections::HashMap;

use crate::html::Page;
use crate::rules::{Matcher, Plugin, RuleSet, Source};

/// One HTTP response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Response {
    /// The URL that was requested.
    pub url: String,
    pub status: u16,
    pub reason: String,
    /// Header names lower-cased, in the order received.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    /// The values of a header, ignoring the case of its name.
    pub fn header_values(&self, name: &str) -> impl Iterator<Item = &str> + '_ {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(&name))
            .map(|(_, v)| v.as_str())
    }

    /// The first value of a header.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.header_values(name).next()
    }

    /// The body as text (invalid UTF-8 replaced).
    pub fn text(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.body)
    }

    /// The cookies set by this response, as (name, value).
    pub fn cookies(&self) -> Vec<(&str, &str)> {
        self.header_values("set-cookie")
            .filter_map(|line| {
                let pair = line.split(';').next()?;
                let (n, v) = pair.split_once('=')?;
                let n = n.trim();
                (!n.is_empty()).then(|| (n, v.trim()))
            })
            .collect()
    }
}

/// A fetched favicon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Favicon {
    pub url: String,
    pub mmh3: i32,
    pub md5: String,
}

impl Favicon {
    /// Hashes favicon bytes fetched from `url`.
    pub fn new(url: &str, data: &[u8]) -> Favicon {
        Favicon {
            url: url.to_string(),
            mmh3: crate::hash::favicon_mmh3(data),
            md5: crate::hash::md5_hex(data),
        }
    }
}

/// Fields of the server's TLS certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertInfo {
    pub subject: Vec<String>,
    pub issuer: Vec<String>,
    pub san: Vec<String>,
}

/// Everything known about one response when the rules run.
pub struct Evidence<'a> {
    pub response: &'a Response,
    pub body: &'a str,
    pub body_lower: String,
    pub page: &'a Page,
    /// Responses for extra paths, by path (aggression 3 and 4).
    pub extra: &'a HashMap<String, Response>,
    pub favicon: Option<&'a Favicon>,
    pub tls: Option<&'a CertInfo>,
}

impl<'a> Evidence<'a> {
    /// Evidence for a response with nothing fetched beyond it.
    pub fn new(
        response: &'a Response,
        body: &'a str,
        page: &'a Page,
        extra: &'a HashMap<String, Response>,
    ) -> Evidence<'a> {
        Evidence {
            response,
            body,
            body_lower: body.to_lowercase(),
            page,
            extra,
            favicon: None,
            tls: None,
        }
    }
}

/// A plugin that matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub name: String,
    pub category: String,
    pub versions: Vec<String>,
    pub strings: Vec<String>,
    /// The highest certainty of the matches that hit, 1 to 100.
    pub certainty: u8,
    /// Reported only because another plugin implies it.
    pub implied: bool,
}

/// Headers too common to say anything about the site.
const COMMON_HEADERS: &[&str] = &[
    "accept-ch",
    "accept-ranges",
    "access-control-allow-credentials",
    "access-control-allow-headers",
    "access-control-allow-methods",
    "access-control-allow-origin",
    "access-control-expose-headers",
    "access-control-max-age",
    "age",
    "allow",
    "alt-svc",
    "cache-control",
    "connection",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-length",
    "content-location",
    "content-md5",
    "content-range",
    "content-security-policy",
    "content-security-policy-report-only",
    "content-type",
    "cross-origin-embedder-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "date",
    "etag",
    "expect-ct",
    "expires",
    "feature-policy",
    "keep-alive",
    "last-modified",
    "link",
    "location",
    "nel",
    "p3p",
    "permissions-policy",
    "pragma",
    "proxy-authenticate",
    "referrer-policy",
    "refresh",
    "report-to",
    "reporting-endpoints",
    "retry-after",
    "server",
    "server-timing",
    "set-cookie",
    "strict-transport-security",
    "timing-allow-origin",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "vary",
    "via",
    "warning",
    "www-authenticate",
    "x-content-type-options",
    "x-frame-options",
    "x-powered-by",
    "x-ua-compatible",
    "x-xss-protection",
];

fn cookie_name_matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => name == pattern,
    }
}

/// One hit of a matcher: the expanded version and string, if any.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hit {
    pub version: Option<String>,
    pub string: Option<String>,
}

fn expand(caps: &regex::Captures<'_>, template: Option<&str>) -> Option<String> {
    let t = template?;
    let mut out = String::new();
    caps.expand(t, &mut out);
    let out = out.trim().to_string();
    (!out.is_empty()).then_some(out)
}

/// The most hits one matcher reports for one value.
const MAX_HITS: usize = 20;

fn test_value(m: &Matcher, value: &str, lower: Option<&str>) -> Vec<Hit> {
    if let Some(t) = &m.text {
        let ok = match lower {
            Some(l) => l.contains(t.as_str()),
            None => value.to_lowercase().contains(t.as_str()),
        };
        if !ok {
            return Vec::new();
        }
    }
    if m.not.as_ref().is_some_and(|n| n.is_match(value)) {
        return Vec::new();
    }
    m.regex
        .captures_iter(value)
        .take(MAX_HITS)
        .map(|caps| Hit {
            version: expand(&caps, m.version.as_deref()),
            string: expand(&caps, m.string.as_deref()),
        })
        .collect()
}

fn fixed_hit(m: &Matcher, value: &str) -> Hit {
    match m.regex.captures(value) {
        Some(caps) => Hit {
            version: expand(&caps, m.version.as_deref()),
            string: expand(&caps, m.string.as_deref()),
        },
        None => Hit {
            version: None,
            string: m.string.clone().filter(|s| !s.contains('$')),
        },
    }
}

/// The hits of one matcher against the evidence.
pub fn run_matcher(m: &Matcher, ev: &Evidence<'_>) -> Vec<Hit> {
    if let Some(s) = &m.scheme
        && !ev.response.url.starts_with(&format!("{s}://"))
    {
        return Vec::new();
    }
    let r = ev.response;
    if m.source != Source::Url && m.status.as_ref().is_some_and(|s| !s.contains(&r.status)) {
        return Vec::new();
    }
    let name = m.name.as_deref().unwrap_or_default();
    let values: Vec<Cow<'_, str>> = match m.source {
        Source::Status => vec![Cow::Owned(r.status.to_string())],
        Source::Header => {
            let vals: Vec<_> = r.header_values(name).map(Cow::Borrowed).collect();
            if m.absent {
                return if vals.is_empty() {
                    vec![fixed_hit(m, "")]
                } else {
                    Vec::new()
                };
            }
            vals
        }
        Source::Cookie => r
            .cookies()
            .into_iter()
            .filter(|(n, _)| cookie_name_matches(name, n))
            .map(|(_, v)| Cow::Borrowed(v))
            .collect(),
        Source::SetCookie => r.header_values("set-cookie").map(Cow::Borrowed).collect(),
        Source::UncommonHeaders => {
            let mut v: Vec<Cow<'_, str>> = Vec::new();
            for (n, _) in &r.headers {
                if !COMMON_HEADERS.contains(&n.as_str()) && !v.iter().any(|x| x == n) {
                    v.push(Cow::Borrowed(n.as_str()));
                }
            }
            v
        }
        Source::Meta => ev
            .page
            .metas
            .iter()
            .filter(|x| x.name.eq_ignore_ascii_case(name))
            .map(|x| Cow::Borrowed(x.content.as_str()))
            .collect(),
        Source::Title => ev
            .page
            .title
            .iter()
            .map(|t| Cow::Borrowed(t.as_str()))
            .collect(),
        Source::Body => {
            return test_value(m, ev.body, Some(&ev.body_lower));
        }
        Source::Script => ev
            .page
            .scripts
            .iter()
            .map(|s| Cow::Borrowed(s.as_str()))
            .collect(),
        Source::Link => ev
            .page
            .links
            .iter()
            .map(|l| Cow::Borrowed(l.href.as_str()))
            .collect(),
        Source::Favicon => {
            let Some(f) = ev.favicon else {
                return Vec::new();
            };
            let ok = m.mmh3.is_some_and(|h| h == f.mmh3) || m.md5.as_deref() == Some(&f.md5);
            return if ok {
                vec![fixed_hit(m, &f.url)]
            } else {
                Vec::new()
            };
        }
        Source::Tls => {
            let Some(t) = ev.tls else {
                return Vec::new();
            };
            let field = match name {
                "subject" => &t.subject,
                "issuer" => &t.issuer,
                _ => &t.san,
            };
            field.iter().map(|s| Cow::Borrowed(s.as_str())).collect()
        }
        Source::Url => {
            let Some(x) = m.path.as_deref().and_then(|p| ev.extra.get(p)) else {
                return Vec::new();
            };
            if m.status.as_ref().is_some_and(|s| !s.contains(&x.status)) {
                return Vec::new();
            }
            if let Some(h) = &m.md5
                && crate::hash::md5_hex(&x.body) != *h
            {
                return Vec::new();
            }
            let text = x.text();
            return test_value(m, &text, None);
        }
    };
    values.iter().flat_map(|v| test_value(m, v, None)).collect()
}

fn push_unique(v: &mut Vec<String>, s: Option<String>) {
    if let Some(s) = s
        && !v.contains(&s)
    {
        v.push(s);
    }
}

/// Runs one plugin. `None` when nothing matched.
pub fn run_plugin(p: &Plugin, ev: &Evidence<'_>) -> Option<Detection> {
    let mut d = Detection {
        name: p.name.clone(),
        category: p.category.clone(),
        versions: Vec::new(),
        strings: Vec::new(),
        certainty: 0,
        implied: false,
    };
    for m in &p.matchers {
        let hits = run_matcher(m, ev);
        if hits.is_empty() {
            continue;
        }
        d.certainty = d.certainty.max(m.certainty);
        for h in hits {
            push_unique(&mut d.versions, h.version);
            push_unique(&mut d.strings, h.string);
        }
    }
    (d.certainty > 0).then_some(d)
}

/// Runs every plugin and adds the ones implied by those found. The result
/// is sorted by name, ignoring case.
pub fn evaluate(rules: &RuleSet, ev: &Evidence<'_>) -> Vec<Detection> {
    let mut found: Vec<Detection> = rules
        .plugins
        .iter()
        .filter_map(|p| run_plugin(p, ev))
        .collect();
    let mut i = 0;
    while i < found.len() {
        let implies = rules
            .get(&found[i].name)
            .map(|p| p.implies.clone())
            .unwrap_or_default();
        let certainty = found[i].certainty;
        for name in implies {
            if found.iter().any(|d| d.name.eq_ignore_ascii_case(&name)) {
                continue;
            }
            if let Some(p) = rules.get(&name) {
                found.push(Detection {
                    name: p.name.clone(),
                    category: p.category.clone(),
                    versions: Vec::new(),
                    strings: Vec::new(),
                    certainty,
                    implied: true,
                });
            }
        }
        i += 1;
    }
    found.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    found
}

/// Plugins found in `a` and `b` merged, keeping every version and string.
pub fn merge(a: Vec<Detection>, b: Vec<Detection>) -> Vec<Detection> {
    let mut out = a;
    for d in b {
        match out.iter_mut().find(|x| x.name == d.name) {
            Some(x) => {
                for v in d.versions {
                    push_unique(&mut x.versions, Some(v));
                }
                for s in d.strings {
                    push_unique(&mut x.strings, Some(s));
                }
                x.certainty = x.certainty.max(d.certainty);
                x.implied &= d.implied;
            }
            None => out.push(d),
        }
    }
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out
}

/// A short map from plugin name to detection, for tests and lookups.
pub fn by_name(found: &[Detection]) -> HashMap<&str, &Detection> {
    found.iter().map(|d| (d.name.as_str(), d)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::parse_file;

    fn rules(text: &str) -> RuleSet {
        let mut s = RuleSet::default();
        s.add(parse_file("t.toml", text).unwrap(), false).unwrap();
        s
    }

    fn resp(url: &str, headers: &[(&str, &str)], body: &str) -> Response {
        Response {
            url: url.into(),
            status: 200,
            reason: "OK".into(),
            headers: headers
                .iter()
                .map(|(n, v)| (n.to_ascii_lowercase(), v.to_string()))
                .collect(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn run(set: &RuleSet, r: &Response) -> Vec<Detection> {
        let body = r.text();
        let page = crate::html::parse(&body);
        let extra = HashMap::new();
        evaluate(set, &Evidence::new(r, &body, &page, &extra))
    }

    #[test]
    fn header_version_capture() {
        let set = rules(
            r#"
[[plugin]]
name = "nginx"
category = "Web servers"
[[plugin.match]]
in = "header"
name = "Server"
regex = '(?i)nginx(?:/([\d.]+))?'
version = "$1"
"#,
        );
        let d = run(&set, &resp("http://a/", &[("Server", "nginx/1.25.3")], ""));
        assert_eq!(d[0].versions, vec!["1.25.3"]);
        assert_eq!(d[0].certainty, 100);
        let d = run(&set, &resp("http://a/", &[("Server", "nginx")], ""));
        assert!(d[0].versions.is_empty());
        assert!(run(&set, &resp("http://a/", &[("Server", "Apache")], "")).is_empty());
    }

    #[test]
    fn cookies_and_set_cookie() {
        let set = rules(
            r#"
[[plugin]]
name = "Imperva"
category = "CDN"
[[plugin.match]]
in = "cookie"
name = "incap_ses_*"
[[plugin]]
name = "Cookies"
category = "General"
[[plugin.match]]
in = "set-cookie"
regex = '^\s*([^=;\s]+)='
string = "$1"
[[plugin]]
name = "HttpOnly"
category = "General"
[[plugin.match]]
in = "set-cookie"
regex = '^\s*([^=;\s]+)=.*;\s*(?i:httponly)'
string = "$1"
[[plugin]]
name = "Exact"
category = "General"
[[plugin.match]]
in = "cookie"
name = "sid"
regex = '^(\d+)$'
string = "$1"
"#,
        );
        let r = resp(
            "http://a/",
            &[
                ("Set-Cookie", "incap_ses_123_456=abc; path=/"),
                ("Set-Cookie", "sid=42; HttpOnly"),
                ("Set-Cookie", "broken"),
                ("Set-Cookie", "=novalue"),
            ],
            "",
        );
        let d = run(&set, &r);
        let m = by_name(&d);
        assert!(m.contains_key("Imperva"));
        assert_eq!(m["Cookies"].strings, vec!["incap_ses_123_456", "sid"]);
        assert_eq!(m["HttpOnly"].strings, vec!["sid"]);
        assert_eq!(m["Exact"].strings, vec!["42"]);
    }

    #[test]
    fn absent_header_and_scheme() {
        let set = rules(
            r#"
[[plugin]]
name = "Missing-Header"
category = "Security"
[[plugin.match]]
in = "header"
name = "Content-Security-Policy"
absent = true
string = "Content-Security-Policy"
[[plugin.match]]
in = "header"
name = "Strict-Transport-Security"
absent = true
scheme = "https"
string = "Strict-Transport-Security"
"#,
        );
        let d = run(&set, &resp("http://a/", &[], ""));
        assert_eq!(d[0].strings, vec!["Content-Security-Policy"]);
        let d = run(&set, &resp("https://a/", &[], ""));
        assert_eq!(d[0].strings.len(), 2);
        let d = run(
            &set,
            &resp(
                "https://a/",
                &[
                    ("content-security-policy", "default-src 'self'"),
                    ("strict-transport-security", "max-age=1"),
                ],
                "",
            ),
        );
        assert!(d.is_empty());
    }

    #[test]
    fn page_sources_text_not_and_implies() {
        let set = rules(
            r#"
[[plugin]]
name = "WordPress"
category = "CMS"
implies = ["PHP"]
[[plugin.match]]
in = "meta"
name = "generator"
regex = '^WordPress ?([\d.]+)?'
version = "$1"
[[plugin.match]]
in = "body"
text = "/WP-CONTENT/"
certainty = 75
[[plugin]]
name = "PHP"
category = "Languages"
implies = ["Missing"]
[[plugin.match]]
in = "header"
name = "X-Powered-By"
regex = 'PHP/([\d.]+)'
version = "$1"
[[plugin]]
name = "Missing"
category = "Test"
[[plugin.match]]
in = "status"
regex = "^999$"
[[plugin]]
name = "jQuery"
category = "JavaScript"
[[plugin.match]]
in = "script"
regex = 'jquery[.-]([\d.]+?)(?:\.min)?\.js'
version = "$1"
not = 'ui'
[[plugin]]
name = "Title"
category = "General"
[[plugin.match]]
in = "title"
string = "$1"
[[plugin]]
name = "Stylesheet"
category = "General"
[[plugin.match]]
in = "link"
text = ".css"
string = "$0"
[[plugin]]
name = "Status"
category = "General"
[[plugin.match]]
in = "status"
regex = '^2'
"#,
        );
        let r = resp(
            "http://a/",
            &[],
            r#"<title>Blog</title><meta name="generator" content="WordPress 6.4.2">
<link rel=stylesheet href="/wp-content/a.css"><script src="/jquery-3.7.1.min.js"></script>
<script src="/jquery-ui-1.0.js"></script>"#,
        );
        let d = run(&set, &r);
        let m = by_name(&d);
        assert_eq!(m["WordPress"].versions, vec!["6.4.2"]);
        assert_eq!(m["WordPress"].certainty, 100);
        assert!(m["PHP"].implied);
        assert!(m["Missing"].implied, "implies chain");
        assert_eq!(m["jQuery"].versions, vec!["3.7.1"]);
        assert_eq!(m["Title"].strings, vec!["Blog"]);
        assert_eq!(m["Stylesheet"].strings, vec!["/wp-content/a.css"]);
        assert!(m.contains_key("Status"));
        let names: Vec<_> = d.iter().map(|d| d.name.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort_by_key(|n| n.to_lowercase());
        assert_eq!(names, sorted);
    }

    #[test]
    fn uncommon_headers() {
        let set = rules(
            "[[plugin]]\nname = \"UncommonHeaders\"\ncategory = \"General\"\n[[plugin.match]]\nin = \"uncommon-headers\"\nstring = \"$1\"\n",
        );
        let r = resp(
            "http://a/",
            &[
                ("Server", "x"),
                ("X-Thing", "1"),
                ("x-thing", "2"),
                ("X-Other", ""),
            ],
            "",
        );
        let d = run(&set, &r);
        assert_eq!(d[0].strings, vec!["x-thing", "x-other"]);
    }

    #[test]
    fn favicon_tls_and_url() {
        let set = rules(
            r#"
[[plugin]]
name = "Fav"
category = "Test"
[[plugin.match]]
in = "favicon"
mmh3 = 1
md5 = "d41d8cd98f00b204e9800998ecf8427e"
[[plugin]]
name = "Cert"
category = "Test"
[[plugin.match]]
in = "tls"
name = "issuer"
regex = "Let's Encrypt"
string = "$0"
[[plugin.match]]
in = "tls"
name = "subject"
text = "zzz"
[[plugin.match]]
in = "tls"
name = "san"
text = "zzz"
[[plugin]]
name = "Path"
category = "Test"
[[plugin.match]]
in = "url"
path = "/readme.html"
regex = 'Version ([\d.]+)'
version = "$1"
[[plugin.match]]
in = "url"
path = "/x.js"
md5 = "900150983cd24fb0d6963f7d28e17f72"
string = "x.js"
[[plugin.match]]
in = "url"
path = "/gone"
status = [404]
[[plugin.match]]
in = "url"
path = "/never"
"#,
        );
        let r = resp("https://a/", &[], "");
        let body = r.text();
        let page = crate::html::parse(&body);
        let mut extra = HashMap::new();
        extra.insert(
            "/readme.html".to_string(),
            resp("https://a/readme.html", &[], "Version 6.1"),
        );
        extra.insert("/x.js".to_string(), resp("https://a/x.js", &[], "abc"));
        let mut gone = resp("https://a/gone", &[], "");
        gone.status = 404;
        extra.insert("/gone".to_string(), gone);
        let fav = Favicon::new("https://a/favicon.ico", b"");
        let tls = CertInfo {
            subject: vec!["CN=a".into()],
            issuer: vec!["O=Let's Encrypt, CN=R3".into()],
            san: vec![],
        };
        let mut ev = Evidence::new(&r, &body, &page, &extra);
        assert!(evaluate(&set, &ev).iter().any(|d| d.name == "Path"));
        assert!(!evaluate(&set, &ev).iter().any(|d| d.name == "Fav"));
        ev.favicon = Some(&fav);
        ev.tls = Some(&tls);
        let d = evaluate(&set, &ev);
        let m = by_name(&d);
        assert!(m.contains_key("Fav"));
        assert_eq!(m["Cert"].strings, vec!["Let's Encrypt"]);
        assert_eq!(m["Path"].versions, vec!["6.1"]);
        assert_eq!(m["Path"].strings, vec!["x.js"]);
        let other = Favicon::new("https://a/favicon.ico", b"x");
        ev.favicon = Some(&other);
        assert!(!evaluate(&set, &ev).iter().any(|d| d.name == "Fav"));
    }

    #[test]
    fn merge_keeps_everything() {
        let a = vec![Detection {
            name: "B".into(),
            category: "c".into(),
            versions: vec!["1".into()],
            strings: vec![],
            certainty: 50,
            implied: true,
        }];
        let b = vec![
            Detection {
                name: "B".into(),
                category: "c".into(),
                versions: vec!["1".into(), "2".into()],
                strings: vec!["s".into()],
                certainty: 100,
                implied: false,
            },
            Detection {
                name: "a".into(),
                category: "c".into(),
                versions: vec![],
                strings: vec![],
                certainty: 100,
                implied: false,
            },
        ];
        let m = merge(a, b);
        assert_eq!(m[0].name, "a");
        assert_eq!(m[1].versions, vec!["1", "2"]);
        assert_eq!(m[1].certainty, 100);
        assert!(!m[1].implied);
    }

    #[test]
    fn response_helpers() {
        let r = resp(
            "http://a/",
            &[("Set-Cookie", "a=1; Path=/"), ("X", "y")],
            "hi",
        );
        assert_eq!(r.header("x"), Some("y"));
        assert_eq!(r.header("missing"), None);
        assert_eq!(r.cookies(), vec![("a", "1")]);
        assert_eq!(r.text(), "hi");
    }
}
