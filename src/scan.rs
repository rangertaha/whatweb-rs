//! Scanning one target: the first request, the redirects after it, and at
//! aggression 3 and 4 the extra paths, the favicon and the certificate.

use std::collections::{BTreeSet, HashMap};

use crate::engine::{self, Detection, Evidence, Favicon, Response};
use crate::html::{self, Page};
use crate::http::Fetcher;
use crate::rules::{RuleSet, Source};
use crate::url::Url;

/// When to follow redirects, as WhatWeb's --follow-redirect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum FollowRedirect {
    /// Never follow.
    Never,
    /// Only HTTP 3xx Location redirects.
    HttpOnly,
    /// Only meta refresh redirects.
    MetaOnly,
    /// Both kinds, to the same host only.
    SameSite,
    /// Both kinds, anywhere.
    Always,
}

/// How to scan.
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// 1: one request plus redirects. 3: also the paths of plugins that
    /// matched, the favicon and the certificate. 4: the paths of every
    /// plugin.
    pub aggression: u8,
    pub follow: FollowRedirect,
    pub max_redirects: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            aggression: 1,
            follow: FollowRedirect::Always,
            max_redirects: 10,
        }
    }
}

/// What one response showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageResult {
    pub url: String,
    pub status: u16,
    pub reason: String,
    pub ip: Option<String>,
    /// The page title, if it has one.
    pub title: Option<String>,
    pub plugins: Vec<Detection>,
}

/// Everything found for one target: a result for each response in the
/// redirect chain, and the error that stopped it, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub target: String,
    pub pages: Vec<PageResult>,
    pub error: Option<String>,
}

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Where a response sends the client next, under the redirect policy.
pub fn next_hop(resp: &Response, page: &Page, url: &Url, follow: FollowRedirect) -> Option<Url> {
    use FollowRedirect::*;
    if follow == Never {
        return None;
    }
    let (target, http) = if is_redirect(resp.status) {
        (resp.header("location")?.to_string(), true)
    } else {
        (page.meta_refresh()?, false)
    };
    let allowed = match follow {
        HttpOnly => http,
        MetaOnly => !http,
        _ => true,
    };
    if !allowed {
        return None;
    }
    let next = url.join(&target).ok()?;
    if follow == SameSite && !url.same_site(&next) {
        return None;
    }
    Some(next)
}

/// The paths fetched at this aggression, given what matched passively.
pub fn extra_paths(rules: &RuleSet, found: &[Detection], aggression: u8) -> Vec<String> {
    let mut paths = BTreeSet::new();
    if aggression < 3 {
        return Vec::new();
    }
    for p in &rules.plugins {
        if aggression >= 4 || found.iter().any(|d| d.name == p.name) {
            for path in p.paths() {
                paths.insert(path.to_string());
            }
        }
    }
    paths.into_iter().collect()
}

fn wants(rules: &RuleSet, source: Source) -> bool {
    rules
        .plugins
        .iter()
        .any(|p| p.matchers.iter().any(|m| m.source == source))
}

fn aggressive(
    rules: &RuleSet,
    f: &dyn Fetcher,
    url: &Url,
    resp: &Response,
    page: &Page,
    found: Vec<Detection>,
    aggression: u8,
) -> Vec<Detection> {
    let body = resp.text();
    let mut extra = HashMap::new();
    for path in extra_paths(rules, &found, aggression) {
        if let Ok(u) = Url::parse(&format!("{}{path}", url.origin()))
            && let Ok(r) = f.get(&u)
        {
            extra.insert(path, r);
        }
    }
    let mut favicon = None;
    if wants(rules, Source::Favicon) {
        let icon = page.icon().unwrap_or("/favicon.ico");
        if let Ok(u) = url.join(icon)
            && let Ok(r) = f.get(&u)
            && r.status == 200
            && !r.body.is_empty()
        {
            favicon = Some(Favicon::new(&r.url, &r.body));
        }
    }
    let tls = if wants(rules, Source::Tls) {
        f.cert(url)
    } else {
        None
    };
    let mut ev = Evidence::new(resp, &body, page, &extra);
    ev.favicon = favicon.as_ref();
    ev.tls = tls.as_ref();
    engine::merge(found, engine::evaluate(rules, &ev))
}

/// Scans one target.
pub fn scan(target: &str, rules: &RuleSet, f: &dyn Fetcher, s: &Settings) -> Report {
    let mut report = Report {
        target: target.to_string(),
        pages: Vec::new(),
        error: None,
    };
    let mut url = match Url::target(target) {
        Ok(u) => u,
        Err(e) => {
            report.error = Some(e);
            return report;
        }
    };
    let mut seen = vec![url.to_string()];
    let no_extra = HashMap::new();
    loop {
        let resp = match f.get(&url) {
            Ok(r) => r,
            Err(e) => {
                report.error = Some(e);
                return report;
            }
        };
        let body = resp.text();
        let page = html::parse(&body);
        let next = next_hop(&resp, &page, &url, s.follow)
            .filter(|n| seen.len() <= s.max_redirects && !seen.contains(&n.to_string()));
        let mut found = engine::evaluate(rules, &Evidence::new(&resp, &body, &page, &no_extra));
        if next.is_none() && s.aggression >= 3 {
            found = aggressive(rules, f, &url, &resp, &page, found, s.aggression);
        }
        report.pages.push(PageResult {
            url: url.to_string(),
            status: resp.status,
            reason: resp.reason.clone(),
            ip: f.ip(&url),
            title: page.title.clone(),
            plugins: found,
        });
        match next {
            Some(n) => {
                seen.push(n.to_string());
                url = n;
            }
            None => return report,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::CertInfo;
    use std::sync::Mutex;

    /// URL, status, headers and body.
    type CannedPage<'a> = (&'a str, u16, &'a [(&'a str, &'a str)], &'a str);

    /// Canned responses by URL; everything else is a 404.
    struct Canned {
        pages: HashMap<String, Response>,
        log: Mutex<Vec<String>>,
    }

    impl Canned {
        fn new(pages: &[CannedPage<'_>]) -> Canned {
            Canned {
                pages: pages
                    .iter()
                    .map(|(u, s, h, b)| {
                        (
                            u.to_string(),
                            Response {
                                url: u.to_string(),
                                status: *s,
                                reason: String::new(),
                                headers: h
                                    .iter()
                                    .map(|(n, v)| (n.to_ascii_lowercase(), v.to_string()))
                                    .collect(),
                                body: b.as_bytes().to_vec(),
                            },
                        )
                    })
                    .collect(),
                log: Mutex::new(Vec::new()),
            }
        }
        fn log(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
    }

    impl Fetcher for Canned {
        fn get(&self, url: &Url) -> Result<Response, String> {
            let u = url.to_string();
            self.log.lock().unwrap().push(u.clone());
            if u.contains("refused") {
                return Err("Connection refused".into());
            }
            Ok(self.pages.get(&u).cloned().unwrap_or(Response {
                url: u,
                status: 404,
                reason: "Not Found".into(),
                headers: vec![],
                body: vec![],
            }))
        }
        fn ip(&self, _: &Url) -> Option<String> {
            Some("127.0.0.1".into())
        }
        fn cert(&self, _: &Url) -> Option<CertInfo> {
            Some(CertInfo {
                subject: vec!["CN=a".into()],
                issuer: vec!["CN=Test CA".into()],
                san: vec!["a".into()],
            })
        }
    }

    fn rules() -> RuleSet {
        let mut s = RuleSet::default();
        s.add(
            crate::rules::parse_file(
                "t.toml",
                r#"
[[plugin]]
name = "Thing"
category = "Test"
[[plugin.match]]
in = "body"
text = "thing"
[[plugin.match]]
in = "url"
path = "/thing/VERSION"
regex = '([\d.]+)'
version = "$1"
[[plugin]]
name = "Other"
category = "Test"
[[plugin.match]]
in = "url"
path = "/other"
[[plugin]]
name = "Icon"
category = "Test"
[[plugin.match]]
in = "favicon"
md5 = "900150983cd24fb0d6963f7d28e17f72"
[[plugin]]
name = "CA"
category = "Test"
[[plugin.match]]
in = "tls"
name = "issuer"
regex = "Test CA"
"#,
            )
            .unwrap(),
            false,
        )
        .unwrap();
        s
    }

    #[test]
    fn redirect_policies() {
        let url = Url::parse("http://a/").unwrap();
        let r = Response {
            status: 301,
            headers: vec![("location".into(), "https://b/x".into())],
            ..Response::default()
        };
        let p = Page::default();
        use FollowRedirect::*;
        assert_eq!(
            next_hop(&r, &p, &url, Always).unwrap().to_string(),
            "https://b/x"
        );
        assert!(next_hop(&r, &p, &url, HttpOnly).is_some());
        assert!(next_hop(&r, &p, &url, MetaOnly).is_none());
        assert!(next_hop(&r, &p, &url, SameSite).is_none());
        assert!(next_hop(&r, &p, &url, Never).is_none());
        let meta = Response {
            status: 200,
            ..Response::default()
        };
        let page = html::parse(r#"<meta http-equiv="refresh" content="0;url=/m">"#);
        assert_eq!(
            next_hop(&meta, &page, &url, MetaOnly).unwrap().to_string(),
            "http://a/m"
        );
        assert!(next_hop(&meta, &page, &url, HttpOnly).is_none());
        assert!(next_hop(&meta, &page, &url, SameSite).is_some());
        let no_loc = Response {
            status: 302,
            ..Response::default()
        };
        assert!(next_hop(&no_loc, &p, &url, Always).is_none());
    }

    #[test]
    fn follows_chain_and_stops_loops() {
        let f = Canned::new(&[
            ("http://a/", 301, &[("Location", "/b")], ""),
            ("http://a/b", 302, &[("Location", "http://a/")], ""),
        ]);
        let r = scan("a", &rules(), &f, &Settings::default());
        assert_eq!(r.pages.len(), 2);
        assert_eq!(r.pages[1].url, "http://a/b");
        assert_eq!(r.pages[0].ip.as_deref(), Some("127.0.0.1"));
        assert!(r.error.is_none());

        let s = Settings {
            max_redirects: 0,
            ..Settings::default()
        };
        assert_eq!(scan("a", &rules(), &f, &s).pages.len(), 1);
    }

    #[test]
    fn errors() {
        let f = Canned::new(&[]);
        let r = scan("http://refused/", &rules(), &f, &Settings::default());
        assert_eq!(r.error.as_deref(), Some("Connection refused"));
        assert!(r.pages.is_empty());
        let r = scan("ftp://x/", &rules(), &f, &Settings::default());
        assert!(r.error.unwrap().contains("only http"));
    }

    #[test]
    fn aggression_levels() {
        let pages: &[CannedPage<'_>] = &[
            ("https://a/", 200, &[], "a thing"),
            ("https://a/thing/VERSION", 200, &[], "2.1.0\n"),
            ("https://a/other", 200, &[], "x"),
            ("https://a/favicon.ico", 200, &[], "abc"),
        ];
        let f = Canned::new(pages);
        let s1 = Settings::default();
        let r = scan("https://a/", &rules(), &f, &s1);
        let names: Vec<_> = r.pages[0].plugins.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, vec!["Thing"]);
        assert_eq!(f.log().len(), 1);

        let f = Canned::new(pages);
        let s3 = Settings {
            aggression: 3,
            ..Settings::default()
        };
        let r = scan("https://a/", &rules(), &f, &s3);
        let m = engine::by_name(&r.pages[0].plugins);
        assert_eq!(m["Thing"].versions, vec!["2.1.0"]);
        assert!(m.contains_key("Icon"));
        assert!(m.contains_key("CA"));
        assert!(!m.contains_key("Other"), "not fetched at level 3");
        assert!(!f.log().contains(&"https://a/other".to_string()));

        let f = Canned::new(pages);
        let s4 = Settings {
            aggression: 4,
            ..Settings::default()
        };
        let r = scan("https://a/", &rules(), &f, &s4);
        assert!(engine::by_name(&r.pages[0].plugins).contains_key("Other"));
        assert_eq!(extra_paths(&rules(), &[], 1), Vec::<String>::new());
    }
}
