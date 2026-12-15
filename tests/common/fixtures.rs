//! The fixture cases in tests/fixtures/*.toml: responses written to look
//! like each technology, and the plugins whatweb-rs must find in them.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use whatweb_rs::engine::{CertInfo, Response};
use whatweb_rs::http::Fetcher;
use whatweb_rs::scan::PageResult;
use whatweb_rs::url::Url;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    #[serde(default)]
    pub path: String,
    pub status: Option<u16>,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub name: String,
    pub status: Option<u16>,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: String,
    pub expect: Vec<String>,
    #[serde(default)]
    pub reject: Vec<String>,
    pub aggression: Option<u8>,
    #[serde(default)]
    pub https: bool,
    #[serde(default)]
    pub path: Vec<Reply>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    case: Vec<Case>,
}

impl Case {
    /// The reply for a request path, if the case has one.
    pub fn reply(&self, path: &str) -> Option<Reply> {
        if path == "/" {
            return Some(Reply {
                path: "/".into(),
                status: self.status,
                headers: self.headers.clone(),
                body: self.body.clone(),
            });
        }
        self.path.iter().find(|r| r.path == path).cloned()
    }

    pub fn aggression(&self) -> u8 {
        self.aggression.unwrap_or(1)
    }
}

pub fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// Every fixture file, by file name.
pub fn load_all() -> Vec<(String, Vec<Case>)> {
    let mut out = Vec::new();
    let mut files: Vec<_> = std::fs::read_dir(dir())
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .collect();
    files.sort();
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        let parsed: File = toml::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        out.push((
            f.file_name().unwrap().to_string_lossy().into_owned(),
            parsed.case,
        ));
    }
    out
}

/// All cases from all files.
pub fn all_cases() -> Vec<Case> {
    load_all().into_iter().flat_map(|(_, c)| c).collect()
}

/// The plugin name in an `expect` entry (`Name`, `Name=ver`, `Name~str`).
pub fn expect_name(e: &str) -> &str {
    e.split(['=', '~']).next().unwrap_or(e)
}

/// Checks a scan's pages against the case's `expect` and `reject` lists.
pub fn check(case: &Case, pages: &[PageResult]) -> Result<(), String> {
    let mut found: HashMap<&str, (Vec<&str>, Vec<&str>)> = HashMap::new();
    for p in pages {
        for d in &p.plugins {
            let e = found.entry(d.name.as_str()).or_default();
            e.0.extend(d.versions.iter().map(String::as_str));
            e.1.extend(d.strings.iter().map(String::as_str));
        }
    }
    let mut errors = Vec::new();
    for e in &case.expect {
        let name = expect_name(e);
        let Some((versions, strings)) = found.get(name) else {
            errors.push(format!("{name} not found"));
            continue;
        };
        if let Some(v) = e.strip_prefix(name).and_then(|r| r.strip_prefix('='))
            && !versions.contains(&v)
        {
            errors.push(format!("{name}: version {v} not in {versions:?}"));
        }
        if let Some(s) = e.strip_prefix(name).and_then(|r| r.strip_prefix('~'))
            && !strings.iter().any(|x| x.contains(s))
        {
            errors.push(format!("{name}: no string with {s:?} in {strings:?}"));
        }
    }
    for r in &case.reject {
        if found.contains_key(r.as_str()) {
            errors.push(format!("{r} found but should not be"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        let mut names: Vec<_> = found.keys().collect();
        names.sort();
        Err(format!(
            "case {}: {}\n  found: {names:?}",
            case.name,
            errors.join("; ")
        ))
    }
}

/// Serves a case from memory, without sockets.
pub struct Offline<'a> {
    pub case: &'a Case,
}

impl Fetcher for Offline<'_> {
    fn get(&self, url: &Url) -> Result<Response, String> {
        let path = url.path.split('?').next().unwrap_or("/");
        let r = self.case.reply(path).unwrap_or(Reply {
            path: path.into(),
            status: Some(404),
            headers: vec![],
            body: "Not Found".into(),
        });
        Ok(Response {
            url: url.to_string(),
            status: r.status.unwrap_or(200),
            reason: String::new(),
            headers: r
                .headers
                .iter()
                .map(|(n, v)| (n.to_ascii_lowercase(), v.clone()))
                .collect(),
            body: r.body.into_bytes(),
        })
    }

    fn cert(&self, _: &Url) -> Option<CertInfo> {
        None
    }
}
