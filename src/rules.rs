//! Rule files: the plugins whatweb-rs knows, written as TOML.
//!
//! A file holds `[[plugin]]` tables. Each plugin has a name, a category and
//! one or more `[[plugin.match]]` tables. A match names where to look with
//! `in` and how to test it with `regex`, `text`, `not` or `absent`; on a hit
//! it can report a `version` and a `string` built from the regex captures.
//! See README.md ("Writing rules") for the full list.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::Path;

use regex::Regex;
use serde::Deserialize;

/// The rule files built into the binary, by file name.
pub const BUILTIN: &[(&str, &str)] = &[
    ("analytics.toml", include_str!("../rules/analytics.toml")),
    ("cdn.toml", include_str!("../rules/cdn.toml")),
    ("cms.toml", include_str!("../rules/cms.toml")),
    ("frameworks.toml", include_str!("../rules/frameworks.toml")),
    ("general.toml", include_str!("../rules/general.toml")),
    ("javascript.toml", include_str!("../rules/javascript.toml")),
    ("security.toml", include_str!("../rules/security.toml")),
    ("servers.toml", include_str!("../rules/servers.toml")),
    ("apps.toml", include_str!("../rules/apps.toml")),
];

/// A rule loading or validation error, with the file and plugin it is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    pub file: String,
    pub plugin: Option<String>,
    pub message: String,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.plugin {
            Some(p) => write!(f, "{}: plugin {p}: {}", self.file, self.message),
            None => write!(f, "{}: {}", self.file, self.message),
        }
    }
}

impl std::error::Error for RuleError {}

/// Where a match looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    /// The status code, as text.
    Status,
    /// The values of the header given with `name`.
    Header,
    /// The values of the cookies given with `name` (a trailing `*` matches
    /// a prefix), from Set-Cookie.
    Cookie,
    /// Whole Set-Cookie lines, attributes included.
    SetCookie,
    /// Header names outside a list of common ones.
    UncommonHeaders,
    /// The content of the meta tags given with `name`.
    Meta,
    /// The page title.
    Title,
    /// The whole body.
    Body,
    /// Script `src` attributes.
    Script,
    /// Link `href` attributes.
    Link,
    /// The favicon, by `mmh3` or `md5`. Fetched at aggression 3.
    Favicon,
    /// The TLS certificate field given with `name` (subject, issuer or
    /// san). Read at aggression 3.
    Tls,
    /// The body of another page given with `path`. Fetched at aggression 3
    /// when the plugin matched passively, and always at 4.
    Url,
}

impl Source {
    fn parse(s: &str) -> Option<Source> {
        Some(match s {
            "status" => Source::Status,
            "header" => Source::Header,
            "cookie" => Source::Cookie,
            "set-cookie" => Source::SetCookie,
            "uncommon-headers" => Source::UncommonHeaders,
            "meta" => Source::Meta,
            "title" => Source::Title,
            "body" => Source::Body,
            "script" => Source::Script,
            "link" => Source::Link,
            "favicon" => Source::Favicon,
            "tls" => Source::Tls,
            "url" => Source::Url,
            _ => return None,
        })
    }

    /// The name used in rule files.
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Status => "status",
            Source::Header => "header",
            Source::Cookie => "cookie",
            Source::SetCookie => "set-cookie",
            Source::UncommonHeaders => "uncommon-headers",
            Source::Meta => "meta",
            Source::Title => "title",
            Source::Body => "body",
            Source::Script => "script",
            Source::Link => "link",
            Source::Favicon => "favicon",
            Source::Tls => "tls",
            Source::Url => "url",
        }
    }

    /// Whether the match needs requests beyond the first page.
    pub fn aggressive(self) -> bool {
        matches!(self, Source::Favicon | Source::Tls | Source::Url)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    #[serde(default)]
    plugin: Vec<RawPlugin>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPlugin {
    name: String,
    category: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    website: String,
    #[serde(default)]
    implies: Vec<String>,
    #[serde(default, rename = "match")]
    matches: Vec<RawMatch>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMatch {
    #[serde(rename = "in")]
    source: String,
    name: Option<String>,
    path: Option<String>,
    regex: Option<String>,
    text: Option<String>,
    not: Option<String>,
    #[serde(default)]
    absent: bool,
    status: Option<Vec<u16>>,
    mmh3: Option<i32>,
    md5: Option<String>,
    version: Option<String>,
    string: Option<String>,
    certainty: Option<u8>,
    scheme: Option<String>,
}

/// One compiled `[[plugin.match]]`.
#[derive(Debug, Clone)]
pub struct Matcher {
    pub source: Source,
    /// Header, cookie or meta name, or the TLS field.
    pub name: Option<String>,
    /// The page to fetch for `in = "url"`.
    pub path: Option<String>,
    /// Applied to each value; its captures fill `version` and `string`.
    /// Without one, the whole value is capture 1.
    pub regex: Regex,
    /// A case-insensitive substring the value must contain.
    pub text: Option<String>,
    /// A regex the value must not match.
    pub not: Option<Regex>,
    /// Matches when the header is missing.
    pub absent: bool,
    /// Only for responses with one of these statuses. For `in = "url"`
    /// this is the fetched page's status and defaults to 200.
    pub status: Option<Vec<u16>>,
    pub mmh3: Option<i32>,
    pub md5: Option<String>,
    pub version: Option<String>,
    pub string: Option<String>,
    pub certainty: u8,
    /// Only for URLs with this scheme.
    pub scheme: Option<String>,
}

/// A plugin: one technology and the matches that find it.
#[derive(Debug, Clone)]
pub struct Plugin {
    pub name: String,
    pub category: String,
    pub description: String,
    pub website: String,
    pub implies: Vec<String>,
    pub matchers: Vec<Matcher>,
    /// The file it came from.
    pub file: String,
}

impl Plugin {
    /// The distinct paths its `url` matches fetch.
    pub fn paths(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for m in &self.matchers {
            if let Some(p) = m.path.as_deref()
                && !out.contains(&p)
            {
                out.push(p);
            }
        }
        out
    }
}

fn highest_group(template: &str) -> usize {
    let b = template.as_bytes();
    let mut max = 0;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' {
            let mut j = i + 1;
            let braced = j < b.len() && b[j] == b'{';
            if braced {
                j += 1;
            }
            let start = j;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            if j > start
                && let Ok(n) = template[start..j].parse::<usize>()
            {
                max = max.max(n);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    max
}

fn compile_regex(src: &str) -> Result<Regex, String> {
    regex::RegexBuilder::new(src)
        .size_limit(1 << 22)
        .build()
        .map_err(|e| format!("bad regex {src:?}: {e}"))
}

fn compile_match(m: RawMatch) -> Result<Matcher, String> {
    let source = Source::parse(&m.source).ok_or_else(|| {
        format!(
            "unknown `in` value {:?} (use status, header, cookie, set-cookie, uncommon-headers, meta, title, body, script, link, favicon, tls or url)",
            m.source
        )
    })?;
    let needs_name = matches!(
        source,
        Source::Header | Source::Cookie | Source::Meta | Source::Tls
    );
    match (&m.name, needs_name) {
        (None, true) => return Err(format!("in = {:?} needs a name", m.source)),
        (Some(n), true) if n.trim().is_empty() => {
            return Err(format!("in = {:?} needs a name", m.source));
        }
        (Some(_), false) => return Err(format!("in = {:?} takes no name", m.source)),
        _ => {}
    }
    if source == Source::Tls {
        let n = m.name.as_deref().unwrap_or_default();
        if !["subject", "issuer", "san"].contains(&n) {
            return Err(format!(
                "tls name must be subject, issuer or san, not {n:?}"
            ));
        }
    }
    match (&m.path, source) {
        (None, Source::Url) => return Err("in = \"url\" needs a path".into()),
        (Some(p), Source::Url) if !p.starts_with('/') => {
            return Err(format!("path {p:?} must start with /"));
        }
        (Some(_), s) if s != Source::Url => return Err("only in = \"url\" takes a path".into()),
        _ => {}
    }
    if m.status.as_ref().is_some_and(|s| s.is_empty()) {
        return Err("status list is empty".into());
    }
    if (m.mmh3.is_some() || m.md5.is_some()) && !matches!(source, Source::Favicon | Source::Url) {
        return Err("mmh3 and md5 are for in = \"favicon\" or \"url\"".into());
    }
    if m.mmh3.is_some() && source == Source::Url {
        return Err("in = \"url\" takes md5, not mmh3".into());
    }
    if source == Source::Favicon && m.mmh3.is_none() && m.md5.is_none() {
        return Err("in = \"favicon\" needs mmh3 or md5".into());
    }
    if let Some(h) = &m.md5
        && (h.len() != 32 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(format!("md5 {h:?} is not 32 hex digits"));
    }
    if m.absent {
        if source != Source::Header {
            return Err("absent is only for in = \"header\"".into());
        }
        if m.regex.is_some() || m.text.is_some() || m.version.is_some() {
            return Err("absent takes no regex, text or version".into());
        }
    }
    if let Some(s) = &m.scheme
        && s != "http"
        && s != "https"
    {
        return Err(format!("scheme must be http or https, not {s:?}"));
    }
    let certainty = m.certainty.unwrap_or(100);
    if certainty == 0 || certainty > 100 {
        return Err(format!("certainty {certainty} is not 1 to 100"));
    }
    let regex = compile_regex(m.regex.as_deref().unwrap_or(r"(?s)\A(.*)\z"))?;
    let not = m.not.as_deref().map(compile_regex).transpose()?;
    for (what, t) in [("version", &m.version), ("string", &m.string)] {
        if let Some(t) = t {
            let g = highest_group(t);
            if g >= regex.captures_len() {
                return Err(format!(
                    "{what} {t:?} uses group {g} but the regex has {}",
                    regex.captures_len() - 1
                ));
            }
        }
    }
    if let Some(t) = &m.text
        && t.is_empty()
    {
        return Err("text is empty".into());
    }
    Ok(Matcher {
        source,
        name: m.name,
        path: m.path,
        regex,
        text: m.text.map(|t| t.to_lowercase()),
        not,
        absent: m.absent,
        status: match (m.status, source) {
            (None, Source::Url) => Some(vec![200]),
            (s, _) => s,
        },
        mmh3: m.mmh3,
        md5: m.md5.map(|h| h.to_ascii_lowercase()),
        version: m.version,
        string: m.string,
        certainty,
        scheme: m.scheme,
    })
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.+".contains(c))
}

/// Parses and checks one rule file.
pub fn parse_file(file: &str, text: &str) -> Result<Vec<Plugin>, RuleError> {
    let err = |plugin: Option<&str>, message: String| RuleError {
        file: file.to_string(),
        plugin: plugin.map(str::to_string),
        message,
    };
    let raw: RawFile = toml::from_str(text).map_err(|e| err(None, e.to_string()))?;
    let mut out = Vec::new();
    for p in raw.plugin {
        if !valid_name(&p.name) {
            return Err(err(
                Some(&p.name),
                "names use letters, digits and - _ . + only".into(),
            ));
        }
        if p.category.trim().is_empty() {
            return Err(err(Some(&p.name), "category is empty".into()));
        }
        if p.matches.is_empty() {
            return Err(err(Some(&p.name), "has no [[plugin.match]]".into()));
        }
        let mut matchers = Vec::new();
        for (i, m) in p.matches.into_iter().enumerate() {
            matchers.push(
                compile_match(m)
                    .map_err(|e| err(Some(&p.name), format!("match {}: {e}", i + 1)))?,
            );
        }
        out.push(Plugin {
            name: p.name,
            category: p.category,
            description: p.description,
            website: p.website,
            implies: p.implies,
            matchers,
            file: file.to_string(),
        });
    }
    if out.is_empty() {
        return Err(err(None, "no [[plugin]] tables".into()));
    }
    Ok(out)
}

/// A set of plugins, sorted by name.
#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    pub plugins: Vec<Plugin>,
}

impl RuleSet {
    /// The built-in rules.
    pub fn builtin() -> Result<RuleSet, RuleError> {
        let mut set = RuleSet::default();
        for (name, text) in BUILTIN {
            set.add(parse_file(name, text)?, false)?;
        }
        set.check_implies()?;
        Ok(set)
    }

    /// Adds plugins. A name already present is an error, unless `replace`
    /// is set (rules from --rules-dir replace built-in ones).
    pub fn add(&mut self, plugins: Vec<Plugin>, replace: bool) -> Result<(), RuleError> {
        for p in plugins {
            if let Some(i) = self.position(&p.name) {
                if !replace || self.plugins[i].file == p.file {
                    return Err(RuleError {
                        file: p.file.clone(),
                        plugin: Some(p.name.clone()),
                        message: format!("also defined in {}", self.plugins[i].file),
                    });
                }
                self.plugins[i] = p;
            } else {
                self.plugins.push(p);
            }
        }
        self.plugins
            .sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        Ok(())
    }

    /// Loads every `*.toml` file in `dir` on top of the current set.
    pub fn load_dir(&mut self, dir: &Path) -> Result<usize, RuleError> {
        let derr = |m: String| RuleError {
            file: dir.display().to_string(),
            plugin: None,
            message: m,
        };
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .map_err(|e| derr(e.to_string()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "toml"))
            .collect();
        files.sort();
        let mut n = 0;
        let mut seen = HashSet::new();
        for f in files {
            let name = f.display().to_string();
            let text = std::fs::read_to_string(&f).map_err(|e| RuleError {
                file: name.clone(),
                plugin: None,
                message: e.to_string(),
            })?;
            let plugins = parse_file(&name, &text)?;
            for p in &plugins {
                if !seen.insert(p.name.to_lowercase()) {
                    return Err(RuleError {
                        file: name.clone(),
                        plugin: Some(p.name.clone()),
                        message: "defined twice in the rules directory".into(),
                    });
                }
            }
            n += plugins.len();
            self.add(plugins, true)?;
        }
        self.check_implies()?;
        Ok(n)
    }

    fn check_implies(&self) -> Result<(), RuleError> {
        for p in &self.plugins {
            for i in &p.implies {
                if self.position(i).is_none() {
                    return Err(RuleError {
                        file: p.file.clone(),
                        plugin: Some(p.name.clone()),
                        message: format!("implies unknown plugin {i:?}"),
                    });
                }
            }
        }
        Ok(())
    }

    fn position(&self, name: &str) -> Option<usize> {
        self.plugins
            .iter()
            .position(|p| p.name.eq_ignore_ascii_case(name))
    }

    /// The plugin with this name, ignoring case.
    pub fn get(&self, name: &str) -> Option<&Plugin> {
        self.position(name).map(|i| &self.plugins[i])
    }

    /// Applies a `-p` list: comma separated names; names starting with `-`
    /// are removed, the others (if any) are the only ones kept.
    pub fn select(&mut self, list: &str) -> Result<(), String> {
        let mut keep = Vec::new();
        let mut drop = Vec::new();
        for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let (minus, name) = match item.strip_prefix('-') {
                Some(n) => (true, n),
                None => (false, item.strip_prefix('+').unwrap_or(item)),
            };
            let Some(i) = self.position(name) else {
                return Err(format!("unknown plugin {name:?} (see --list-plugins)"));
            };
            let n = self.plugins[i].name.clone();
            if minus { drop.push(n) } else { keep.push(n) }
        }
        self.plugins
            .retain(|p| (keep.is_empty() || keep.contains(&p.name)) && !drop.contains(&p.name));
        Ok(())
    }

    /// Plugins whose name, category or description contains one of the
    /// comma separated words, ignoring case. An empty search lists all.
    pub fn search(&self, words: &str) -> Vec<&Plugin> {
        let words: Vec<String> = words
            .split(',')
            .map(|w| w.trim().to_lowercase())
            .filter(|w| !w.is_empty())
            .collect();
        self.plugins
            .iter()
            .filter(|p| {
                words.is_empty()
                    || words.iter().any(|w| {
                        p.name.to_lowercase().contains(w)
                            || p.category.to_lowercase().contains(w)
                            || p.description.to_lowercase().contains(w)
                    })
            })
            .collect()
    }

    /// Plugin counts by category.
    pub fn categories(&self) -> BTreeMap<&str, usize> {
        let mut m = BTreeMap::new();
        for p in &self.plugins {
            *m.entry(p.category.as_str()).or_default() += 1;
        }
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(m: &str) -> Result<Vec<Plugin>, RuleError> {
        parse_file(
            "t.toml",
            &format!("[[plugin]]\nname = \"X\"\ncategory = \"Test\"\n[[plugin.match]]\n{m}\n"),
        )
    }

    #[test]
    fn builtin_rules_load() {
        let set = RuleSet::builtin().unwrap();
        assert!(set.plugins.len() >= 150, "{}", set.plugins.len());
        assert!(set.get("nginx").is_some());
        assert!(set.get("NGINX").is_some());
    }

    #[test]
    fn group_numbers() {
        assert_eq!(highest_group("$1"), 1);
        assert_eq!(highest_group("a ${2} $10"), 10);
        assert_eq!(highest_group("none"), 0);
        assert_eq!(highest_group("$x"), 0);
    }

    #[test]
    fn rejects_bad_rules() {
        let cases = [
            ("in = \"nowhere\"", "unknown `in`"),
            ("in = \"header\"", "needs a name"),
            ("in = \"header\"\nname = \" \"", "needs a name"),
            ("in = \"body\"\nname = \"x\"", "takes no name"),
            ("in = \"url\"", "needs a path"),
            ("in = \"url\"\npath = \"x\"", "must start with /"),
            ("in = \"body\"\npath = \"/x\"", "only in = \"url\""),
            ("in = \"body\"\nstatus = []", "status list is empty"),
            ("in = \"body\"\nmd5 = \"00\"", "mmh3 and md5"),
            ("in = \"url\"\npath = \"/\"\nmmh3 = 1", "takes md5"),
            ("in = \"favicon\"", "needs mmh3 or md5"),
            ("in = \"favicon\"\nmd5 = \"xyz\"", "32 hex"),
            ("in = \"body\"\nabsent = true", "absent is only"),
            (
                "in = \"header\"\nname = \"A\"\nabsent = true\nregex = \"a\"",
                "absent takes",
            ),
            ("in = \"body\"\nscheme = \"ftp\"", "scheme must"),
            ("in = \"body\"\ncertainty = 0", "certainty"),
            ("in = \"body\"\ncertainty = 101", "certainty"),
            ("in = \"body\"\nregex = \"(\"", "bad regex"),
            ("in = \"body\"\nnot = \"[\"", "bad regex"),
            (
                "in = \"body\"\nregex = \"a(b)\"\nversion = \"$2\"",
                "uses group 2",
            ),
            ("in = \"body\"\ntext = \"\"", "text is empty"),
            ("in = \"tls\"\nname = \"serial\"", "tls name"),
            ("in = \"body\"\nbogus = 1", "unknown field"),
        ];
        for (m, want) in cases {
            let e = one(m).unwrap_err();
            assert!(e.to_string().contains(want), "{m}: {e}");
            assert!(e.to_string().starts_with("t.toml: "), "{e}");
        }
    }

    #[test]
    fn rejects_bad_plugins() {
        let e = parse_file("f", "[[plugin]]\nname = \"a b\"\ncategory = \"c\"").unwrap_err();
        assert!(e.message.contains("names use"));
        let e = parse_file("f", "[[plugin]]\nname = \"a\"\ncategory = \" \"").unwrap_err();
        assert!(e.message.contains("category"));
        let e = parse_file("f", "[[plugin]]\nname = \"a\"\ncategory = \"c\"").unwrap_err();
        assert!(e.message.contains("no [[plugin.match]]"));
        let e = parse_file("f", "").unwrap_err();
        assert!(e.message.contains("no [[plugin]]"));
        let e = parse_file("f", "not toml [").unwrap_err();
        assert_eq!(e.plugin, None);
    }

    #[test]
    fn accepts_good_rule() {
        let p = one("in = \"header\"\nname = \"Server\"\nregex = 'x/([\\d.]+)'\nversion = \"$1\"\ncertainty = 50").unwrap();
        assert_eq!(p[0].matchers[0].certainty, 50);
        assert_eq!(p[0].matchers[0].status, None);
        let p =
            one("in = \"url\"\npath = \"/a\"\nmd5 = \"D41D8CD98F00B204E9800998ECF8427E\"").unwrap();
        assert_eq!(p[0].paths(), vec!["/a"]);
        assert_eq!(p[0].matchers[0].status, Some(vec![200]));
        assert_eq!(
            p[0].matchers[0].md5.as_deref(),
            Some("d41d8cd98f00b204e9800998ecf8427e")
        );
    }

    #[test]
    fn duplicates_and_replacement() {
        let mut set = RuleSet::default();
        set.add(one("in = \"body\"").unwrap(), false).unwrap();
        let e = set.add(one("in = \"body\"").unwrap(), true).unwrap_err();
        assert!(e.message.contains("also defined"));
        let mut other = one("in = \"title\"").unwrap();
        other[0].file = "u.toml".into();
        set.add(other, true).unwrap();
        assert_eq!(set.plugins[0].matchers[0].source, Source::Title);
    }

    #[test]
    fn implies_must_exist() {
        let mut set = RuleSet::default();
        let mut p = one("in = \"body\"").unwrap();
        p[0].implies = vec!["Nope".into()];
        set.add(p, false).unwrap();
        assert!(set.check_implies().unwrap_err().message.contains("Nope"));
    }

    #[test]
    fn select_and_search() {
        let mut set = RuleSet::builtin().unwrap();
        assert!(set.select("bogus").is_err());
        let all = set.plugins.len();
        set.select("-nginx").unwrap();
        assert_eq!(set.plugins.len(), all - 1);
        set.select("apache,+php").unwrap();
        let names: Vec<_> = set.plugins.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["Apache", "PHP"]);
        let set = RuleSet::builtin().unwrap();
        assert!(
            set.search("wordpress")
                .iter()
                .any(|p| p.name == "WordPress")
        );
        assert_eq!(set.search("").len(), set.plugins.len());
        assert!(!set.categories().is_empty());
    }

    #[test]
    fn load_dir_adds_and_replaces() {
        let dir = std::env::temp_dir().join(format!("whatweb-rs-rules-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("a.toml"),
            "[[plugin]]\nname = \"nginx\"\ncategory = \"Mine\"\n[[plugin.match]]\nin = \"body\"\ntext = \"x\"\n\n[[plugin]]\nname = \"Local-App\"\ncategory = \"Mine\"\n[[plugin.match]]\nin = \"title\"\nregex = \"Local\"\n",
        )
        .unwrap();
        std::fs::write(dir.join("ignored.txt"), "not a rule").unwrap();
        let mut set = RuleSet::builtin().unwrap();
        let before = set.plugins.len();
        assert_eq!(set.load_dir(&dir).unwrap(), 2);
        assert_eq!(set.plugins.len(), before + 1);
        assert_eq!(set.get("nginx").unwrap().category, "Mine");
        std::fs::write(
            dir.join("b.toml"),
            "[[plugin]]\nname = \"Local-App\"\ncategory = \"Mine\"\n[[plugin.match]]\nin = \"body\"\n",
        )
        .unwrap();
        let mut set = RuleSet::builtin().unwrap();
        assert!(set.load_dir(&dir).unwrap_err().message.contains("twice"));
        std::fs::remove_dir_all(&dir).unwrap();
        let mut set2 = RuleSet::default();
        assert!(set2.load_dir(Path::new("/nonexistent/whatweb-rs")).is_err());
    }
}
