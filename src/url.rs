//! Just enough URL handling for targets and redirects: parsing
//! `scheme://host[:port]/path?query` and resolving relative references.

use std::fmt;

/// An http or https URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    /// Host as written (lower-cased), IPv6 addresses in brackets.
    pub host: String,
    pub port: Option<u16>,
    /// Path, query included, always starting with `/`.
    pub path: String,
}

impl Url {
    /// Parses an absolute http or https URL.
    pub fn parse(s: &str) -> Result<Url, String> {
        let s = s.trim();
        let (scheme, rest) = s
            .split_once("://")
            .ok_or_else(|| format!("{s:?} is not an absolute URL"))?;
        let scheme = scheme.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(format!("{s:?}: only http and https are supported"));
        }
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..end];
        let mut path = rest[end..].split('#').next().unwrap_or("").to_string();
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        let authority = authority.rsplit('@').next().unwrap_or(authority);
        let (host, port) = if let Some(r) = authority.strip_prefix('[') {
            let close = r
                .find(']')
                .ok_or_else(|| format!("{s:?}: bad IPv6 address"))?;
            let host = format!("[{}]", &r[..close]);
            let port = r[close + 1..].strip_prefix(':');
            (host, port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), Some(p)),
                None => (authority.to_string(), None),
            }
        };
        if host.is_empty() {
            return Err(format!("{s:?} has no host"));
        }
        let port = match port {
            None | Some("") => None,
            Some(p) => Some(p.parse::<u16>().map_err(|_| format!("{s:?}: bad port"))?),
        };
        Ok(Url {
            scheme,
            host: host.to_ascii_lowercase(),
            port,
            path,
        })
    }

    /// A target as given on the command line: a URL, or a host name or
    /// address (with an optional port and path) taken as http.
    pub fn target(s: &str) -> Result<Url, String> {
        let s = s.trim();
        if s.contains("://") {
            Url::parse(s)
        } else {
            Url::parse(&format!("http://{s}"))
        }
    }

    /// The port, or the scheme's default.
    pub fn port_or_default(&self) -> u16 {
        self.port
            .unwrap_or(if self.scheme == "https" { 443 } else { 80 })
    }

    /// `host:port`, the key for per-host politeness.
    pub fn host_port(&self) -> String {
        format!("{}:{}", self.host, self.port_or_default())
    }

    /// `scheme://host[:port]`.
    pub fn origin(&self) -> String {
        match self.port {
            Some(p) if p != self.port_or_default_of_scheme() => {
                format!("{}://{}:{p}", self.scheme, self.host)
            }
            _ => format!("{}://{}", self.scheme, self.host),
        }
    }

    fn port_or_default_of_scheme(&self) -> u16 {
        if self.scheme == "https" { 443 } else { 80 }
    }

    /// Resolves a reference (a Location header, a link) against this URL.
    pub fn join(&self, r: &str) -> Result<Url, String> {
        let r = r.trim();
        if r.contains("://") && r.find("://") < r.find(['/', '?']).map(|i| i + 1) {
            return Url::parse(r);
        }
        if let Some(rest) = r.strip_prefix("//") {
            return Url::parse(&format!("{}://{rest}", self.scheme));
        }
        let path = if r.starts_with('/') {
            r.to_string()
        } else if r.starts_with('?') {
            let base = self.path.split('?').next().unwrap_or("/");
            format!("{base}{r}")
        } else if r.is_empty() {
            self.path.clone()
        } else {
            let base = self.path.split('?').next().unwrap_or("/");
            let dir = &base[..base.rfind('/').map(|i| i + 1).unwrap_or(1)];
            format!("{dir}{r}")
        };
        Ok(Url {
            path: normalize_path(&path),
            ..self.clone()
        })
    }

    /// Whether two URLs are on the same host.
    pub fn same_site(&self, other: &Url) -> bool {
        let strip = |h: &str| h.trim_start_matches("www.").to_string();
        strip(&self.host) == strip(&other.host)
    }
}

fn normalize_path(p: &str) -> String {
    let (path, query) = match p.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (p, None),
    };
    let mut parts: Vec<&str> = Vec::new();
    let segs: Vec<&str> = path.split('/').collect();
    for (i, seg) in segs.iter().enumerate() {
        match *seg {
            "." => {
                if i == segs.len() - 1 {
                    parts.push("");
                }
            }
            ".." => {
                if parts.len() > 1 {
                    parts.pop();
                }
                if i == segs.len() - 1 {
                    parts.push("");
                }
            }
            s => parts.push(s),
        }
    }
    let mut out = parts.join("/");
    if !out.starts_with('/') {
        out.insert(0, '/');
    }
    if let Some(q) = query {
        out.push('?');
        out.push_str(q);
    }
    out
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.origin(), self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_forms() {
        let u = Url::parse("HTTPS://Example.COM:8443/a/b?x=1#frag").unwrap();
        assert_eq!(u.scheme, "https");
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, Some(8443));
        assert_eq!(u.path, "/a/b?x=1");
        assert_eq!(u.to_string(), "https://example.com:8443/a/b?x=1");
        let u = Url::parse("http://[::1]:8080").unwrap();
        assert_eq!(u.host, "[::1]");
        assert_eq!(u.host_port(), "[::1]:8080");
        assert_eq!(u.to_string(), "http://[::1]:8080/");
        let u = Url::parse("http://user:pw@h:80/").unwrap();
        assert_eq!(u.host, "h");
        assert_eq!(u.to_string(), "http://h/");
        assert_eq!(Url::parse("http://h?q").unwrap().path, "/?q");
        assert_eq!(Url::parse("https://h:/").unwrap().port, None);
    }

    #[test]
    fn parse_errors() {
        assert!(Url::parse("example.com").is_err());
        assert!(Url::parse("ftp://h/").is_err());
        assert!(Url::parse("http:///x").is_err());
        assert!(Url::parse("http://h:99999/").is_err());
        assert!(Url::parse("http://[::1/").is_err());
    }

    #[test]
    fn targets() {
        assert_eq!(
            Url::target("example.com").unwrap().to_string(),
            "http://example.com/"
        );
        assert_eq!(
            Url::target("127.0.0.1:8080/x").unwrap().to_string(),
            "http://127.0.0.1:8080/x"
        );
        assert_eq!(Url::target("https://h").unwrap().port_or_default(), 443);
    }

    #[test]
    fn joins() {
        let b = Url::parse("http://h:81/a/b/c?q=1").unwrap();
        assert_eq!(b.join("https://o/x").unwrap().to_string(), "https://o/x");
        assert_eq!(b.join("//o/x").unwrap().to_string(), "http://o/x");
        assert_eq!(b.join("/x").unwrap().to_string(), "http://h:81/x");
        assert_eq!(b.join("d").unwrap().to_string(), "http://h:81/a/b/d");
        assert_eq!(b.join("../d").unwrap().to_string(), "http://h:81/a/d");
        assert_eq!(b.join("./").unwrap().to_string(), "http://h:81/a/b/");
        assert_eq!(b.join("..").unwrap().to_string(), "http://h:81/a/");
        assert_eq!(
            b.join("../../../../x").unwrap().to_string(),
            "http://h:81/x"
        );
        assert_eq!(b.join("?z").unwrap().to_string(), "http://h:81/a/b/c?z");
        assert_eq!(b.join("").unwrap().to_string(), "http://h:81/a/b/c?q=1");
        assert_eq!(
            b.join("/p?u=http://x").unwrap().to_string(),
            "http://h:81/p?u=http://x"
        );
    }

    #[test]
    fn sites() {
        let a = Url::parse("http://www.example.com/").unwrap();
        assert!(a.same_site(&Url::parse("https://example.com/x").unwrap()));
        assert!(!a.same_site(&Url::parse("https://other.com/").unwrap()));
        assert_eq!(a.origin(), "http://www.example.com");
    }
}
