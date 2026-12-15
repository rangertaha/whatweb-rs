//! Fetching pages: a blocking HTTP client (ureq with rustls) that never
//! follows redirects on its own, and a per-host gate that spaces requests
//! to the same host by `--wait`.

use std::collections::HashMap;
use std::io::Read;
use std::net::ToSocketAddrs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::engine::{CertInfo, Response};
use crate::url::Url;

/// The most of a body that is read: 5 MiB.
pub const MAX_BODY: u64 = 5 << 20;

/// The default User-Agent.
pub const USER_AGENT: &str = concat!("whatweb-rs/", env!("CARGO_PKG_VERSION"));

/// Something that can fetch a URL. The scanner only talks to this, so the
/// tests can hand it canned responses.
pub trait Fetcher: Sync {
    /// One GET request, no redirects followed.
    fn get(&self, url: &Url) -> Result<Response, String>;

    /// The address the host resolves to, if known.
    fn ip(&self, _url: &Url) -> Option<String> {
        None
    }

    /// The server's TLS certificate fields, for https URLs.
    fn cert(&self, _url: &Url) -> Option<CertInfo> {
        None
    }
}

/// Spaces requests to the same host:port at least `wait` apart, across
/// all threads.
#[derive(Debug, Default)]
pub struct Gate {
    wait: Duration,
    next: Mutex<HashMap<String, Instant>>,
}

impl Gate {
    pub fn new(wait: Duration) -> Gate {
        Gate {
            wait,
            next: Mutex::new(HashMap::new()),
        }
    }

    /// Blocks until a request to `key` may start.
    pub fn acquire(&self, key: &str) {
        if self.wait.is_zero() {
            return;
        }
        let now = Instant::now();
        let slot = {
            let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
            let slot = next.get(key).copied().filter(|t| *t > now).unwrap_or(now);
            next.insert(key.to_string(), slot + self.wait);
            slot
        };
        if slot > now {
            std::thread::sleep(slot - now);
        }
    }
}

/// Client settings.
#[derive(Debug, Clone)]
pub struct Options {
    /// None sends no User-Agent at all.
    pub user_agent: Option<String>,
    /// Extra headers, sent on every request.
    pub headers: Vec<(String, String)>,
    /// `host[:port]` of an HTTP proxy (port 8080 if left out).
    pub proxy: Option<String>,
    pub open_timeout: Duration,
    pub read_timeout: Duration,
    /// Delay between requests to the same host.
    pub wait: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            user_agent: Some(USER_AGENT.to_string()),
            headers: Vec::new(),
            proxy: None,
            open_timeout: Duration::from_secs(15),
            read_timeout: Duration::from_secs(30),
            wait: Duration::ZERO,
        }
    }
}

/// Turns `host[:port]` or a proxy URL into the form ureq takes.
pub fn proxy_url(p: &str) -> String {
    let p = p.trim();
    let (scheme, rest) = match p.split_once("://") {
        Some((s, r)) => (s, r),
        None => ("http", p),
    };
    let rest = rest.trim_end_matches('/');
    let has_port = match rest.rsplit_once(':') {
        Some((h, port)) => {
            !h.ends_with('[')
                && port.chars().all(|c| c.is_ascii_digit())
                && !port.is_empty()
                && !rest.ends_with(']')
        }
        None => false,
    };
    if has_port {
        format!("{scheme}://{rest}")
    } else {
        format!("{scheme}://{rest}:8080")
    }
}

/// The HTTP client.
pub struct Client {
    agent: ureq::Agent,
    options: Options,
    gate: Arc<Gate>,
    requests: AtomicUsize,
}

/// ring's provider. It has no post-quantum key exchange yet, which
/// reading a site's banner and certificate can do without.
#[allow(deprecated)]
pub(crate) fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Plain words for the usual connection errors.
pub fn describe_error(e: &ureq::Error) -> String {
    use std::io::ErrorKind;
    match e {
        ureq::Error::Io(io) => match io.kind() {
            ErrorKind::ConnectionRefused => "Connection refused".into(),
            ErrorKind::ConnectionReset => "Connection reset by peer".into(),
            ErrorKind::TimedOut | ErrorKind::WouldBlock => "Timed out".into(),
            ErrorKind::UnexpectedEof => "Connection closed early".into(),
            _ => io.to_string(),
        },
        ureq::Error::Timeout(_) => "Timed out".into(),
        ureq::Error::HostNotFound => "Host not found".into(),
        ureq::Error::ConnectionFailed => "Connection failed".into(),
        other => other.to_string(),
    }
}

impl Client {
    pub fn new(options: Options) -> Result<Client, String> {
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .root_certs(ureq::tls::RootCerts::WebPki)
            .unversioned_rustls_crypto_provider(tls_provider())
            // An inventory of your own hosts meets self-signed and expired
            // certificates; they are reported, not refused.
            .disable_verification(true)
            .build();
        let proxy = match &options.proxy {
            Some(p) => {
                Some(ureq::Proxy::new(&proxy_url(p)).map_err(|e| format!("bad proxy {p:?}: {e}"))?)
            }
            None => None,
        };
        let ua: ureq::config::AutoHeaderValue = match &options.user_agent {
            Some(u) => u.clone().into(),
            None => ureq::config::AutoHeaderValue::None,
        };
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .proxy(proxy)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .user_agent(ua)
            .accept("*/*")
            .timeout_connect(Some(options.open_timeout))
            .timeout_recv_response(Some(options.read_timeout))
            .timeout_recv_body(Some(options.read_timeout))
            .build()
            .into();
        Ok(Client {
            agent,
            gate: Arc::new(Gate::new(options.wait)),
            options,
            requests: AtomicUsize::new(0),
        })
    }

    /// Requests sent so far.
    pub fn requests(&self) -> usize {
        self.requests.load(Ordering::Relaxed)
    }
}

impl Fetcher for Client {
    fn get(&self, url: &Url) -> Result<Response, String> {
        self.gate.acquire(&url.host_port());
        self.requests.fetch_add(1, Ordering::Relaxed);
        let text = url.to_string();
        let mut req = self.agent.get(&text);
        for (n, v) in &self.options.headers {
            req = req.header(n.as_str(), v.as_str());
        }
        let resp = req.call().map_err(|e| describe_error(&e))?;
        let status = resp.status();
        let headers = resp
            .headers()
            .iter()
            .map(|(n, v)| {
                (
                    n.as_str().to_ascii_lowercase(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        let mut body = Vec::new();
        resp.into_body()
            .into_with_config()
            .limit(u64::MAX)
            .reader()
            .take(MAX_BODY)
            .read_to_end(&mut body)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::TimedOut {
                    "Timed out".to_string()
                } else {
                    e.to_string()
                }
            })?;
        Ok(Response {
            url: text,
            status: status.as_u16(),
            reason: status.canonical_reason().unwrap_or("").to_string(),
            headers,
            body,
        })
    }

    fn ip(&self, url: &Url) -> Option<String> {
        if self.options.proxy.is_some() {
            return None;
        }
        let host = url.host.trim_start_matches('[').trim_end_matches(']');
        (host, url.port_or_default())
            .to_socket_addrs()
            .ok()?
            .next()
            .map(|a| a.ip().to_string())
    }

    fn cert(&self, url: &Url) -> Option<CertInfo> {
        if url.scheme != "https" || self.options.proxy.is_some() {
            return None;
        }
        self.gate.acquire(&url.host_port());
        crate::tls::fetch(url, self.options.open_timeout, self.options.read_timeout).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_spaces_requests() {
        let g = Gate::new(Duration::from_millis(60));
        let t = Instant::now();
        g.acquire("a:80");
        g.acquire("b:80");
        assert!(t.elapsed() < Duration::from_millis(50));
        g.acquire("a:80");
        assert!(t.elapsed() >= Duration::from_millis(55));
        let g = Gate::default();
        g.acquire("x");
    }

    #[test]
    fn proxies() {
        assert_eq!(proxy_url("127.0.0.1"), "http://127.0.0.1:8080");
        assert_eq!(proxy_url("127.0.0.1:3128"), "http://127.0.0.1:3128");
        assert_eq!(proxy_url("socks5://h:1080/"), "socks5://h:1080");
        assert_eq!(proxy_url("[::1]"), "http://[::1]:8080");
        assert_eq!(proxy_url("[::1]:3128"), "http://[::1]:3128");
    }

    #[test]
    fn client_builds() {
        assert!(Client::new(Options::default()).is_ok());
        let o = Options {
            proxy: Some("127.0.0.1:1".into()),
            user_agent: None,
            ..Options::default()
        };
        let c = Client::new(o).unwrap();
        assert_eq!(c.requests(), 0);
        let u = Url::parse("https://127.0.0.1/").unwrap();
        assert_eq!(c.ip(&u), None);
        assert_eq!(c.cert(&u), None);
    }
}
