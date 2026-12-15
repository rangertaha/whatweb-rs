//! A small HTTP/1.1 server for the tests, on 127.0.0.1 and an ephemeral
//! port, plain or TLS. It serves fixture cases or whatever a handler
//! returns, and records the requests it gets.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use super::fixtures::{Case, Reply};

/// One request as received.
#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    /// The request target as sent: a path, or a full URL through a proxy.
    pub target: String,
    /// The path part, without the query.
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub at: std::time::Instant,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// What the handler sends back.
#[derive(Debug, Clone)]
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Wait this long before answering.
    pub delay: Duration,
}

impl Answer {
    pub fn new(status: u16, headers: &[(&str, &str)], body: &str) -> Answer {
        Answer {
            status,
            headers: headers
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
            body: body.as_bytes().to_vec(),
            delay: Duration::ZERO,
        }
    }

    fn from_reply(r: Reply) -> Answer {
        Answer {
            status: r.status.unwrap_or(200),
            headers: r.headers,
            body: r.body.into_bytes(),
            delay: Duration::ZERO,
        }
    }
}

type Handler = dyn Fn(&Request) -> Answer + Send + Sync;

pub struct Server {
    pub addr: SocketAddr,
    pub tls: bool,
    pub requests: Arc<Mutex<Vec<Request>>>,
    stop: Arc<AtomicBool>,
}

impl Server {
    pub fn url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        format!("{scheme}://{}/", self.addr)
    }

    pub fn paths(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.path.clone())
            .collect()
    }

    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the accept loop so the listener closes.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        307 => "Temporary Redirect",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

fn read_request(stream: &mut dyn Read) -> Option<Request> {
    let mut r = BufReader::new(stream);
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = Vec::new();
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).ok()? == 0 {
            break;
        }
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((n, v)) = h.split_once(':') {
            headers.push((n.trim().to_string(), v.trim().to_string()));
        }
    }
    let after_scheme = target
        .split_once("://")
        .map(|(_, rest)| rest.find('/').map(|i| &rest[i..]).unwrap_or("/"))
        .unwrap_or(&target);
    let path = after_scheme.split('?').next().unwrap_or("/").to_string();
    Some(Request {
        method,
        target,
        path,
        headers,
        at: std::time::Instant::now(),
    })
}

fn write_answer(stream: &mut dyn Write, a: &Answer) {
    let mut head = format!("HTTP/1.1 {} {}\r\n", a.status, reason(a.status));
    for (n, v) in &a.headers {
        head.push_str(&format!("{n}: {v}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        a.body.len()
    ));
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&a.body);
    let _ = stream.flush();
}

fn tls_config() -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let dir = super::fixtures::dir().join("tls");
    let cert = CertificateDer::from(std::fs::read(dir.join("cert.der")).unwrap());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        std::fs::read(dir.join("key.der")).unwrap(),
    ));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    )
}

/// Starts a server on 127.0.0.1 (port 0) that answers with `handler`.
pub fn start(tls: bool, handler: impl Fn(&Request) -> Answer + Send + Sync + 'static) -> Server {
    start_on(0, tls, handler)
}

/// Like [`start`], on a chosen port (0 for any).
pub fn start_on(
    port: u16,
    tls: bool,
    handler: impl Fn(&Request) -> Answer + Send + Sync + 'static,
) -> Server {
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind 127.0.0.1");
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let handler: Arc<Handler> = Arc::new(handler);
    let config = tls.then(tls_config);
    {
        let requests = requests.clone();
        let stop = stop.clone();
        thread::spawn(move || {
            for conn in listener.incoming() {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(sock) = conn else { continue };
                let handler = handler.clone();
                let requests = requests.clone();
                let config = config.clone();
                thread::spawn(move || {
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(10)));
                    match config {
                        Some(cfg) => {
                            let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                                return;
                            };
                            let mut s = rustls::StreamOwned::new(conn, sock);
                            serve_one(&mut s, &handler, &requests);
                            s.conn.send_close_notify();
                            let _ = s.flush();
                        }
                        None => {
                            let mut s = sock;
                            serve_one(&mut s, &handler, &requests);
                        }
                    }
                });
            }
        });
    }
    Server {
        addr,
        tls,
        requests,
        stop,
    }
}

fn serve_one<S: Read + Write>(s: &mut S, handler: &Arc<Handler>, requests: &Mutex<Vec<Request>>) {
    let Some(mut req) = read_request(s) else {
        return;
    };
    if req.method == "CONNECT" {
        // Act as a proxy tunnel: accept, then serve the request inside.
        requests.lock().unwrap().push(req.clone());
        let _ = s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n");
        let _ = s.flush();
        let Some(inner) = read_request(s) else { return };
        req = inner;
    }
    requests.lock().unwrap().push(req.clone());
    let a = handler(&req);
    if !a.delay.is_zero() {
        thread::sleep(a.delay);
    }
    write_answer(s, &a);
}

/// Serves a fixture case: its reply at /, its extra paths, 404 elsewhere.
pub fn serve_case(case: &Case) -> Server {
    let c = case.clone();
    start(case.https, move |req| match c.reply(&req.path) {
        Some(r) => Answer::from_reply(r),
        None => Answer::new(404, &[("Content-Type", "text/plain")], "Not Found"),
    })
}
