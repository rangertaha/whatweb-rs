//! End-to-end tests: the fixture cases served over HTTP and HTTPS on
//! 127.0.0.1, scanned with the real client and the real binary.

mod common;

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use assert_cmd::cargo::cargo_bin;
use common::fixtures;
use common::server::{self, Answer};
use whatweb_rs::http::{Client, Options};
use whatweb_rs::rules::RuleSet;
use whatweb_rs::scan::{self, Settings};

fn bin() -> Command {
    let mut c = Command::new(cargo_bin("whatweb-rs"));
    c.env_remove("NO_COLOR")
        .env_remove("http_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("https_proxy")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy");
    c
}

fn run(args: &[&str]) -> (i32, String, String) {
    let o = bin().args(args).output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("whatweb-rs-e2e-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn case(name: &str) -> fixtures::Case {
    fixtures::all_cases()
        .into_iter()
        .find(|c| c.name == name)
        .unwrap()
}

#[test]
fn every_case_over_loopback() {
    let rules = RuleSet::builtin().unwrap();
    let client = Client::new(Options::default()).unwrap();
    let mut failures = Vec::new();
    let cases = fixtures::all_cases();
    for c in &cases {
        let srv = server::serve_case(c);
        let settings = Settings {
            aggression: c.aggression(),
            ..Settings::default()
        };
        let report = scan::scan(&srv.url(), &rules, &client, &settings);
        if let Some(e) = &report.error {
            failures.push(format!("{}: {e}", c.name));
            continue;
        }
        assert_eq!(report.pages[0].ip.as_deref(), Some("127.0.0.1"));
        if let Err(e) = fixtures::check(c, &report.pages) {
            failures.push(e);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(client.requests() >= cases.len());
}

#[test]
fn brief_line_like_whatweb() {
    let srv = server::serve_case(&case("nginx"));
    let (code, out, err) = run(&[&srv.url(), "--colour", "never"]);
    assert_eq!(code, 0, "{err}");
    let line = out.lines().next().unwrap();
    let want = format!(
        "{} [200 OK] HTML5, HTTPServer[nginx/1.25.3], IP[127.0.0.1], \
         Missing-Header[Content-Security-Policy,X-Frame-Options,X-Content-Type-Options,Referrer-Policy], \
         nginx[1.25.3], Title[Welcome to nginx!], Version-Disclosure[nginx/1.25.3]",
        srv.url()
    );
    assert_eq!(line, want);
    assert_eq!(out.lines().count(), 1);
}

#[test]
fn colour_quiet_and_verbose() {
    let srv = server::serve_case(&case("wordpress"));
    let (_, out, _) = run(&[&srv.url(), "--colour", "always"]);
    assert!(out.contains("\x1b[1;34mhttp://127.0.0.1"));
    assert!(out.contains("\x1b[32m6.4.3\x1b[0m"));
    let (_, out, _) = run(&[&srv.url(), "--color=never"]);
    assert!(!out.contains('\x1b'));
    let (code, out, _) = run(&[&srv.url(), "-q"]);
    assert_eq!(code, 0);
    assert!(out.is_empty());
    let (_, out, _) = run(&[&srv.url(), "-v", "--colour", "never"]);
    assert!(out.contains("WhatWeb-rs report for http://127.0.0.1"));
    assert!(out.contains("[ WordPress ]"));
    assert!(out.contains("\tVersion      : 6.4.3"));
    assert!(out.contains("Website      : https://wordpress.org/"));
}

#[test]
fn json_and_xml_logs() {
    let srv = server::serve_case(&case("drupal"));
    let dir = temp_dir("logs");
    let json = dir.join("out.json");
    let xml = dir.join("out.xml");
    let brief = dir.join("out.txt");
    let (code, out, _) = run(&[
        &srv.url(),
        "--log-json",
        json.to_str().unwrap(),
        "--log-xml",
        xml.to_str().unwrap(),
        "--log-brief",
        brief.to_str().unwrap(),
        "--colour",
        "always",
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("Drupal"));
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json).unwrap()).unwrap();
    assert_eq!(v[0]["target"], srv.url());
    assert_eq!(v[0]["http_status"], 200);
    assert_eq!(v[0]["ip"], "127.0.0.1");
    assert_eq!(v[0]["plugins"]["Drupal"]["version"][0], "10");
    assert_eq!(v[0]["plugins"]["PHP"]["implied"], true);
    let x = std::fs::read_to_string(&xml).unwrap();
    assert!(x.contains("<name>Drupal</name>"));
    assert!(x.contains("<version>10</version>"));
    let b = std::fs::read_to_string(&brief).unwrap();
    assert!(b.starts_with(&srv.url()));
    assert!(!b.contains('\x1b'), "brief logs have no colour");

    // "-" sends a log to stdout instead of the brief lines.
    let (code, out, _) = run(&[&srv.url(), "--log-json", "-"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 1);
    let (_, out, _) = run(&[&srv.url(), "--log-xml", "-"]);
    assert!(out.starts_with("<?xml"));

    // A log that can't be written fails the run.
    let (code, _, err) = run(&[&srv.url(), "--log-json", "/nonexistent/dir/out.json"]);
    assert_eq!(code, 1);
    assert!(err.contains("/nonexistent/dir/out.json"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn redirects_follow_policies() {
    let srv = server::start(false, |r| match r.path.as_str() {
        "/" => Answer::new(301, &[("Location", "/a")], ""),
        "/a" => Answer::new(302, &[("Location", "http://localhost:9/elsewhere")], ""),
        "/meta" => Answer::new(
            200,
            &[],
            r#"<meta http-equiv="refresh" content="0; url=/landed">"#,
        ),
        "/landed" => Answer::new(200, &[], "<title>Landed</title>"),
        "/loop" => Answer::new(302, &[("Location", "/loop2")], ""),
        "/loop2" => Answer::new(302, &[("Location", "/loop")], ""),
        _ => Answer::new(404, &[], ""),
    });
    let base = srv.url();
    // same-site stops at the cross-site hop.
    let (code, out, _) = run(&[&base, "--follow-redirect", "same-site", "--colour", "never"]);
    assert_eq!(code, 0);
    let lines: Vec<_> = out.lines().collect();
    assert_eq!(lines.len(), 2, "{out}");
    assert!(lines[0].contains("[301 Moved Permanently]"));
    assert!(lines[0].contains("RedirectLocation[/a]"));
    assert!(lines[1].contains("RedirectLocation[http://localhost:9/elsewhere]"));

    let (_, out, _) = run(&[&base, "--follow-redirect", "never"]);
    assert_eq!(out.lines().count(), 1);
    let (_, out, _) = run(&[&base, "--follow-redirect", "meta-only"]);
    assert_eq!(out.lines().count(), 1);
    let (_, out, _) = run(&[&base, "--max-redirects", "1"]);
    assert_eq!(out.lines().count(), 2);

    let meta = format!("{base}meta");
    let (_, out, _) = run(&[&meta, "--follow-redirect", "http-only"]);
    assert_eq!(out.lines().count(), 1);
    let (_, out, _) = run(&[&meta, "--follow-redirect", "meta-only", "--colour", "never"]);
    assert_eq!(out.lines().count(), 2);
    assert!(out.contains("Title[Landed]"));

    // A loop ends when it comes back to a URL already seen.
    let (code, out, _) = run(&[&format!("{base}loop")]);
    assert_eq!(code, 0);
    assert_eq!(out.lines().count(), 2);
}

#[test]
fn errors_and_exit_codes() {
    // A port nothing listens on: bind one, then close it.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let dead = format!("http://127.0.0.1:{closed}/");
    let srv = server::serve_case(&case("caddy"));
    let (code, out, err) = run(&[&dead, &srv.url(), "--colour", "never"]);
    assert_eq!(code, 1);
    assert!(
        err.contains(&format!("ERROR Opening: {dead} Connection refused")),
        "{err}"
    );
    assert!(out.contains("Caddy"));
    let (code, _, err) = run(&[&dead, "--no-errors"]);
    assert_eq!(code, 1);
    assert!(err.is_empty());

    // A 500 is a result, not an error.
    let broken = server::start(false, |_| Answer::new(500, &[("Server", "nginx")], "oops"));
    let (code, out, _) = run(&[&broken.url(), "--colour", "never"]);
    assert_eq!(code, 0);
    assert!(out.contains("[500 Internal Server Error]"));

    // Usage errors.
    assert_eq!(run(&[]).0, 2);
    assert_eq!(run(&["-a", "5", "x"]).0, 2);
    assert_eq!(run(&["--follow-redirect", "sometimes", "x"]).0, 2);
    assert_eq!(run(&["ftp://127.0.0.1/"]).0, 1);
}

#[test]
fn slow_server_times_out() {
    let slow = server::start(false, |_| {
        let mut a = Answer::new(200, &[], "late");
        a.delay = Duration::from_secs(4);
        a
    });
    let t = Instant::now();
    let (code, _, err) = run(&[&slow.url(), "--read-timeout", "1"]);
    assert_eq!(code, 1);
    assert!(err.contains("Timed out"), "{err}");
    assert!(t.elapsed() < Duration::from_secs(4));
}

#[test]
fn aggression_levels_fetch_extra_paths() {
    let c = case("wordpress-aggressive");
    let srv = server::serve_case(&c);
    let (_, out, _) = run(&[&srv.url(), "-a", "1"]);
    assert_eq!(srv.paths(), vec!["/"]);
    assert!(!out.contains("6.5.2"));

    let srv = server::serve_case(&c);
    let (code, out, _) = run(&[&srv.url(), "-a", "3", "--colour", "never"]);
    assert_eq!(code, 0);
    assert!(out.contains("WordPress[6.5.2][login page]"), "{out}");
    let mut paths = srv.paths();
    paths.sort();
    assert_eq!(paths, vec!["/", "/favicon.ico", "/feed/", "/wp-login.php"]);

    let srv = server::serve_case(&c);
    run(&[&srv.url(), "-a", "4"]);
    let paths = srv.paths();
    assert!(paths.contains(&"/.well-known/security.txt".to_string()));
    assert!(paths.contains(&"/CHANGELOG.txt".to_string()));
    assert!(paths.len() > 6);
}

#[test]
fn wait_spaces_requests_to_one_host() {
    let srv = server::serve_case(&case("wordpress-aggressive"));
    let (code, _, _) = run(&[&srv.url(), "-a", "3", "--wait", "0.3"]);
    assert_eq!(code, 0);
    let reqs = srv.requests();
    assert_eq!(reqs.len(), 4);
    for w in reqs.windows(2) {
        let gap = w[1].at.duration_since(w[0].at);
        assert!(gap >= Duration::from_millis(250), "{gap:?}");
    }
}

#[test]
fn favicon_and_certificate_rules_from_rules_dir() {
    let icon = b"\x00\x00\x01\x00not really an icon, but bytes all the same".to_vec();
    let hash = whatweb_rs::hash::favicon_mmh3(&icon);
    let md5 = whatweb_rs::hash::md5_hex(&icon);
    let body = String::from_utf8_lossy(&icon).into_owned();
    let srv = server::start(true, move |r| match r.path.as_str() {
        "/" => Answer::new(
            200,
            &[("Server", "inventory-app")],
            r#"<link rel="icon" href="/static/app.ico"><title>App</title>"#,
        ),
        "/static/app.ico" => Answer::new(200, &[], &body),
        _ => Answer::new(404, &[], ""),
    });
    let dir = temp_dir("rules");
    std::fs::write(
        dir.join("local.toml"),
        format!(
            r#"
[[plugin]]
name = "Inventory-App"
category = "Local"
description = "Our own app."
[[plugin.match]]
in = "header"
name = "Server"
regex = '^inventory-app$'
[[plugin.match]]
in = "favicon"
mmh3 = {hash}
string = "favicon"
[[plugin.match]]
in = "favicon"
md5 = "{md5}"
string = "favicon md5"
[[plugin.match]]
in = "tls"
name = "subject"
regex = 'O=([^,]+)'
string = "$1"
[[plugin.match]]
in = "tls"
name = "san"
regex = '^localhost$'
string = "san $0"
"#
        ),
    )
    .unwrap();
    let rd = dir.to_str().unwrap();
    let (code, out, err) = run(&[
        &srv.url(),
        "--rules-dir",
        rd,
        "-a",
        "3",
        "--colour",
        "never",
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("Inventory-App[favicon,favicon md5,whatweb-rs test,san localhost]"),
        "{out}"
    );
    assert!(out.contains("Missing-Header["), "{out}");
    assert!(out.contains("Strict-Transport-Security"));
    assert!(srv.paths().contains(&"/static/app.ico".to_string()));

    // At aggression 1 only the header matches.
    let (_, out, _) = run(&[&srv.url(), "--rules-dir", rd, "--colour", "never"]);
    assert!(
        out.contains("Inventory-App,")
            || out.contains("Inventory-App\n")
            || out.contains("Inventory-App, "),
        "{out}"
    );
    assert!(!out.contains("favicon"));

    // --check-rules counts them; -I shows them.
    let (code, out, _) = run(&["--rules-dir", rd, "--check-rules"]);
    assert_eq!(code, 0);
    assert!(out.contains("Local: 1"));
    let (_, out, _) = run(&["--rules-dir", rd, "-I", "inventory"]);
    assert!(out.contains("Plugin:      Inventory-App"));
    assert!(out.contains("favicon mmh3"));

    // A broken rule file is a usage error naming the file.
    std::fs::write(dir.join("broken.toml"), "[[plugin]]\nname = \"X\"\n").unwrap();
    let (code, _, err) = run(&["--rules-dir", rd, "http://127.0.0.1:1/"]);
    assert_eq!(code, 2);
    assert!(err.contains("broken.toml"), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn headers_user_agent_and_proxy() {
    let srv = server::start(false, |_| Answer::new(200, &[], "ok"));
    run(&[
        &srv.url(),
        "-U",
        "inventory-bot/1.0",
        "-H",
        "X-Asset-Tag: 42",
    ]);
    let r = &srv.requests()[0];
    assert_eq!(r.header("user-agent"), Some("inventory-bot/1.0"));
    assert_eq!(r.header("x-asset-tag"), Some("42"));

    let srv = server::start(false, |_| Answer::new(200, &[], "ok"));
    run(&[&srv.url(), "-H", "User-Agent:"]);
    assert_eq!(srv.requests()[0].header("user-agent"), None);

    let srv = server::start(false, |_| Answer::new(200, &[], "ok"));
    run(&[&srv.url()]);
    assert_eq!(
        srv.requests()[0].header("user-agent"),
        Some(concat!("whatweb-rs/", env!("CARGO_PKG_VERSION")))
    );

    // Through a proxy: the client asks the proxy for a tunnel to the
    // target, and no IP is reported (the proxy resolved the name).
    let proxy = server::start(false, |_| {
        Answer::new(200, &[("Server", "nginx")], "via proxy")
    });
    let (code, out, err) = run(&[
        "http://inventory.invalid/",
        "--proxy",
        &proxy.addr.to_string(),
        "--colour",
        "never",
    ]);
    assert_eq!(code, 0, "{err}");
    let reqs = proxy.requests();
    assert_eq!(reqs[0].method, "CONNECT");
    assert_eq!(reqs[0].target, "inventory.invalid:80");
    assert_eq!(reqs[1].path, "/");
    assert!(out.contains("nginx"));
    assert!(!out.contains("IP["));
}

#[test]
fn input_files_plugin_selection_and_order() {
    let a = server::serve_case(&case("nginx"));
    let b = server::serve_case(&case("apache"));
    let slow = server::start(false, |_| {
        let mut x = Answer::new(200, &[("Server", "lighttpd/1.4.76")], "");
        x.delay = Duration::from_millis(600);
        x
    });
    let dir = temp_dir("input");
    let list = dir.join("targets.txt");
    std::fs::write(
        &list,
        format!("# inventory\n{}\n\n{}\n{}\n", slow.url(), a.url(), b.url()),
    )
    .unwrap();
    let (code, out, _) = run(&["-i", list.to_str().unwrap(), "-t", "3", "--colour", "never"]);
    assert_eq!(code, 0);
    let lines: Vec<_> = out.lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(lines[0].contains("lighttpd"), "input order kept: {out}");
    assert!(lines[1].contains("nginx"));
    assert!(lines[2].contains("Apache"));

    // Targets on stdin, and -p to keep only some plugins.
    let mut child = bin()
        .args(["-i", "-", "-p", "nginx,Apache", "--colour", "never"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    writeln!(child.stdin.take().unwrap(), "{}\n{}", a.url(), b.url()).unwrap();
    let o = child.wait_with_output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    let lines: Vec<_> = out.lines().collect();
    assert_eq!(
        lines[0],
        format!("{} [200 OK] IP[127.0.0.1], nginx[1.25.3]", a.url())
    );
    assert_eq!(
        lines[1],
        format!("{} [200 OK] Apache[2.4.58][Ubuntu], IP[127.0.0.1]", b.url())
    );

    let (_, out, _) = run(&[&a.url(), "-p", "-nginx,-HTTPServer", "--colour", "never"]);
    assert!(!out.contains("nginx["));
    assert!(!out.contains("HTTPServer"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn many_targets_concurrently() {
    let servers: Vec<_> = (0..12)
        .map(|i| {
            server::start(false, move |_| {
                let mut x = Answer::new(200, &[], &format!("<title>host {i}</title>"));
                x.delay = Duration::from_millis(((12 - i) * 40) as u64);
                x
            })
        })
        .collect();
    let urls: Vec<String> = servers.iter().map(|s| s.url()).collect();
    let mut args: Vec<&str> = urls.iter().map(String::as_str).collect();
    args.extend(["--max-threads", "6", "--colour", "never"]);
    let (code, out, _) = run(&args);
    assert_eq!(code, 0);
    for (i, line) in out.lines().enumerate() {
        assert!(line.contains(&format!("Title[host {i}]")), "{line}");
    }
    assert_eq!(out.lines().count(), 12);
}

#[test]
fn plugin_listing_and_man_page() {
    let (code, out, _) = run(&["-l"]);
    assert_eq!(code, 0);
    assert!(out.contains("WordPress"));
    let (code, out, _) = run(&["--info-plugins", "jenkins"]);
    assert_eq!(code, 0);
    assert!(out.contains("favicon mmh3 81586312"));
    let (code, out, _) = run(&["--man"]);
    assert_eq!(code, 0);
    assert!(out.contains("whatweb\\-rs"));
    for shell in ["bash", "zsh", "fish"] {
        let (code, out, _) = run(&["--completions", shell]);
        assert_eq!(code, 0);
        assert!(!out.is_empty());
    }
}
