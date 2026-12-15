//! The command line, modelled on WhatWeb's, and the glue from it to the
//! scanner and the output formats.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use clap::{CommandFactory, Parser, ValueEnum};

use crate::http::{Client, Options, USER_AGENT};
use crate::output;
use crate::rules::RuleSet;
use crate::scan::{self, FollowRedirect, Report, Settings};

pub const BIN: &str = "whatweb-rs";

/// Every target was scanned (whatever HTTP status it returned).
pub const EXIT_OK: i32 = 0;
/// At least one target could not be scanned, or a log file could not be
/// written.
pub const EXIT_FAILED: i32 = 1;
/// Usage errors, bad rule files and unreadable input files.
pub const EXIT_USAGE: i32 = 2;

const AFTER_HELP: &str = "Aggression levels:
  1  Stealthy: one request per target, plus the redirects it follows
  3  Aggressive: also fetch the extra paths of plugins that matched, the
     favicon and the TLS certificate
  4  Heavy: fetch the extra paths of every plugin

whatweb-rs is for finding out what your own sites run. Only scan sites you
own or are allowed to test.

Exit status: 0 when every target was scanned, 1 when a target could not be
(connection refused, timeout, a log file that can't be written), 2 for usage
errors and bad rule files.";

/// When to use colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum When {
    Never,
    Always,
    Auto,
}

#[derive(Parser, Debug, Clone)]
#[command(
    name = "whatweb-rs",
    version,
    about = "Identify the technologies a website runs: servers, frameworks, CMSs, JavaScript libraries, CDNs and security headers.",
    after_help = AFTER_HELP
)]
pub struct Args {
    /// URLs, host names or addresses to scan (http:// is assumed)
    #[arg(value_name = "TARGET")]
    pub targets: Vec<String>,

    /// Read targets from a file, one per line ("-" for stdin)
    #[arg(short = 'i', long = "input-file", value_name = "FILE")]
    pub input_file: Option<PathBuf>,

    /// Aggression level: 1 (stealthy), 3 (aggressive) or 4 (heavy)
    #[arg(short = 'a', long, value_name = "LEVEL", default_value_t = 1, value_parser = parse_aggression)]
    pub aggression: u8,

    /// User-Agent to send
    #[arg(short = 'U', long = "user-agent", value_name = "AGENT", default_value = USER_AGENT)]
    pub user_agent: String,

    /// Add an HTTP header, "Name: value". "User-Agent:" with no value sends none
    #[arg(short = 'H', long = "header", value_name = "HEADER")]
    pub headers: Vec<String>,

    /// When to follow redirects
    #[arg(
        long = "follow-redirect",
        value_name = "WHEN",
        value_enum,
        default_value = "always"
    )]
    pub follow_redirect: FollowRedirect,

    /// Maximum number of redirects to follow
    #[arg(long = "max-redirects", value_name = "NUM", default_value_t = 10)]
    pub max_redirects: usize,

    /// HTTP proxy, host[:port] (port 8080 if left out)
    #[arg(long, value_name = "HOST[:PORT]")]
    pub proxy: Option<String>,

    /// Number of targets scanned at once
    #[arg(short = 't', long = "max-threads", value_name = "NUM", default_value_t = 25,
          value_parser = clap::value_parser!(u16).range(1..=1000))]
    pub max_threads: u16,

    /// Seconds to wait between requests to the same host
    #[arg(long, value_name = "SECONDS", default_value_t = 0.0, value_parser = parse_seconds)]
    pub wait: f64,

    /// Connect timeout in seconds
    #[arg(long = "open-timeout", value_name = "SECONDS", default_value_t = 15.0, value_parser = parse_seconds)]
    pub open_timeout: f64,

    /// Read timeout in seconds
    #[arg(long = "read-timeout", value_name = "SECONDS", default_value_t = 30.0, value_parser = parse_seconds)]
    pub read_timeout: f64,

    /// List all plugins
    #[arg(short = 'l', long = "list-plugins")]
    pub list_plugins: bool,

    /// Show plugin details, optionally only those matching a comma separated search
    #[arg(short = 'I', long = "info-plugins", value_name = "SEARCH", num_args = 0..=1, default_missing_value = "")]
    pub info_plugins: Option<String>,

    /// Select plugins: a comma separated list; -name leaves one out
    #[arg(short = 'p', long, value_name = "LIST", allow_hyphen_values = true)]
    pub plugins: Option<String>,

    /// Load extra rule files (*.toml) from a directory; can be repeated
    #[arg(long = "rules-dir", value_name = "DIR")]
    pub rules_dir: Vec<PathBuf>,

    /// Load and check the rules, print a summary and exit
    #[arg(long = "check-rules")]
    pub check_rules: bool,

    /// Verbose output with plugin details
    #[arg(short = 'v', long, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// When to use colour
    #[arg(
        long = "colour",
        visible_alias = "color",
        value_name = "WHEN",
        value_enum,
        default_value = "auto"
    )]
    pub colour: When,

    /// Do not print brief output to stdout
    #[arg(short = 'q', long)]
    pub quiet: bool,

    /// Do not print errors
    #[arg(long = "no-errors")]
    pub no_errors: bool,

    /// Write brief output to FILE ("-" for stdout)
    #[arg(long = "log-brief", value_name = "FILE")]
    pub log_brief: Option<String>,

    /// Write JSON to FILE ("-" for stdout)
    #[arg(long = "log-json", value_name = "FILE")]
    pub log_json: Option<String>,

    /// Write XML to FILE ("-" for stdout)
    #[arg(long = "log-xml", value_name = "FILE")]
    pub log_xml: Option<String>,

    /// Print the man page
    #[arg(long, hide = true)]
    pub man: bool,

    /// Print a completion script for a shell
    #[arg(long, hide = true, value_name = "SHELL")]
    pub completions: Option<clap_complete::Shell>,
}

fn parse_aggression(s: &str) -> Result<u8, String> {
    match s {
        "1" | "3" | "4" => Ok(s.parse().unwrap_or(1)),
        _ => Err("aggression is 1, 3 or 4".into()),
    }
}

fn parse_seconds(s: &str) -> Result<f64, String> {
    match s.parse::<f64>() {
        Ok(v) if v.is_finite() && (0.0..=86_400.0).contains(&v) => Ok(v),
        _ => Err(format!("{s:?} is not a number of seconds from 0 to 86400")),
    }
}

/// The clap command, for the man page and completions.
pub fn command() -> clap::Command {
    Args::command()
}

/// Splits `-H` values into (name, value).
pub fn parse_header(h: &str) -> Result<(String, String), String> {
    let (n, v) = h
        .split_once(':')
        .ok_or_else(|| format!("header {h:?} is not \"Name: value\""))?;
    let n = n.trim();
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!("bad header name in {h:?}"));
    }
    Ok((n.to_string(), v.trim().to_string()))
}

/// Targets from a file's text: one per line; blank lines and # comments
/// are skipped.
pub fn read_targets(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// Builds the client options from the arguments.
pub fn client_options(args: &Args) -> Result<Options, String> {
    let mut user_agent = Some(args.user_agent.clone());
    let mut headers = Vec::new();
    for h in &args.headers {
        let (n, v) = parse_header(h)?;
        if n.eq_ignore_ascii_case("user-agent") {
            user_agent = (!v.is_empty()).then_some(v);
        } else if !v.is_empty() {
            headers.push((n, v));
        }
    }
    Ok(Options {
        user_agent,
        headers,
        proxy: args.proxy.clone(),
        open_timeout: Duration::from_secs_f64(args.open_timeout.max(0.001)),
        read_timeout: Duration::from_secs_f64(args.read_timeout.max(0.001)),
        wait: Duration::from_secs_f64(args.wait),
    })
}

/// Loads the built-in rules, any --rules-dir and applies -p.
pub fn load_rules(args: &Args) -> Result<RuleSet, String> {
    let mut rules = RuleSet::builtin().map_err(|e| e.to_string())?;
    for d in &args.rules_dir {
        rules.load_dir(d).map_err(|e| e.to_string())?;
    }
    if let Some(p) = &args.plugins {
        rules.select(p)?;
    }
    Ok(rules)
}

/// Scans `targets` on up to `threads` threads and hands each report to
/// `emit` in input order, as soon as it and all before it are done.
pub fn scan_all(
    targets: &[String],
    rules: &RuleSet,
    fetcher: &dyn crate::http::Fetcher,
    settings: &Settings,
    threads: usize,
    mut emit: impl FnMut(Report),
) {
    let next = AtomicUsize::new(0);
    let (tx, rx) = mpsc::channel::<(usize, Report)>();
    std::thread::scope(|s| {
        for _ in 0..threads.clamp(1, targets.len().max(1)) {
            let tx = tx.clone();
            let next = &next;
            s.spawn(move || {
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(t) = targets.get(i) else { break };
                    let r = scan::scan(t, rules, fetcher, settings);
                    if tx.send((i, r)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        let mut pending = BTreeMap::new();
        let mut want = 0;
        for (i, r) in rx {
            pending.insert(i, r);
            while let Some(r) = pending.remove(&want) {
                emit(r);
                want += 1;
            }
        }
    });
}

fn write_file(path: &str, text: &str, out: &mut dyn Write) -> std::io::Result<()> {
    if path == "-" {
        out.write_all(text.as_bytes())
    } else {
        std::fs::write(path, text)
    }
}

fn usage_error(err: &mut dyn Write, msg: &str) -> i32 {
    let _ = writeln!(err, "{BIN}: {msg}");
    EXIT_USAGE
}

/// Runs the program: parses `argv` (without the program name), scans and
/// writes the output. `tty` says whether stdout is a terminal, for
/// --colour auto. Returns the exit status.
pub fn run(argv: &[String], out: &mut dyn Write, err: &mut dyn Write, tty: bool) -> i32 {
    let args =
        match Args::try_parse_from(std::iter::once(BIN.to_string()).chain(argv.iter().cloned())) {
            Ok(a) => a,
            Err(e) => {
                let code = if e.use_stderr() { EXIT_USAGE } else { EXIT_OK };
                let text = e.render().to_string();
                let _ = if e.use_stderr() {
                    write!(err, "{text}")
                } else {
                    write!(out, "{text}")
                };
                return code;
            }
        };
    if args.man {
        let mut page = Vec::new();
        return match clap_mangen::Man::new(command())
            .render(&mut page)
            .and_then(|_| out.write_all(&page))
        {
            Ok(()) => EXIT_OK,
            Err(_) => EXIT_FAILED,
        };
    }
    if let Some(shell) = args.completions {
        clap_complete::generate(shell, &mut command(), BIN, out);
        return EXIT_OK;
    }
    let color = match args.colour {
        When::Always => true,
        When::Never => false,
        When::Auto => tty && std::env::var_os("NO_COLOR").is_none(),
    };
    let rules = match load_rules(&args) {
        Ok(r) => r,
        Err(e) => return usage_error(err, &e),
    };
    if args.check_rules {
        let _ = writeln!(out, "{} plugins loaded", rules.plugins.len());
        for (c, n) in rules.categories() {
            let _ = writeln!(out, "  {c}: {n}");
        }
        return EXIT_OK;
    }
    if args.list_plugins {
        let _ = write!(out, "{}", output::plugin_list(&rules));
        return EXIT_OK;
    }
    if let Some(search) = &args.info_plugins {
        let _ = write!(out, "{}", output::plugin_info(&rules, search));
        return EXIT_OK;
    }

    let mut targets = args.targets.clone();
    if let Some(path) = &args.input_file {
        let text = if path.as_os_str() == "-" {
            let mut s = String::new();
            for line in std::io::stdin().lock().lines().map_while(Result::ok) {
                s.push_str(&line);
                s.push('\n');
            }
            s
        } else {
            match std::fs::read_to_string(path) {
                Ok(t) => t,
                Err(e) => return usage_error(err, &format!("{}: {e}", path.display())),
            }
        };
        targets.extend(read_targets(&text));
    }
    if targets.is_empty() {
        return usage_error(err, "no targets given (see --help)");
    }
    let options = match client_options(&args) {
        Ok(o) => o,
        Err(e) => return usage_error(err, &e),
    };
    let client = match Client::new(options) {
        Ok(c) => c,
        Err(e) => return usage_error(err, &e),
    };
    let settings = Settings {
        aggression: args.aggression,
        follow: args.follow_redirect,
        max_redirects: args.max_redirects,
    };

    let logs_to_stdout = [&args.log_brief, &args.log_json, &args.log_xml]
        .iter()
        .any(|l| l.as_deref() == Some("-"));
    let print_brief = !args.quiet && !logs_to_stdout;
    let mut brief_log = String::new();
    let mut json = Vec::new();
    let mut reports = Vec::new();
    let mut failed = false;
    scan_all(
        &targets,
        &rules,
        &client,
        &settings,
        usize::from(args.max_threads),
        |r| {
            let (lines, error) = output::brief(&r, color);
            if print_brief {
                if args.verbose > 0 {
                    for p in &r.pages {
                        let _ = write!(out, "{}", output::verbose(p, &rules, color));
                    }
                } else {
                    for l in &lines {
                        let _ = writeln!(out, "{l}");
                    }
                }
                let _ = out.flush();
            }
            if let Some(e) = error {
                failed = true;
                if !args.no_errors {
                    let _ = writeln!(err, "{e}");
                }
            }
            if args.log_brief.is_some() {
                for l in output::brief(&r, false).0 {
                    brief_log.push_str(&l);
                    brief_log.push('\n');
                }
            }
            if args.log_json.is_some() {
                json.extend(output::json_report(&r));
            }
            if args.log_xml.is_some() {
                reports.push(r);
            }
        },
    );

    let mut code = if failed { EXIT_FAILED } else { EXIT_OK };
    let mut logs: Vec<(&str, String)> = Vec::new();
    if let Some(p) = &args.log_brief {
        logs.push((p, brief_log));
    }
    if let Some(p) = &args.log_json {
        let mut text = serde_json::to_string_pretty(&json).unwrap_or_default();
        text.push('\n');
        logs.push((p, text));
    }
    if let Some(p) = &args.log_xml {
        logs.push((p, output::xml(&reports)));
    }
    for (path, text) in logs {
        if let Err(e) = write_file(path, &text, out) {
            let _ = writeln!(err, "{BIN}: {path}: {e}");
            code = EXIT_FAILED;
        }
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_args(a: &[&str]) -> (i32, String, String) {
        let argv: Vec<String> = a.iter().map(|s| s.to_string()).collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(&argv, &mut out, &mut err, false);
        (
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )
    }

    #[test]
    fn headers() {
        assert_eq!(
            parse_header("X-A: b c").unwrap(),
            ("X-A".into(), "b c".into())
        );
        assert_eq!(
            parse_header("User-Agent:").unwrap(),
            ("User-Agent".into(), "".into())
        );
        assert!(parse_header("nocolon").is_err());
        assert!(parse_header(": v").is_err());
        assert!(parse_header("a b: v").is_err());
    }

    #[test]
    fn target_files() {
        assert_eq!(
            read_targets("a\n\n  # c\n b \n"),
            vec!["a".to_string(), "b".to_string()]
        );
    }

    #[test]
    fn options_from_args() {
        let a = Args::try_parse_from([
            "x",
            "-H",
            "User-Agent:",
            "-H",
            "X-Y: z",
            "-H",
            "Empty:",
            "--wait",
            "0.5",
            "t",
        ])
        .unwrap();
        let o = client_options(&a).unwrap();
        assert_eq!(o.user_agent, None);
        assert_eq!(o.headers, vec![("X-Y".to_string(), "z".to_string())]);
        assert_eq!(o.wait, Duration::from_millis(500));
        let a = Args::try_parse_from(["x", "-U", "me", "-H", "bad", "t"]).unwrap();
        assert!(client_options(&a).is_err());
    }

    #[test]
    fn usage_errors() {
        assert_eq!(run_args(&[]).0, EXIT_USAGE);
        assert_eq!(run_args(&["-a", "2", "x"]).0, EXIT_USAGE);
        assert_eq!(run_args(&["--wait", "-1", "x"]).0, EXIT_USAGE);
        assert_eq!(run_args(&["--wait", "abc", "x"]).0, EXIT_USAGE);
        assert_eq!(run_args(&["-t", "0", "x"]).0, EXIT_USAGE);
        let (c, _, e) = run_args(&["-p", "nope", "x"]);
        assert_eq!(c, EXIT_USAGE);
        assert!(e.contains("unknown plugin"));
        let (c, _, e) = run_args(&["-H", "bad", "x"]);
        assert_eq!(c, EXIT_USAGE);
        assert!(e.contains("Name: value"));
        let (c, _, e) = run_args(&["-i", "/nonexistent/targets.txt"]);
        assert_eq!(c, EXIT_USAGE);
        assert!(e.contains("/nonexistent/targets.txt"));
        let (c, _, e) = run_args(&["--rules-dir", "/nonexistent/rules", "x"]);
        assert_eq!(c, EXIT_USAGE);
        assert!(!e.is_empty());
        let (c, _, e) = run_args(&["--proxy", "http://[bad", "x"]);
        assert_eq!(c, EXIT_USAGE, "{e}");
    }

    #[test]
    fn info_commands() {
        let (c, o, _) = run_args(&["--version"]);
        assert_eq!(c, 0);
        assert!(o.contains("whatweb-rs 0.1.0"));
        let (c, o, _) = run_args(&["--help"]);
        assert_eq!(c, 0);
        assert!(o.contains("--aggression"));
        let (c, o, _) = run_args(&["-l"]);
        assert_eq!(c, 0);
        assert!(o.contains("nginx"));
        let (c, o, _) = run_args(&["-I", "nginx"]);
        assert_eq!(c, 0);
        assert!(o.contains("Plugin:      nginx"));
        let (c, o, _) = run_args(&["-I"]);
        assert_eq!(c, 0);
        assert!(o.contains("Plugin:      WordPress"));
        let (c, o, _) = run_args(&["--check-rules"]);
        assert_eq!(c, 0);
        assert!(o.contains("plugins loaded"));
        let (c, o, _) = run_args(&["--man"]);
        assert_eq!(c, 0);
        assert!(o.contains(".TH"));
        let (c, o, _) = run_args(&["--completions", "bash"]);
        assert_eq!(c, 0);
        assert!(o.contains("whatweb-rs"));
    }
}
