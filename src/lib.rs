//! whatweb-rs: identifies the technologies a website runs from its
//! responses, with data-driven rules in the spirit of WhatWeb.
//!
//! The parts: [`rules`] loads and checks the TOML rule files, [`engine`]
//! runs them over a response, [`scan`] fetches a target (redirects and,
//! at higher aggression, extra paths) through [`http`], and [`output`]
//! writes the brief, verbose, JSON and XML formats.
//!
//! ```
//! use std::collections::HashMap;
//! use whatweb_rs::engine::{evaluate, Evidence, Response};
//! use whatweb_rs::rules::RuleSet;
//!
//! let rules = RuleSet::builtin().unwrap();
//! let resp = Response {
//!     url: "http://example.test/".into(),
//!     status: 200,
//!     reason: "OK".into(),
//!     headers: vec![("server".into(), "nginx/1.25.3".into())],
//!     body: b"<title>Home</title>".to_vec(),
//! };
//! let body = resp.text();
//! let page = whatweb_rs::html::parse(&body);
//! let extra = HashMap::new();
//! let found = evaluate(&rules, &Evidence::new(&resp, &body, &page, &extra));
//! let nginx = found.iter().find(|d| d.name == "nginx").unwrap();
//! assert_eq!(nginx.versions, vec!["1.25.3"]);
//! ```

pub mod cli;
pub mod engine;
pub mod hash;
pub mod html;
pub mod http;
pub mod output;
pub mod rules;
pub mod scan;
pub mod tls;
pub mod url;
