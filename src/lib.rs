//! whatweb-rs: identifies the technologies a website runs from its
//! responses, with data-driven rules in the spirit of WhatWeb.
//!
//! The parts: [`rules`] loads and checks the TOML rule files and
//! [`engine`] runs them over a response.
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

pub mod engine;
pub mod hash;
pub mod html;
pub mod rules;
pub mod url;
