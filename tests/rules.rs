//! The bundled rules against their fixtures, without the network: every
//! rule file parses, has a fixture file, every plugin in it is expected by
//! at least one case, and every case finds what it expects.

mod common;

use std::collections::BTreeSet;

use common::fixtures::{self, Offline, expect_name};
use whatweb_rs::rules::{self, RuleSet};
use whatweb_rs::scan::{self, Settings};

#[test]
fn every_rule_file_parses_and_has_fixtures() {
    let all = fixtures::load_all();
    let fixture_files: BTreeSet<&str> = all.iter().map(|(f, _)| f.as_str()).collect();
    let rule_files: BTreeSet<&str> = rules::BUILTIN.iter().map(|(f, _)| *f).collect();
    assert_eq!(fixture_files, rule_files, "one fixture file per rule file");

    let on_disk: BTreeSet<String> =
        std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/rules"))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".toml"))
            .collect();
    let built_in: BTreeSet<String> = rule_files.iter().map(|s| s.to_string()).collect();
    assert_eq!(on_disk, built_in, "every file in rules/ is built in");

    let mut missing = Vec::new();
    for (file, text) in rules::BUILTIN {
        let plugins = rules::parse_file(file, text).unwrap();
        let cases = &all.iter().find(|(f, _)| f == file).unwrap().1;
        let expected: BTreeSet<&str> = cases
            .iter()
            .flat_map(|c| c.expect.iter().map(|e| expect_name(e)))
            .collect();
        for p in plugins {
            if !expected.contains(p.name.as_str()) {
                missing.push(format!("{file}: {}", p.name));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "plugins without a fixture: {missing:#?}"
    );
}

#[test]
fn case_names_are_unique_and_plugins_exist() {
    let rules = RuleSet::builtin().unwrap();
    let mut names = BTreeSet::new();
    for c in fixtures::all_cases() {
        assert!(names.insert(c.name.clone()), "duplicate case {}", c.name);
        for e in c.expect.iter().chain(c.reject.iter()) {
            let n = expect_name(e);
            assert!(
                rules.get(n).is_some(),
                "case {}: unknown plugin {n}",
                c.name
            );
        }
    }
}

#[test]
fn every_case_matches_offline() {
    let rules = RuleSet::builtin().unwrap();
    let mut failures = Vec::new();
    let mut n = 0;
    for case in fixtures::all_cases() {
        let scheme = if case.https { "https" } else { "http" };
        let settings = Settings {
            aggression: case.aggression(),
            ..Settings::default()
        };
        let report = scan::scan(
            &format!("{scheme}://fixture.test/"),
            &rules,
            &Offline { case: &case },
            &settings,
        );
        assert!(report.error.is_none(), "{}: {:?}", case.name, report.error);
        if let Err(e) = fixtures::check(&case, &report.pages) {
            failures.push(e);
        }
        n += 1;
    }
    assert!(n > 100);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
