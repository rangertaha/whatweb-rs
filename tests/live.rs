//! A few checks against well-known public sites, at aggression 1 (one
//! request plus redirects). Ignored by default; run sparingly with:
//! cargo test --test live -- --ignored

use std::process::Command;

use assert_cmd::cargo::cargo_bin;

fn scan(url: &str) -> (i32, String) {
    let o = Command::new(cargo_bin("whatweb-rs"))
        .args([url, "--colour", "never", "-a", "1"])
        .output()
        .unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
    )
}

#[test]
#[ignore]
fn example_com() {
    let (code, out) = scan("http://example.com/");
    assert_eq!(code, 0);
    assert!(out.contains("Title[Example Domain]"), "{out}");
    assert!(out.contains("HTML5"), "{out}");
}

#[test]
#[ignore]
fn wordpress_org_news() {
    let (code, out) = scan("https://wordpress.org/news/");
    assert_eq!(code, 0);
    assert!(out.contains("WordPress"), "{out}");
    assert!(out.contains("Strict-Transport-Security"), "{out}");
}
