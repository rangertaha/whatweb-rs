//! Serves every fixture case from tests/fixtures on 127.0.0.1, one port
//! per case, and prints `name url` for each. Used by scripts/compare.sh
//! and for trying whatweb-rs by hand. With a port argument, cases get
//! consecutive ports from there; without, ephemeral ones. Stops on stdin
//! EOF or after an hour.

#[path = "../tests/common/mod.rs"]
mod common;

use std::io::Read;

fn main() {
    let base: u16 = std::env::args()
        .nth(1)
        .and_then(|p| p.parse().ok())
        .unwrap_or(0);
    let mut servers = Vec::new();
    for (i, case) in common::fixtures::all_cases().into_iter().enumerate() {
        let port = if base == 0 { 0 } else { base + i as u16 };
        let c = case.clone();
        let srv = common::server::start_on(port, case.https, move |req| match c.reply(&req.path) {
            Some(r) => common::server::Answer::new(
                r.status.unwrap_or(200),
                &r.headers
                    .iter()
                    .map(|(n, v)| (n.as_str(), v.as_str()))
                    .collect::<Vec<_>>(),
                &r.body,
            ),
            None => {
                common::server::Answer::new(404, &[("Content-Type", "text/plain")], "Not Found")
            }
        });
        println!("{} {}", case.name, srv.url());
        servers.push(srv);
    }
    println!("ready");
    let _ = std::thread::spawn(|| {
        let mut b = [0u8; 1];
        while std::io::stdin()
            .read(&mut b)
            .map(|n| n > 0)
            .unwrap_or(false)
        {}
        std::process::exit(0);
    });
    std::thread::sleep(std::time::Duration::from_secs(3600));
}
