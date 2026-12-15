# Changelog

All notable changes to this project are kept here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-15

### Added

- A rule engine driven by TOML files: matches on the status, headers
  (present, by regex, or missing), cookies, whole Set-Cookie lines,
  uncommon header names, meta tags, the title, the body, script and link
  URLs, favicon hashes (Shodan-style mmh3 and MD5), TLS certificate
  subject, issuer and DNS names, and extra paths. Each match can report a
  version and strings from regex captures, with a certainty; plugins can
  imply others.
- 262 built-in plugins in 9 rule files: web and application servers,
  proxies and caches, languages and frameworks, CMSs and shops, JavaScript
  libraries and CSS frameworks, CDNs, WAFs and hosting, analytics and other
  third-party scripts, web applications, security headers, missing
  security headers, cookie flags and version disclosure.
- Rule loading and checking: --rules-dir adds or replaces plugins,
  --check-rules validates them, and bad files are reported with the file,
  plugin and match at fault.
- WhatWeb's command line where it fits: targets as arguments or -i FILE
  (- for stdin), -a 1/3/4, -U, -H, --follow-redirect
  never/http-only/meta-only/same-site/always, --max-redirects, --proxy,
  -t/--max-threads, --wait, --open-timeout, --read-timeout, -l, -I, -p,
  -v, --colour, -q, --no-errors, --log-brief, --log-json and --log-xml.
- WhatWeb-style brief lines, a verbose report, JSON and XML.
- Aggression 3 fetches the extra paths of plugins that matched, the
  favicon and the TLS certificate; aggression 4 fetches every plugin's
  paths. --wait spaces requests to the same host across all threads.
- Concurrent scanning on a bounded pool of threads, with results printed
  in input order.
- Exit codes: 0 when every target was scanned, 1 when one could not be,
  2 for usage errors and bad rules.
- Rule fixtures for every plugin, a loopback HTTP and HTTPS fixture server
  for the e2e tests, a comparison with WhatWeb (scripts/compare.sh) and
  ignored live tests.
- .deb, .rpm and tarballs for x86_64 and aarch64, all with a static musl
  binary, a man page, bash, zsh and fish completions and the rule files.

[Unreleased]: https://github.com/rangertaha/whatweb-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rangertaha/whatweb-rs/releases/tag/v0.1.0
