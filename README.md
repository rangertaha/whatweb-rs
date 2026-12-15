# whatweb-rs

[![Build](https://github.com/rangertaha/whatweb-rs/actions/workflows/release.yml/badge.svg)](https://github.com/rangertaha/whatweb-rs/actions/workflows/release.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://rangertaha.github.io/whatweb-rs/coverage.json)](https://rangertaha.github.io/whatweb-rs/)
[![Release](https://img.shields.io/github/v/release/rangertaha/whatweb-rs)](https://github.com/rangertaha/whatweb-rs/releases/latest)
[![crates.io](https://img.shields.io/crates/v/whatweb-rs.svg)](https://crates.io/crates/whatweb-rs)
[![Docs](https://img.shields.io/badge/docs-site-blue.svg)](https://rangertaha.github.io/whatweb-rs/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org)
[![Dependencies](https://deps.rs/repo/github/rangertaha/whatweb-rs/status.svg)](https://deps.rs/repo/github/rangertaha/whatweb-rs)
[![Downloads](https://img.shields.io/github/downloads/rangertaha/whatweb-rs/total)](https://github.com/rangertaha/whatweb-rs/releases)
[![Stars](https://img.shields.io/github/stars/rangertaha/whatweb-rs)](https://github.com/rangertaha/whatweb-rs/stargazers)

A web technology fingerprinter in the spirit of WhatWeb, written in Rust.
It reads a site's responses and reports what it runs, with WhatWeb's
command line and its one-line output, so it fits where WhatWeb did (see
[Compared with WhatWeb](#compared-with-whatweb)). The release packages hold
a single static binary with the rules built in.

* 262 plugins as TOML rules: web and application servers, proxies and
  caches, languages and frameworks, CMSs and shops, JavaScript libraries
  and CSS frameworks, CDNs, WAFs and hosting, analytics, chat and other
  third-party scripts, and self-hosted applications (Jenkins, Grafana,
  GitLab, phpMyAdmin and others)
* Security headers that are set, the common ones that are missing, cookies
  without HttpOnly, Secure or SameSite, version banners and mixed content
* Matches on the status, headers, cookies, meta tags, title, body, script
  and link URLs, favicon hashes (Shodan-style mmh3 and MD5), TLS
  certificate fields and extra paths; versions come from regex captures
* `-a 1` sends one request per target plus redirects; `-a 3` also fetches
  the known paths of plugins that matched, the favicon and the
  certificate; `-a 4` fetches every plugin's paths
* Many targets at once on a bounded pool of threads, with `--wait` between
  requests to the same host and results in input order
* Brief lines, a verbose report, JSON and XML
* `--rules-dir` adds your own rules or replaces built-in ones

whatweb-rs is for finding out what your own sites run: keeping an inventory
of servers, CMS and library versions and third-party scripts across your
hosts, and spotting missing security headers or exposed debug pages. Only
scan sites you own or are allowed to test.

![whatweb-rs 127.0.0.1:8240 127.0.0.1:8203](docs/images/usage.png)

## Requirements

* Linux (other Unix systems should work but are not tested)
* [Rust](https://www.rust-lang.org/tools/install) 1.88 or newer (edition 2024) to build it

## Installation

Download the `.deb`, `.rpm` or tarball for x86_64 or aarch64 from the
[Releases](https://github.com/rangertaha/whatweb-rs/releases) page. All of
them hold a static binary, so they install on any distribution release.
They include the man page, bash, zsh and fish completions, and a copy of
the built-in rules in `/usr/share/whatweb-rs/rules` to read or start your
own from.

```bash
sudo dpkg -i whatweb-rs_0.1.0-1_amd64.deb      # or _arm64.deb
# or
sudo rpm -i whatweb-rs-0.1.0-1.x86_64.rpm      # or .aarch64.rpm
```

From crates.io:

```bash
cargo install whatweb-rs
```

From source:

```bash
git clone https://github.com/rangertaha/whatweb-rs
cd whatweb-rs
cargo build --release
make deb rpm        # packages, needs cargo-deb and cargo-generate-rpm
```

## Usage

The examples below were run against the test suite's fixture server
(`cargo run --example fixtured 8100`), which serves each fixture case in
`tests/fixtures` on its own port on 127.0.0.1. Targets can be URLs, host
names or `host:port`; http:// is assumed.

A WordPress site behind nginx:

```
$ whatweb-rs 127.0.0.1:8156
http://127.0.0.1:8156/ [200 OK] HTML5, HTTPServer[nginx/1.24.0], IP[127.0.0.1], jQuery[3.7.1], jQuery-Migrate[3.4.1], MetaGenerator[WordPress 6.4.3], Missing-Header[Content-Security-Policy,X-Frame-Options,X-Content-Type-Options,Referrer-Policy], nginx[1.24.0], PHP[8.2.15], Title[Example Blog | Just another WordPress site], UncommonHeaders[x-pingback], Version-Disclosure[nginx/1.24.0,PHP/8.2.15], WordPress[6.4.3], X-Powered-By[PHP/8.2.15]
```

Each response in a redirect chain gets its own line. `--follow-redirect`
takes `never`, `http-only`, `meta-only`, `same-site` or `always` (the
default), and `--max-redirects` caps the chain:

```
$ whatweb-rs 127.0.0.1:8109
http://127.0.0.1:8109/ [302 Found] Cookie-Without-SameSite[_gitlab_session], Cookies[_gitlab_session], GitLab, HttpOnly[_gitlab_session], IP[127.0.0.1], RedirectLocation[/users/sign_in], Ruby, Ruby-on-Rails
http://127.0.0.1:8109/users/sign_in [200 OK] GitLab, IP[127.0.0.1], Missing-Header[Content-Security-Policy,X-Frame-Options,X-Content-Type-Options,Referrer-Policy], Ruby, Ruby-on-Rails
```

At aggression 3, the paths of plugins that matched are fetched too. Here
the WordPress version comes from the feed and the login page is found;
the Spring application has its health endpoint open:

![whatweb-rs -a 3 127.0.0.1:8157 127.0.0.1:8213](docs/images/aggressive.png)

`-v` prints a report per response with each plugin's details; `-p` keeps
only the plugins named (or leaves out those given as `-name`):

```
$ whatweb-rs -v -p WordPress,PHP,nginx 127.0.0.1:8156
WhatWeb-rs report for http://127.0.0.1:8156/
Status    : 200 OK
Title     : Example Blog | Just another WordPress site
IP        : 127.0.0.1
Summary   : IP[127.0.0.1], nginx[1.24.0], PHP[8.2.15], WordPress[6.4.3]

Detected Plugins:
[ nginx ]
	nginx HTTP server and reverse proxy.

	Version      : 1.24.0
	Category     : Web servers
	Website      : https://nginx.org/
...
```

JSON (and XML with `--log-xml`) goes to a file, or to stdout with `-`:

```
$ whatweb-rs -a 3 -p WordPress --log-json - 127.0.0.1:8157
[
  {
    "http_status": 200,
    "ip": "127.0.0.1",
    "plugins": {
      "WordPress": {
        "category": "CMS",
        "certainty": 100,
        "string": [
          "login page"
        ],
        "version": [
          "6.5.2"
        ]
      }
    },
    "status": "OK",
    "target": "http://127.0.0.1:8157/"
  }
]
```

A list of your own hosts, ten at a time, a second apart per host, saved
for later:

```bash
whatweb-rs -i hosts.txt -t 10 --wait 1 --log-json inventory.json --log-brief inventory.txt
```

`-l` lists the plugins and `-I` shows how one matches:

```
$ whatweb-rs -I jenkins
Plugin:      Jenkins
Category:    CI/CD
Description: Jenkins automation server.
Website:     https://www.jenkins.io/
Implies:     Java
Rule file:   apps.toml
Matches:
  header X-Jenkins regex "^\\s*([\\d.]+)"
  header X-Hudson
  favicon mmh3 81586312 md5 23e8c7bd78e8cd826c5a6073b15068b1 (aggression 3)

1 of 262 plugins
```

A public site, once:

```
$ whatweb-rs example.com
http://example.com/ [200 OK] Cloudflare[BOS], HTML5, HTTPServer[cloudflare], IP[104.20.23.154], Missing-Header[Content-Security-Policy,X-Frame-Options,X-Content-Type-Options,Referrer-Policy], Title[Example Domain], UncommonHeaders[cf-cache-status,cf-ray]
```

Other options: `-U` sets the User-Agent (`whatweb-rs/0.1.0` by default),
`-H "Name: value"` adds a header (`-H "User-Agent:"` sends none),
`--proxy host[:port]` goes through an HTTP proxy, `--open-timeout` and
`--read-timeout` set timeouts in seconds, `--colour never|always|auto`,
`-q` drops the brief lines and `--no-errors` the error lines. Certificate
errors are ignored, so self-signed and expired certificates on your own
hosts don't stop a scan.

The exit status is 0 when every target was scanned (whatever HTTP status
it returned), 1 when a target could not be (connection refused, timeout,
a log file that can't be written) and 2 for usage errors and bad rule
files. `whatweb-rs -h` lists every option and `man whatweb-rs` describes
them.

## Writing rules

Rules are TOML files. The built-in ones are in [rules/](rules/); add your
own with `--rules-dir DIR` (every `*.toml` in it, repeatable). A plugin
with the same name as a built-in one replaces it. `--check-rules` loads
everything and reports the first error with its file, plugin and match.

```toml
[[plugin]]
name = "Inventory-App"            # letters, digits and - _ . +
category = "Internal"
description = "Our asset inventory."
website = "https://intranet.example.com/"
implies = ["Django"]              # also report these

[[plugin.match]]
in = "header"
name = "X-Inventory-Version"
regex = '^([\d.]+)'
version = "$1"

[[plugin.match]]
in = "title"
text = "asset inventory"          # case-insensitive substring
certainty = 75

[[plugin.match]]
in = "url"                        # fetched at aggression 3
path = "/api/version"
regex = '"version":\s*"([\d.]+)"'
version = "$1"
```

A plugin is reported when any of its matches hits. `in` says where to
look:

| `in` | Looks at |
|---|---|
| `status` | the status code, as text |
| `header` | the values of header `name`; `absent = true` matches when it is missing |
| `cookie` | the value of cookie `name` from Set-Cookie (`name = "incap_ses_*"` matches a prefix) |
| `set-cookie` | whole Set-Cookie lines, flags included |
| `uncommon-headers` | header names outside a list of common ones |
| `meta` | the content of `<meta>` tags with this `name`, `property` or `http-equiv` |
| `title` | the page title |
| `body` | the whole body |
| `script` | `<script src>` URLs |
| `link` | `<link href>` URLs |
| `favicon` | the favicon's `mmh3` (Shodan's `http.favicon.hash`) or `md5`; aggression 3 |
| `tls` | the certificate's `subject`, `issuer` or `san` (given as `name`); aggression 3 |
| `url` | the body of `path`, with `status` (default `[200]`) and optional `md5`; aggression 3 for plugins that matched, 4 for all |

Each value is tested with `text` (substring), `regex` (Rust regex syntax)
and `not` (a regex that must not match). `version` and `string` are
templates over the regex captures (`$1`, `${2}`); without a regex the whole
value is `$1`. `certainty` (1 to 100, default 100) says how sure a match
is. `status = [200]` on other matches limits them to those statuses, and
`scheme = "https"` to HTTPS pages. Every built-in plugin has at least one
fixture case in `tests/fixtures` that must find it, and
[CONTRIBUTING.md](CONTRIBUTING.md) explains how to add one.

The built-in rules were written for this project from public signals
(documented headers and cookies, generator tags, file names from install
instructions, files a product ships) and are MIT licensed like the code.
None come from WhatWeb or Wappalyzer. The favicon hashes were computed
from each project's own favicon file; [data/README.md](data/README.md)
lists the sources.

## Compared with WhatWeb

The comparison script starts the fixture server on 127.0.0.1, runs WhatWeb
and whatweb-rs over every fixture case at the case's aggression level, and
compares the technology names each one reports (not versions or strings).
Names are lower-cased with punctuation dropped, and a short alias list maps
the plugins the two name differently (`DotNetNuke` and `DNN`,
`Tengine-Web-Server` and `Tengine`, and so on). IP and Country are left out.

```bash
make compare
```

Results with WhatWeb 0.6.2 on the 176 fixture cases (run on 2026-12-15):

```
WhatWeb 0.6.2 and whatweb-rs 0.1.0 on 176 fixture cases (IP and Country left out)
  technologies WhatWeb reported:          470
  of those, also found by whatweb-rs:     429 (91%)
  technologies only whatweb-rs reported:  562
  on plugins both tools have: 429 found by both, 4 only by WhatWeb, 111 only by whatweb-rs (79% agreement)
  cases with the same names on shared plugins: 91 of 176
```

Most of the 41 names only WhatWeb reported are its `Script` plugin (31
cases), which reports any inline `<script>` and has no counterpart here.
Of the rest, WhatWeb reports Apache for a Tomcat page that only says
`Apache-Coyote`, Ruby-on-Rails for a bare Phusion Passenger header, and
Matomo on the security.txt case at aggression 4. The fixtures were written
for this project, so they favour its rules; they are a check that both
tools read the same signals, not a measure of accuracy on real sites.

Other differences:

* WhatWeb's `Script`, `Frame`, `Country` and `PoweredBy` plugins have no
  counterpart. GeoIP country lookups are not done.
* whatweb-rs reports security headers each as their own plugin, plus
  `Missing-Header`, the cookie flag plugins, `Version-Disclosure` and
  `Mixed-Content`, which WhatWeb doesn't have.
* WhatWeb has about 1800 plugins against 262 here.
* Implied plugins (WordPress implies PHP) are reported without a version,
  marked `"implied": true` in JSON.
* Results come back in input order whatever the thread count.
* Not supported: IP ranges as targets, `--url-prefix`/`--url-suffix`/
  `--url-pattern`, basic auth (`-u`) and cookies (`-c`), `--grep`,
  `--custom-plugin`, and the SQL, MongoDB, Elasticsearch, MagicTree and
  verbose log formats (see TODO).

## Documentation

The docs site at https://rangertaha.github.io/whatweb-rs/ goes live once
Pages publishes from a version tag. The library API (rule loading, the
matching engine and the scanner) is documented on
[docs.rs](https://docs.rs/whatweb-rs) once the crate is published. See
also [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and
the [CHANGELOG](CHANGELOG.md).

## TODO

* IP ranges and CIDR blocks as targets
* `--url-prefix`, `--url-suffix` and `--url-pattern`
* Basic auth (`-u`), cookies (`-c`) and `--cookie-jar`
* `--grep` and `--custom-plugin`
* SQL and verbose log formats
* More favicon hashes, computed from official sources
* Rules for more self-hosted applications and admin panels
* Matching on JavaScript variables and HTML comments with their own `in`
  values instead of body regexes
* HTTP/2

## License

MIT, see [LICENSE](LICENSE).
