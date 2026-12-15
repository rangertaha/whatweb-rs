# Data sources

The rules in `rules/` were written for whatweb-rs and are MIT licensed like
the code. They use public, factual signals only: headers and cookies a
product sends by default or documents, generator meta tags, asset paths and
file names from install instructions, and files a product ships. No rule
data or code was taken from WhatWeb (GPL-2.0) or Wappalyzer.

## Favicon hashes

Each favicon hash was computed by whatweb-rs (and checked against Python's
`mmh3.hash(base64.encodebytes(data))`) from the favicon file in the
project's own source repository. A hash is a fact about a file, not a copy
of it; the files themselves are not included here. Deployed versions can
ship a different icon, so a favicon match is one signal among others in
each rule.

| Plugin | mmh3 | md5 | Source file | Retrieved |
|---|---|---|---|---|
| Apache-Tomcat | -297069493 | 4644f2d45601037b8423d45e13194c93 | https://github.com/apache/tomcat/blob/main/webapps/ROOT/favicon.ico | 2026-12-15 |
| Jenkins | 81586312 | 23e8c7bd78e8cd826c5a6073b15068b1 | https://github.com/jenkinsci/jenkins/blob/master/war/src/main/webapp/favicon.ico | 2026-12-15 |
| phpMyAdmin | -476231906 | 531b63a51234bb06c9d77f219eb25553 | https://github.com/phpmyadmin/phpmyadmin/blob/master/public/favicon.ico | 2026-12-15 |
| Grafana | 2123863676 | bcc4933f81eff43e5d9bcc5b2828aa70 | https://github.com/grafana/grafana/blob/main/public/img/fav32.png | 2026-12-15 |
| Roundcube | -1754690812 | 924a68d347c80d0e502157e83812bb23 | https://github.com/roundcube/roundcubemail/blob/master/skins/elastic/images/favicon.ico | 2026-12-15 |
| Nextcloud | 167837543 | 68f33e69aa1a4a9cbfbacd6a553ef422 | https://github.com/nextcloud/server/blob/master/core/img/favicon.ico | 2026-12-15 |
| Gitea | -1668137428 | e90d8dffba444c7f6211e99d678e5cb2 | https://github.com/go-gitea/gitea/blob/main/public/assets/img/favicon.png | 2026-12-15 |
| Spring | 116323821 | 0488faca4c19046b94d07c3ee83cf9d6 | https://github.com/spring-projects/spring-boot/blob/v2.1.0.RELEASE/spring-boot-project/spring-boot/src/main/resources/favicon.ico (Spring Boot before 2.2) | 2026-12-15 |

## Test fixtures

The responses in `tests/fixtures` were written for the tests to look like
each technology's output (headers, cookies, stock pages). The TLS
certificate and key in `tests/fixtures/tls` are a self-signed pair made
for the tests and used nowhere else.
