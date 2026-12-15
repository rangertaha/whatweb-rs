# Security

## Intended use

whatweb-rs is for finding out what your own sites run: keeping an
inventory of servers, frameworks, CMS versions and third-party scripts,
and spotting missing security headers, exposed debug pages and old
library versions before someone else does. Only scan sites you own or are
allowed to test.

At aggression 1 (the default) it sends one request per target plus the
redirects it follows. Aggression 3 and 4 fetch extra paths, the favicon and
the TLS certificate; use `--wait` to space requests to the same host, and
keep `--max-threads` low against small servers.

## Reporting a vulnerability

Please report security issues privately. Do not open a public issue.

Use GitHub's private vulnerability reporting on this repository: go to the
Security tab and choose "Report a vulnerability". That opens a private advisory
only the maintainer can see.

I will look at the report and reply as soon as I can. Once a fix is out I will
credit you in the advisory if you want.

## Supported versions

Only the latest release gets fixes.
