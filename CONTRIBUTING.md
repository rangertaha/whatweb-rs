# Contributing

Thanks for taking a look. Bug reports, new rules and small focused pull
requests are welcome.

## Build and test

```bash
make build        # cargo build --release
make test         # unit, rule and e2e tests
make e2e          # end-to-end tests against loopback fixture servers
make compare      # detected technologies compared with WhatWeb (if installed)
make check        # everything CI runs
```

The tests need no network. `tests/rules.rs` runs every fixture case in
`tests/fixtures` through the engine in memory, and `tests/e2e.rs` serves
each case over HTTP or HTTPS on 127.0.0.1 and scans it with the real
binary. Two live checks against public sites are ignored by default; run
them sparingly:

```bash
cargo test --test live -- --ignored
```

To try whatweb-rs by hand against the fixtures:

```bash
cargo run --example fixtured             # prints "case url" for each case
cargo run -- http://127.0.0.1:PORT/
```

## Adding a rule

1. Add a `[[plugin]]` to the matching file in `rules/` (see "Writing rules"
   in the README).
2. Add a `[[case]]` to the file of the same name in `tests/fixtures` with a
   response that shows the technology and an `expect` line naming the
   plugin (and its version, if the rule extracts one). The rule tests fail
   for any plugin without a case.
3. Run `make test`.

Write rules from public, factual signals: headers and cookie names a
product documents or sends by default, its generator tag, file names from
its install instructions, files it ships. Favicon hashes must be computed
from the project's own favicon file, with the source recorded in
`data/README.md`.

## Clean-room rule

whatweb-rs is not a port. Do not copy, translate or adapt plugins, rules or
code from WhatWeb (GPL-2.0) or Wappalyzer (its current data is not freely
licensed), or from any other source whose license does not allow it. The
comparison script runs WhatWeb as a separate program and only compares
names in its output.

Only scan sites you own or are allowed to test.

## Code style

Run these before opening a pull request:

```bash
cargo fmt
cargo clippy --all-targets -- -D warnings
```

Keep pull requests small and focused on one change. Update CHANGELOG.md when the
change is user-facing.

## Releases

1. Bump `version` in `Cargo.toml` and add a section to `CHANGELOG.md`.
2. Commit.
3. Tag `vX.Y.Z` (matching the Cargo.toml version) and push the tag.
4. Start the release: `gh workflow run release.yml --ref vX.Y.Z`

The release workflow builds the `.deb`, `.rpm` and a
static tarball and attaches them to a GitHub Release.

## Code of conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
