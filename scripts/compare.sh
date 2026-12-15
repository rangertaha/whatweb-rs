#!/usr/bin/env bash
# Black-box comparison with WhatWeb. Starts the test suite's fixture
# server (one 127.0.0.1 port per case in tests/fixtures), runs WhatWeb and
# whatweb-rs over every case at the case's aggression level, and compares
# the technology names each one reports. Versions and wording are not
# compared. Names are lower-cased with punctuation removed, and a short
# alias list maps the few plugins the two tools name differently.
#
# Usage: scripts/compare.sh            (summary)
#        scripts/compare.sh -v         (also the differences per case)
set -u
export LC_ALL=C

RS="${RS_BIN:-./target/release/whatweb-rs}"
FX="${FIXTURE_BIN:-./target/release/examples/fixtured}"
ORIG="${ORIG_BIN:-whatweb}"
verbose=0
[ "${1:-}" = "-v" ] && verbose=1

if ! command -v "$ORIG" >/dev/null 2>&1; then
    echo "whatweb not found, skipping comparison"
    exit 0
fi
for b in "$RS" "$FX"; do
    if [ ! -x "$b" ]; then
        echo "$b not found: cargo build --release --bins --examples"
        exit 2
    fi
done

tmp="$(mktemp -d)"
coproc FIXTURES { "$FX"; }
fx_pid=$FIXTURES_PID
trap 'kill "$fx_pid" 2>/dev/null; wait "$fx_pid" 2>/dev/null; rm -rf "$tmp"' EXIT

while read -r name url <&"${FIXTURES[0]}"; do
    [ "$name" = ready ] && break
    echo "$name $url" >> "$tmp/cases"
done

# The aggression level of each case, from the fixture files.
python3 -I - tests/fixtures "$tmp/cases" > "$tmp/levels" <<'PY'
import sys, pathlib, tomllib
levels = {}
for f in sorted(pathlib.Path(sys.argv[1]).glob("*.toml")):
    for c in tomllib.loads(f.read_text())["case"]:
        levels[c["name"]] = c.get("aggression", 1)
for line in open(sys.argv[2]):
    name, url = line.split()
    print(levels[name], name, url)
PY

ww_version="$("$ORIG" --version 2>/dev/null | head -1 | awk '{print $3}')"
rs_version="$("$RS" --version | awk '{print $2}')"
for level in 1 3 4; do
    urls=$(awk -v l="$level" '$1 == l {print $3}' "$tmp/levels")
    [ -z "$urls" ] && continue
    # shellcheck disable=SC2086
    "$ORIG" --color=never -q --no-errors -a "$level" --log-json="$tmp/ww-$level.json" $urls >/dev/null 2>&1
    # shellcheck disable=SC2086
    "$RS" --colour never -q --no-errors -a "$level" --log-json "$tmp/rs-$level.json" $urls >/dev/null 2>&1
done
"$ORIG" -l --color=never > "$tmp/ww-plugins" 2>/dev/null
"$RS" -l > "$tmp/rs-plugins"

python3 -I - "$tmp" "$verbose" "$ww_version" "$rs_version" <<'PY'
import json, re, sys, pathlib

tmp, verbose = pathlib.Path(sys.argv[1]), sys.argv[2] == "1"
ww_version, rs_version = sys.argv[3], sys.argv[4]

# The same technology under two names, after normalising:
# whatweb-rs name -> WhatWeb name.
ALIASES = {
    "akamai": "akamaiglobalhost",
    "amazonelb": "amazonelasticloadbalancer",
    "azureappservice": "microsoftazure",
    "barracuda": "barracudaloadbalancer",
    "bitrix": "bitrixsitemanager",
    "cakephp": "phpcake",
    "codeigniter": "codeigniterphpframework",
    "concretecms": "concrete5",
    "dnn": "dotnetnuke",
    "imperva": "incapsulawaf",
    "phusionpassenger": "passenger",
    "sharepoint": "microsoftsharepoint",
    "squid": "squidwebproxycache",
    "tengine": "tenginewebserver",
}
# Reported for every target by one tool only.
SKIP = {"ip", "country"}

def norm(n):
    n = re.sub(r"[^a-z0-9]", "", n.lower())
    return ALIASES.get(n, n)

def ww_vocabulary(path):
    names = set()
    for line in path.read_text().splitlines()[4:]:
        if not line.strip() or line.startswith("-"):
            continue
        m = re.match(r"^(.*?)\s{2,}", line) or re.match(r"^(.*\S)\s+\S+$", line) or re.match(r"^(\S+)", line)
        names.add(norm(m.group(1)))
    return names

def rs_vocabulary(path):
    lines = path.read_text().splitlines()[1:]
    return {norm(l.split()[0]) for l in lines if l.strip() and not l.endswith(" plugins")}

ww_vocab = ww_vocabulary(tmp / "ww-plugins")
rs_vocab = rs_vocabulary(tmp / "rs-plugins")

cases = {}
for line in (tmp / "levels").read_text().splitlines():
    level, name, url = line.split()
    cases[url.split("://")[1].split("/")[0]] = name

def load(prefix):
    found = {name: set() for name in cases.values()}
    for f in sorted(tmp.glob(prefix + "-*.json")):
        text = f.read_text().strip()
        if not text:
            continue
        for entry in json.loads(text):
            hostport = entry.get("target", "").split("://")[-1].split("/")[0]
            name = cases.get(hostport)
            if name is None:
                continue
            for p in entry.get("plugins", {}):
                n = norm(p)
                if n not in SKIP:
                    found[name].add(n)
    return found

ww, rs = load("ww"), load("rs")
both = only_ww = only_rs = 0
shared_only_ww = shared_only_rs = 0
same_cases = 0
for name in sorted(cases.values()):
    w, r = ww[name], rs[name]
    b, ow, orr = w & r, w - r, r - w
    both += len(b)
    only_ww += len(ow)
    only_rs += len(orr)
    # Differences on plugins both tools have.
    kw = {n for n in ow if n in rs_vocab}
    kr = {n for n in orr if n in ww_vocab}
    shared_only_ww += len(kw)
    shared_only_rs += len(kr)
    if not kw and not kr:
        same_cases += 1
    if verbose and (ow or orr):
        print(f"{name}:")
        if ow:
            print("  only WhatWeb:    " + ", ".join(sorted(ow)))
        if orr:
            print("  only whatweb-rs: " + ", ".join(sorted(orr)))

total_w = both + only_ww
shared = both + shared_only_ww + shared_only_rs
print(f"WhatWeb {ww_version} and whatweb-rs {rs_version} on {len(cases)} fixture cases (IP and Country left out)")
print(f"  technologies WhatWeb reported:          {total_w}")
print(f"  of those, also found by whatweb-rs:     {both} ({100 * both / max(total_w, 1):.0f}%)")
print(f"  technologies only whatweb-rs reported:  {only_rs}")
print(f"  on plugins both tools have: {both} found by both, {shared_only_ww} only by WhatWeb, "
      f"{shared_only_rs} only by whatweb-rs ({100 * both / max(shared, 1):.0f}% agreement)")
print(f"  cases with the same names on shared plugins: {same_cases} of {len(cases)}")
PY
