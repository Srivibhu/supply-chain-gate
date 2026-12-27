import json

import pytest

from scgate.deps.ecosystems import affected, scan, semver

RANGE = [{"type": "SEMVER", "events": [{"introduced": "2.0.0"}, {"fixed": "2.1.0"}]}]


@pytest.mark.parametrize("v,hit", [("1.9.9", False), ("2.0.0", True), ("v2.0.9", True), ("2.1.0-rc.1", True), ("2.1.0", False),
                                   ("2.10.0", False), ("junk", False)])
def test_ranges(v, hit):
    assert affected(v, RANGE) is hit


def test_semver_order():
    order = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"]
    assert sorted(reversed(order), key=semver) == order


FILES = {
    "package-lock.json": ("npm", json.dumps({"packages": {"": {"version": "9"}, "node_modules/a/node_modules/@x/lib": {"version": "2.0.1"}}}), "@x/lib"),
    "pnpm-lock.yaml": ("npm", "packages:\n\n  '@x/lib@2.0.1':\n    resolution: {}\n", "@x/lib"),
    "yarn.lock": ("npm", '"@x/lib@^2.0.0":\n  version "2.0.1"\n', "@x/lib"),
    "go.mod": ("Go", "module me\n\nrequire (\n\tgithub.com/x/lib v2.0.1 // indirect\n)\n", "github.com/x/lib"),
    "Cargo.lock": ("crates.io", '[[package]]\nname = "lib"\nversion = "2.0.1"\nsource = "registry"\n', "lib"),
}


@pytest.mark.parametrize("file", FILES)
def test_lock_files(tree, file):
    eco, text, name = FILES[file]
    rec = {"id": "GHSA-1", "summary": "s", "affected": [{"package": {"ecosystem": eco, "name": name}, "ranges": RANGE}]}
    got, stats = scan(tree({file: text}), lambda e, n: [rec] if (e, n) == (eco, name) else [])
    assert stats["packages"] == 1
    assert [(f.rule_id, f.reach.value, f.extra["fixed"]) for f in got] == [("GHSA-1", "unknown", ["2.1.0"])]


def test_broken_lock_file_is_reported(tree):
    assert scan(tree({"package-lock.json": "{"}), lambda e, n: [])[1]["unreadable"] == ["package-lock.json"]
