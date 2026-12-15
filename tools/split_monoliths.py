#!/usr/bin/env python3
"""Regenerate the MON-1/MON-2 split of the oversized source files.

Move-only: every item this script touches is cut from its file and written,
byte for byte, into a child module file. The only edits to moved text are the
ones a move forces, and each is listed here:

* a relative path in include_str!/include_bytes! gains one "../", because the
  moved file is one directory deeper than the file it came from;
* a private method moved into a child module becomes pub(super), which is
  exactly the visibility it had before (private items of a module are visible
  to that module and its descendants; pub(super) on an item in a child module
  grants the same).

The parent file keeps a mod declaration where each moved block was.

Usage (from the crate root):
    python3 tools/split_monoliths.py           # apply the plan below
    python3 tools/split_monoliths.py --dry-run # report what would move

It is idempotent: a block that has already moved is skipped. The plan is the
whole configuration; to redo the split after other branches land, run it on
the updated tree (see the PR that introduced it for the merge-order note).
"""
import argparse
import os
import re
import sys

# file -> (directory for the moved modules, path attribute needed?, test modules to move)
PLAN = {
    "src/interp.rs": {"dir": "src/interp", "path_attr": False, "test_mods": ["tests"]},
    "src/codegen.rs": {"dir": "src/codegen", "path_attr": False,
                       "test_mods": ["deterministic_linker_flag_tests", "tests"]},
    "src/typeck.rs": {"dir": "src/typeck", "path_attr": False, "test_mods": ["tests"]},
    # main.rs is a crate root: a plain mod foo; would look for src/foo.rs, so
    # the moved files live under src/main_tests/ and carry a #[path].
    "src/main.rs": {"dir": "src/main_tests", "path_attr": True,
                    "test_mods": ["crypto_surface_tests", "doctor_conformance_tests",
                                  "capabilities_report_tests", "pia_tests",
                                  "opsec_integration_tests", "test_framework_tests",
                                  "test_coverage_tests", "cli_target_tests",
                                  "phase66_enterprise_cli_tests"]},
}

HEADER = "// Moved verbatim from {src} by tools/split_monoliths.py (MON-1/MON-2).\n"


def skip_non_code(s, i):
    """If s[i] starts a comment, string or char literal, return the index just
    past it; otherwise return None."""
    n = len(s)
    c = s[i]
    if s.startswith("//", i):
        j = s.find("\n", i)
        return n if j < 0 else j
    if s.startswith("/*", i):
        depth, j = 1, i + 2
        while j < n and depth:
            if s.startswith("/*", j):
                depth += 1
                j += 2
            elif s.startswith("*/", j):
                depth -= 1
                j += 2
            else:
                j += 1
        return j
    prev_ident = i > 0 and (s[i - 1].isalnum() or s[i - 1] == "_")
    # raw strings: r"..", r#".."#, br".."
    m = None
    if not prev_ident:
        m = re.match(r'b?r(#*)"', s[i:i + 300])
    if m:
        hashes = m.group(1)
        end = s.find('"' + hashes, i + m.end())
        return n if end < 0 else end + 1 + len(hashes)
    if c == '"' or (c == "b" and not prev_ident and s.startswith('b"', i)):
        j = i + (2 if c == "b" else 1)
        while j < n:
            if s[j] == "\\":
                j += 2
                continue
            if s[j] == '"':
                return j + 1
            j += 1
        return n
    if c == "'" or (c == "b" and not prev_ident and s.startswith("b'", i)):
        k = i + (1 if c == "'" else 2)
        if k < n and s[k] == "\\":
            end = s.find("'", k + 2)
            return n if end < 0 else end + 1
        if k + 1 < n and s[k + 1] == "'":
            return k + 2
        return None if c == "'" else None  # a lifetime / label
    return None


def match_brace(s, open_idx):
    assert s[open_idx] == "{"
    depth, i, n = 0, open_idx, len(s)
    while i < n:
        j = skip_non_code(s, i)
        if j is not None:
            i = j
            continue
        if s[i] == "{":
            depth += 1
        elif s[i] == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise SystemExit("unbalanced braces from offset %d" % open_idx)


def fix_include_paths(text):
    def rep(m):
        p = m.group(2)
        if p.startswith("/"):
            return m.group(0)
        return m.group(1) + "../" + p + '"'
    return re.sub(r'(include_(?:str|bytes)!\(\s*")([^"]+)"', rep, text)


def move_test_mod(root, rel, cfg, name, dry):
    path = os.path.join(root, rel)
    s = open(path).read()
    pat = re.compile(r"^#\[cfg\(test\)\]\n((?:#\[[^\n]*\]\n)*)mod " + re.escape(name) + r" \{", re.M)
    m = pat.search(s)
    if not m:
        if re.search(r"^mod " + re.escape(name) + r";", s, re.M):
            print("  %s::%s already moved" % (rel, name))
            return 0
        raise SystemExit("%s: test module %s not found" % (rel, name))
    open_idx = m.end() - 1
    close = match_brace(s, open_idx)
    body = s[open_idx + 1:close]
    if body.startswith("\n"):
        body = body[1:]
    dest_rel = os.path.join(cfg["dir"], name + ".rs")
    attrs = m.group(1)
    decl = "#[cfg(test)]\n" + attrs
    if cfg["path_attr"]:
        decl += '#[path = "%s"]\n' % os.path.relpath(dest_rel, os.path.dirname(rel))
    decl += "mod %s;" % name
    lines = body.count("\n")
    print("  %s::%s -> %s (%d lines)" % (rel, name, dest_rel, lines))
    if dry:
        return lines
    out = HEADER.format(src=rel) + "\n" + fix_include_paths(body)
    os.makedirs(os.path.join(root, cfg["dir"]), exist_ok=True)
    dest = os.path.join(root, dest_rel)
    if os.path.exists(dest):
        raise SystemExit("refusing to overwrite " + dest_rel)
    open(dest, "w").write(out)
    s = s[:m.start()] + decl + s[close + 1:]
    open(path, "w").write(s)
    return lines


MANIFEST = "tools/split_monoliths.moved"


def write_manifest(root):
    """List every file that holds a moved test module.

    Source-path gates (tests/egress_gate_coverage.rs, tests/egress_census.rs)
    cut a file at its first #[cfg(test)]. A moved test module no longer has that
    marker inside its own file, so the gates read this list and skip those
    files, which is what they did when the text sat after the marker in the
    parent.
    """
    lines = ["# Generated by tools/split_monoliths.py: files holding test modules",
             "# moved out of their parent. Each is declared #[cfg(test)] in the parent."]
    for rel, cfg in PLAN.items():
        for name in cfg["test_mods"]:
            lines.append(os.path.join(cfg["dir"], name + ".rs"))
    open(os.path.join(root, MANIFEST), "w").write("\n".join(lines) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    total = 0
    for rel, cfg in PLAN.items():
        before = open(os.path.join(a.root, rel)).read().count("\n")
        for name in cfg["test_mods"]:
            total += move_test_mod(a.root, rel, cfg, name, a.dry_run)
        after = open(os.path.join(a.root, rel)).read().count("\n")
        print("%s: %d -> %d lines" % (rel, before, after))
    print("moved %d lines" % total)
    if not a.dry_run:
        write_manifest(a.root)


if __name__ == "__main__":
    sys.exit(main())
