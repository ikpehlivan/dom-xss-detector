#!/usr/bin/env python3
# dom-xss-detector
#
# Looks for DOM XSS in JavaScript: data that comes from a source the attacker
# controls (the URL, referrer, window.name, postMessage, ...) reaching a sink
# that turns it into markup or code (innerHTML, document.write, eval, ...).
#
# It's not a full parser - there's no JS AST in the standard library - but it
# does more than match a line. It tracks which variables a source flowed into,
# so a source on line 10 and a sink on line 40 still connect, and it backs off
# when the value is run through a sanitizer on the way.

import argparse
import json
import os
import re
import sys

# attacker-influenced inputs
SOURCES = [
    r"location\s*\.\s*(?:href|search|hash|pathname)", r"\blocation\b(?!\s*\.\s*(?:reload|protocol))",
    r"document\s*\.\s*(?:URL|documentURI|baseURI|referrer|cookie)",
    r"\bwindow\s*\.\s*name\b", r"\bdocument\s*\.\s*location\b",
    r"\.(?:getItem)\s*\(", r"URLSearchParams", r"\.searchParams\b",
    r"\b(?:event|e|msg)\s*\.\s*data\b",  # postMessage handlers
]
SOURCE_RE = re.compile("|".join(SOURCES))

# calls/assignments that are dangerous with tainted input. Each entry grabs the
# "data" part of the construct so we can check whether it is tainted.
SINKS = [
    ("innerHTML", r"\.\s*(?:inner|outer)HTML\s*=\s*(?P<data>.+)"),
    ("insertAdjacentHTML", r"\.insertAdjacentHTML\s*\([^,]+,\s*(?P<data>.+?)\)\s*;?\s*$"),
    ("document.write", r"document\s*\.\s*write(?:ln)?\s*\(\s*(?P<data>.+?)\)\s*;?\s*$"),
    ("eval", r"\beval\s*\(\s*(?P<data>.+?)\)\s*;?\s*$"),
    ("Function", r"\bnew\s+Function\s*\(\s*(?P<data>.+?)\)"),
    ("setTimeout/Interval", r"\bset(?:Timeout|Interval)\s*\(\s*(?P<data>['\"].+?)[,)]"),
    ("location-assign", r"\blocation(?:\s*\.\s*href)?\s*=\s*(?P<data>.+)"),
    ("location.replace", r"\blocation\s*\.\s*(?:replace|assign)\s*\(\s*(?P<data>.+?)\)"),
    (".src", r"\.\s*src\s*=\s*(?P<data>.+)"),
    ("jQuery.html", r"\.\s*html\s*\(\s*(?P<data>.+?)\)"),
    ("jQuery($)", r"\$\s*\(\s*(?P<data>['\"]?\s*<.+?|[^)]*location[^)]*|[^)]*\.data[^)]*)\)"),
]
SINKS = [(name, re.compile(p)) for name, p in SINKS]

# if the data goes through one of these first, it is (usually) safe
SANITIZERS = re.compile(
    r"\b(?:DOMPurify\s*\.\s*sanitize|encodeURIComponent|encodeURI|escape|"
    r"textContent|innerText|JSON\s*\.\s*stringify|Number|parseInt|parseFloat)\b")

# assignment that is not ==, ===, <=, >=, !=
ASSIGN_RE = re.compile(r"(?:var|let|const)?\s*([A-Za-z_$][\w$]*)\s*(?<![=!<>])=(?!=)\s*(.+)")

Finding = ("severity", "file", "line", "sink", "detail", "code")


def new_finding(severity, file, line, sink, detail, code):
    return {"severity": severity, "file": file, "line": line,
            "sink": sink, "detail": detail, "code": code.strip()[:160]}


def build_taint(lines):
    """Return {varname: first_source_line}. Multi-pass so taint propagates
    through intermediate variables (a = location.hash; b = a; sink(b))."""
    tainted = {}
    for _ in range(6):  # iterate to a fixed point; depth is tiny in practice
        changed = False
        for i, raw in enumerate(lines, 1):
            line = strip_comment(raw)
            m = ASSIGN_RE.search(line)
            if not m:
                continue
            var, rhs = m.group(1), m.group(2)
            if var in tainted:
                continue
            if SANITIZERS.search(rhs):
                continue  # value was cleaned on the way in
            if SOURCE_RE.search(rhs) or mentions_tainted(rhs, tainted):
                tainted[var] = i
                changed = True
        if not changed:
            break
    return tainted


def mentions_tainted(expr, tainted):
    for var in tainted:
        if re.search(r"(?<![\w$])%s(?![\w$])" % re.escape(var), expr):
            return True
    return False


def strip_comment(line):
    # drop a trailing // comment (naive, ignores URLs in strings but fine here)
    in_str = None
    for i, ch in enumerate(line):
        if in_str:
            if ch == in_str and line[i - 1] != "\\":
                in_str = None
        elif ch in "'\"`":
            in_str = ch
        elif ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
            return line[:i]
    return line


def scan_source(path, display=None):
    display = display or path
    with open(path, encoding="utf-8", errors="ignore") as fh:
        lines = fh.readlines()
    tainted = build_taint(lines)
    findings = []
    for i, raw in enumerate(lines, 1):
        line = strip_comment(raw)
        for sink_name, rx in SINKS:
            m = rx.search(line)
            if not m:
                continue
            data = m.groupdict().get("data", "") or line
            if SANITIZERS.search(data):
                continue
            direct = bool(SOURCE_RE.search(data))
            via = [v for v in tainted
                   if re.search(r"(?<![\w$])%s(?![\w$])" % re.escape(v), data)]
            if direct:
                findings.append(new_finding(
                    "high", display, i, sink_name,
                    "a source reaches %s on this line" % sink_name, raw))
            elif via:
                src_line = min(tainted[v] for v in via)
                findings.append(new_finding(
                    "high", display, i, sink_name,
                    "tainted variable %r (from a source on line %d) reaches %s"
                    % (via[0], src_line, sink_name), raw))
    return findings


def walk(target):
    if os.path.isfile(target):
        yield target, target
        return
    for dirpath, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in
                   ("node_modules", ".git", "dist", "build", "bower_components")]
        for f in files:
            if f.endswith((".js", ".jsx", ".ts", ".tsx", ".html", ".htm")):
                full = os.path.join(dirpath, f)
                yield full, os.path.relpath(full, target)


def tint(sev, s):
    if not sys.stdout.isatty():
        return s
    return "\033[%sm%s\033[0m" % ({"high": "1;31", "medium": "1;33"}.get(sev, "0"), s)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Find DOM XSS (source -> sink) in JavaScript.")
    ap.add_argument("target", help="a .js file or a directory to walk")
    ap.add_argument("--json", action="store_true", help="JSON output")
    args = ap.parse_args(argv)

    if not os.path.exists(args.target):
        sys.exit("no such path: %s" % args.target)

    all_findings = []
    for full, display in walk(args.target):
        try:
            all_findings += scan_source(full, display)
        except OSError:
            continue

    if args.json:
        print(json.dumps(all_findings, indent=2))
        return 2 if all_findings else 0

    if not all_findings:
        print("no source-to-sink flows found")
        return 0
    cur = None
    for f in all_findings:
        if f["file"] != cur:
            print("\n%s" % f["file"])
            cur = f["file"]
        print("  %s line %d  %s" % (tint(f["severity"], "[%s]" % f["severity"]),
                                    f["line"], f["sink"]))
        print("      %s" % f["detail"])
        print("      %s" % f["code"])
    print("\n%d potential flow(s). Confirm reachability by hand." % len(all_findings))
    return 2


if __name__ == "__main__":
    sys.exit(main())
