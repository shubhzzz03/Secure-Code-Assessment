#!/usr/bin/env python3
"""
scanner.py
----------
CodSoft Internship - Task 3: Secure Code Assessment

A lightweight, dependency-free static code scanner built from scratch
(no Bandit / third-party SAST libraries). It walks a Python source file
line by line and flags lines matching regex signatures for common
vulnerability classes (roughly mapped to OWASP Top 10 / CWE).

Usage:
    python3 scanner.py <path_to_python_file> [more_files ...]
    python3 scanner.py vulnerable_app.py --out report_findings.md
"""

import argparse
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Rule:
    id: str
    name: str
    severity: str          # Critical / High / Medium / Low
    cwe: str
    pattern: re.Pattern
    recommendation: str


@dataclass
class Finding:
    rule: Rule
    file: str
    line_no: int
    line_text: str


# ---------------------------------------------------------------------
# Signature database. Each rule is a compiled regex matched against
# every source line. Patterns are intentionally simple (line-based)
# rather than AST-based, which keeps the scanner dependency-free and
# transparent, at the cost of being pattern-matching rather than
# semantic (documented as a limitation in the report).
# ---------------------------------------------------------------------
RULES = [
    Rule(
        id="SEC-001",
        name="SQL Injection (unsanitized input built into query)",
        severity="Critical",
        cwe="CWE-89",
        pattern=re.compile(
            r"""(f["'][^"']*(SELECT|INSERT|UPDATE|DELETE)[^"']*\{[^}]+\})"""
            r"""|(["'][^"']*(SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*\+\s*\w+)""",
            re.IGNORECASE,
        ),
        recommendation="Use parameterized queries / prepared statements (e.g. cursor.execute(query, (param,))) instead of f-strings or concatenation.",
    ),
    Rule(
        id="SEC-002",
        name="Hardcoded secret / credential",
        severity="High",
        cwe="CWE-798",
        pattern=re.compile(r"""(SECRET_KEY|PASSWORD|API_KEY|TOKEN)\s*=\s*["'][^"']+["']""", re.IGNORECASE),
        recommendation="Load secrets from environment variables or a secrets manager (e.g. os.environ, HashiCorp Vault); never commit them to source.",
    ),
    Rule(
        id="SEC-003",
        name="Cross-Site Scripting (unsanitized input in HTML string)",
        severity="High",
        cwe="CWE-79",
        pattern=re.compile(r"""["'][^"']*<\w+[^"']*["']\s*\+\s*\w+"""),
        recommendation="Use render_template() with Jinja2 auto-escaping and named parameters instead of building HTML strings by hand.",
    ),
    Rule(
        id="SEC-004",
        name="Insecure deserialization",
        severity="Critical",
        cwe="CWE-502",
        pattern=re.compile(r"pickle\.loads?\s*\("),
        recommendation="Avoid pickle for untrusted data; use a safe format like JSON, or cryptographically sign/verify payloads before unpickling.",
    ),
    Rule(
        id="SEC-005",
        name="Path Traversal / Local File Inclusion",
        severity="High",
        cwe="CWE-22",
        pattern=re.compile(r"open\s*\(\s*(os\.path\.join\([^)]*\)|[\w\.]+)\s*,\s*[\"']r"),
        recommendation="Validate and normalize file paths, restrict to an allow-list, and use os.path.realpath() checks against a base directory.",
    ),
    Rule(
        id="SEC-006",
        name="Weak cryptographic hash (MD5/SHA1) for passwords",
        severity="Medium",
        cwe="CWE-327",
        pattern=re.compile(r"hashlib\.(md5|sha1)\s*\("),
        recommendation="Use a password-hashing algorithm such as bcrypt, scrypt, or PBKDF2 with a per-user salt, not general-purpose hashes.",
    ),
    Rule(
        id="SEC-007",
        name="OS Command Injection",
        severity="Critical",
        cwe="CWE-78",
        pattern=re.compile(r"(os\.system|subprocess\.(call|run|Popen))\s*\([^)]*\+"),
        recommendation="Avoid shell=True / string concatenation; use subprocess with an argument list and no shell interpolation, or an allow-list of values.",
    ),
    Rule(
        id="SEC-008",
        name="Flask debug mode enabled",
        severity="Medium",
        cwe="CWE-489",
        pattern=re.compile(r"debug\s*=\s*True"),
        recommendation="Disable debug mode in production (debug=False) and use a proper WSGI server (gunicorn/uWSGI) behind a reverse proxy.",
    ),
]


def scan_file(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError as e:
        print(f"[!] Could not read {path}: {e}", file=sys.stderr)
        return findings

    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        for rule in RULES:
            if rule.pattern.search(line):
                findings.append(Finding(rule=rule, file=str(path), line_no=line_no, line_text=stripped))
    return findings


def print_report(findings: list[Finding]) -> None:
    if not findings:
        print("No issues found by the signature set below.")
        return

    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    findings.sort(key=lambda f: (order.get(f.rule.severity, 9), f.file, f.line_no))

    print(f"\n{'='*70}\nSTATIC CODE SCAN RESULTS - {len(findings)} finding(s)\n{'='*70}")
    for f in findings:
        print(f"\n[{f.rule.severity}] {f.rule.id} - {f.rule.name} ({f.rule.cwe})")
        print(f"  File: {f.file}:{f.line_no}")
        print(f"  Code: {f.line_text}")
        print(f"  Fix:  {f.rule.recommendation}")
    print(f"\n{'='*70}")
    counts = {}
    for f in findings:
        counts[f.rule.severity] = counts.get(f.rule.severity, 0) + 1
    summary = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items(), key=lambda kv: order.get(kv[0], 9)))
    print(f"Summary -> {summary}")


def write_markdown(findings: list[Finding], out_path: Path) -> None:
    lines = ["# Static Scan Findings\n"]
    if not findings:
        lines.append("No issues found.\n")
    else:
        for f in findings:
            lines.append(f"## {f.rule.id} - {f.rule.name}")
            lines.append(f"- **Severity:** {f.rule.severity}")
            lines.append(f"- **CWE:** {f.rule.cwe}")
            lines.append(f"- **Location:** `{f.file}:{f.line_no}`")
            lines.append(f"- **Code:** `{f.line_text}`")
            lines.append(f"- **Recommendation:** {f.rule.recommendation}\n")
    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"[+] Markdown findings written to {out_path}")


def main():
    parser = argparse.ArgumentParser(description="Custom regex-based static security scanner")
    parser.add_argument("files", nargs="+", help="Python source file(s) to scan")
    parser.add_argument("--out", help="Optional path to also write findings as Markdown")
    args = parser.parse_args()

    all_findings: list[Finding] = []
    for file_arg in args.files:
        path = Path(file_arg)
        if not path.exists():
            print(f"[!] File not found: {path}", file=sys.stderr)
            continue
        all_findings.extend(scan_file(path))

    print_report(all_findings)

    if args.out:
        write_markdown(all_findings, Path(args.out))


if __name__ == "__main__":
    main()
