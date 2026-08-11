# Secure Code Assessment — CodSoft Cybersecurity Internship (Task 3)

A hands-on secure code review exercise: a deliberately vulnerable Flask
app, a custom static-analysis scanner built from scratch (no Bandit),
and a formal report tying findings back to fixes.

> ⚠️ **`vulnerable_app.py` is intentionally insecure.** It exists purely
> as a training target for this assessment. Do not deploy it, and don't
> reuse these patterns in real projects.

## What's in here

| File | Purpose |
|---|---|
| `vulnerable_app.py` | Flask app with 8 intentional, labeled vulnerabilities |
| `scanner.py` | Custom regex-based static analyzer (8 rules, CWE-mapped) |
| `SECURITY_REPORT.md` | Full write-up: findings, severity, impact, fixes |
| `findings.md` | Raw scanner output in Markdown |
| `requirements.txt` | Dependencies to run the app locally (Flask only) |

## Vulnerabilities covered

1. SQL Injection (CWE-89)
2. Hardcoded credentials / secret key (CWE-798)
3. Reflected XSS (CWE-79)
4. Insecure deserialization via `pickle` (CWE-502)
5. Path traversal / local file inclusion (CWE-22)
6. Weak password hashing — MD5 (CWE-327)
7. OS command injection (CWE-78)
8. Debug mode enabled (CWE-489)

Full detail, impact, and remediation for each is in
[`SECURITY_REPORT.md`](./SECURITY_REPORT.md).

## Running the scanner

```bash
pip install -r requirements.txt   # only needed to run the Flask app itself
python3 scanner.py vulnerable_app.py
```

Optionally write the findings to Markdown:

```bash
python3 scanner.py vulnerable_app.py --out findings.md
```

Sample output:

```
[Critical] SEC-001 - SQL Injection (unsanitized input built into query) (CWE-89)
  File: vulnerable_app.py:56
  Code: query = f"SELECT * FROM users WHERE username = '{username}' ..."
  Fix:  Use parameterized queries / prepared statements instead of f-strings or concatenation.
```

## Why a custom scanner instead of Bandit?

The task asked to "use static code analysis tools **or** perform a
manual security review." This project does both: `scanner.py` was
written from scratch (regex signatures mapped to CWE IDs) as the static
analysis component, cross-checked against a manual line-by-line review
documented in the report — so the two methods validate each other
rather than relying on a single technique.

## Disclaimer

Built for educational purposes as part of a cybersecurity internship
(ethical hacking / secure coding track). Not intended for production
use, distribution as a real application, or any unauthorized testing.
