# Secure Code Assessment Report

**Internship:** CodSoft Cybersecurity Internship — Task 3
**Submitted by:** Shubham
**Target application:** `vulnerable_app.py` (Python / Flask)

---

## 1. Introduction

For Task 3, I had to pick an application, go through its source code, find
security weaknesses, and write up what I found along with fixes. Since I
didn't have access to a real production codebase to test on, I built a
small Flask app myself and deliberately planted 8 common security bugs
in it. The idea was to have real, working code to actually hunt through
instead of just reading about these vulnerabilities in theory.

The task also allowed either a static analysis tool or a manual review.
I ended up doing both — I wrote my own small static scanner (instead of
using something like Bandit) and also went through the code by hand,
line by line. Doing it this way meant I could cross-check one method
against the other instead of just trusting a single source.

## 2. Application Overview

`vulnerable_app.py` is a small Flask + SQLite web app with a few routes
that mimic what a real app might have:

- `/login` and `/register` — basic username/password auth
- `/greet` — takes a name from the URL and displays a greeting
- `/download` — serves a file based on a filename passed in the URL
- `/load-session` — accepts a serialized object in the request body
- `/ping` — takes a hostname and pings it

None of this is meant to be a "real" product — it's built purely as a
target for this review, with each bug intentionally placed and commented
in the code as `VULN-1` through `VULN-8` so it's easy to trace back to
where it lives.

## 3. Tools Used

- **Python 3.12** and **Flask** — to build the target app
- **SQLite3** — storage for the login system
- **VS Code** — for writing and reading through the code
- **`scanner.py`** — a static analysis scanner I wrote myself using
  Python's built-in `re` module, instead of using an existing tool like
  Bandit. It has 8 regex signatures, one per vulnerability type, each
  mapped to a CWE ID
- **Manual code review** — going through the app top to bottom and
  tracing every place `request.form` / `request.args` / request body
  data enters the app

## 4. Methodology

1. **Read through the whole app first**, without any tool, just tracing
   where user input comes in (form fields, query params, request body)
   and following it to see where it ends up — a database query, a shell
   command, a file path, a template, etc. Anywhere input reaches one of
   these "sinks" without being checked or cleaned first is a red flag.
2. **Wrote `scanner.py`** based on the patterns I'd already spotted
   manually, so each rule targets a specific type of bug (SQL injection,
   XSS, weak hashing, and so on) and reports the severity, the CWE ID,
   and a suggested fix.
3. **Ran the scanner** against the app and compared its output to my
   manual notes — both approaches landed on the same 8 issues, which
   gave me more confidence that I hadn't missed something obvious or
   flagged something that wasn't really a problem.
4. **Fixed the code** and reran the scanner on the patched version to
   check the fixes actually worked (details in Section 9).

## 5. Vulnerabilities Found

| ID | Vulnerability | Severity | CWE | Where |
|----|----------------|----------|-----|-------|
| SEC-001 | SQL Injection | Critical | CWE-89 | `login()` |
| SEC-007 | OS Command Injection | Critical | CWE-78 | `ping()` |
| SEC-002 | Hardcoded credentials / secret key | High | CWE-798 | module scope |
| SEC-003 | Reflected XSS | High | CWE-79 | `greet()` |
| SEC-004 | Insecure Deserialization | High | CWE-502 | `load_session()` |
| SEC-005 | Path Traversal / LFI | High | CWE-22 | `download()` |
| SEC-006 | Weak password hashing (MD5) | Medium | CWE-327 | `login()`, `register()` |
| SEC-008 | Debug mode enabled | Medium | CWE-489 | app entry point |

**8 total: 2 Critical, 3 High, 3 Medium.**

## 6. Risk Assessment

Going deeper than just "this is bad," here's what could actually happen
if each of these got exploited:

- **SQL Injection (Critical)** — this is on the login route, which is
  the most exposed part of the app. A username like `' OR '1'='1' --`
  logs an attacker in as literally anyone without knowing a password.
  Worst case, they can also read out the whole `users` table.
- **OS Command Injection (Critical)** — this basically hands the
  attacker a shell on the server. `os.system()` runs whatever is in the
  string, so chaining a second command (`; rm -rf /` or similar) is
  trivial. This is the most dangerous bug in the app.
- **Insecure Deserialization (High)** — `pickle.loads()` on untrusted
  bytes can execute arbitrary Python code during deserialization, so
  this is functionally the same severity as the command injection —
  full remote code execution, just through a different door.
- **Reflected XSS (High)** — an attacker can't touch the server
  directly, but they can steal a victim's session cookie or redirect
  them to a phishing page just by getting them to click a crafted link.
- **Path Traversal (High)** — lets an attacker read any file the app's
  process has permission to, including config files, `.env` files, or
  system files like `/etc/passwd`.
- **Weak Hashing (Medium)** — not exploitable on its own, but if the
  database ever leaks (which happens more than people think), MD5
  hashes with no salt can be cracked extremely fast with normal
  hardware.
- **Hardcoded Credentials (Medium/High)** — mainly a risk if the code
  ever ends up somewhere public, like a GitHub repo pushed without
  checking. Once that happens, the secret key and password are exposed
  immediately and can't really be "taken back."
- **Debug Mode (Medium)** — on its own it just leaks stack traces, but
  Flask's debug mode ships with the Werkzeug interactive debugger,
  which lets anyone who can trigger an error run Python code on the
  server. That turns a "medium" bug into something much worse in
  combination with anything else.

## 7. Recommended Fixes

- **SQL Injection** → use parameterized queries (`?` placeholders),
  never build SQL with string concatenation or f-strings.
- **Command Injection** → use `subprocess.run()` with a list of
  arguments and `shell=False`, and validate input against an allow-list
  pattern before using it at all.
- **Insecure Deserialization** → use JSON instead of pickle for
  anything coming from outside the app.
- **XSS** → let Jinja2 handle escaping by passing values as template
  variables, never build HTML with string concatenation.
- **Path Traversal** → resolve the real path with `os.path.realpath()`
  and confirm it's still inside the intended base folder before
  opening it.
- **Weak Hashing** → use `werkzeug.security.generate_password_hash()`
  (PBKDF2 with a random salt) instead of raw MD5.
- **Hardcoded Secrets** → load from environment variables, and fail
  loudly at startup if they're missing instead of falling back to a
  default.
- **Debug Mode** → `debug=False` always outside of local development.

## 8. Before/After Code

**SQL Injection (SEC-001)**
```python
# Before
query = f"SELECT * FROM users WHERE username = '{username}' AND password_hash = '{pwd_hash}'"
cursor = conn.execute(query)

# After
cursor = conn.execute(
    "SELECT username, password_hash FROM users WHERE username = ?",
    (username,),
)
```

**OS Command Injection (SEC-007)**
```python
# Before
result = os.system("ping -c 1 " + host)

# After
if not HOSTNAME_RE.match(host):
    return "Invalid host", 400
result = subprocess.run(["ping", "-c", "1", host], shell=False, timeout=5)
```

**Reflected XSS (SEC-003)**
```python
# Before
template = "<h1>Hello, " + name + "!</h1>"
return render_template_string(template)

# After
return render_template_string("<h1>Hello, {{ name }}!</h1>", name=name)
```

**Insecure Deserialization (SEC-004)**
```python
# Before
session_obj = pickle.loads(data)

# After
session_obj = json.loads(request.get_data())
```

**Weak Hashing (SEC-006)**
```python
# Before
password_hash = hashlib.md5(password.encode()).hexdigest()

# After
password_hash = generate_password_hash(password)  # PBKDF2 + salt
```

**Path Traversal (SEC-005)**
```python
# Before
file_path = os.path.join("files", filename)
with open(file_path, "r") as f:
    content = f.read()

# After
requested_path = os.path.realpath(os.path.join(FILES_BASE_DIR, filename))
if not requested_path.startswith(FILES_BASE_DIR + os.sep):
    abort(403)
with open(requested_path, "r") as f:
    content = f.read()
```

**Hardcoded Secrets (SEC-002)**
```python
# Before
app.config["SECRET_KEY"] = "super_secret_key_123"

# After
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")
if not app.config["SECRET_KEY"]:
    raise RuntimeError("SECRET_KEY environment variable must be set")
```

**Debug Mode (SEC-008)**
```python
# Before
app.run(host="0.0.0.0", port=5000, debug=True)

# After
app.run(host="127.0.0.1", port=5000, debug=False)
```

## 9. Testing Results

I ran `scanner.py` against both the original file and the patched file
(`fixed_app.py`) to check the fixes actually held up, not just assume
they did.

**Before (`vulnerable_app.py`):** 8 findings — 2 Critical, 3 High, 3 Medium.

**After (`fixed_app.py`):** 1 finding — the scanner still flags the
`open()` call in the `/download` route, even though it's now safe.

This isn't a bug in the fix — it's a limitation of the scanner. Since it
only matches patterns line by line, it has no way of knowing that the
two lines above already validated the path with `os.path.realpath()`
and rejected anything outside the base folder. I confirmed manually
that the path traversal is actually closed (tried `../../../etc/passwd`
style inputs against the logic and they get blocked with a 403 before
`open()` is ever reached).

This was actually a useful thing to run into — it's a good example of
why a line-based scanner can't fully replace a human reading the code,
even though it's genuinely useful for catching the obvious stuff fast.

## 10. Conclusion

Out of 8 vulnerabilities across injection, deserialization,
cryptography, and configuration, all of them turned out to have pretty
standard, well-known fixes — parameterized queries, safe serialization,
proper password hashing, and not hardcoding secrets or leaving debug
mode on. None of the fixes needed anything exotic, which was honestly a
bit surprising — most of these bugs come from taking a shortcut (string
concatenation instead of a placeholder, `os.system` instead of
`subprocess`) rather than from the problem being genuinely hard to
avoid.

Building my own scanner instead of just running Bandit also helped —
having to write a regex for each vulnerability type forced me to
actually understand the pattern I was looking for, not just trust a
tool's output. And running into the false positive on the path
traversal fix was a good reminder that automated tools and manual
review catch different things, which is exactly why the task asked for
both.
