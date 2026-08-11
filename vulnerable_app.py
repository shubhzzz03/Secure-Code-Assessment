"""
vulnerable_app.py
------------------
CodSoft Internship - Task 3: Secure Code Assessment

*** WARNING: THIS APPLICATION IS INTENTIONALLY INSECURE ***
It was built as a training target for a static-analysis / manual code
review exercise. DO NOT deploy this code, and never reuse these patterns
in a real project. Each vulnerability is labelled inline as VULN-1..VULN-8
and cross-referenced in SECURITY_REPORT.md.
"""

import sqlite3
import hashlib
import os
import pickle
from flask import Flask, request, render_template_string

app = Flask(__name__)

# VULN-2: Hardcoded secret key & credentials committed to source code.
# A leaked/guessable SECRET_KEY lets an attacker forge session cookies.
app.config["SECRET_KEY"] = "super_secret_key_123"
ADMIN_USER = "admin"
ADMIN_PASSWORD = "Admin@123"  # hardcoded credential

DB_PATH = "app.db"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, "
        "username TEXT, password_hash TEXT)"
    )
    return conn


# VULN-8: Debug mode + binding to all interfaces is set at the bottom of
# this file. Flask's debug mode exposes the Werkzeug interactive
# debugger, which allows remote code execution if reachable.


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # VULN-1: SQL Injection - user input interpolated directly into
        # the query string (via an f-string) instead of using
        # parameterized queries, so a username like ' OR '1'='1 bypasses
        # the WHERE clause entirely.
        conn = get_db()
        pwd_hash = hashlib.md5(password.encode()).hexdigest()  # VULN-6 (weak hash, see below)
        query = f"SELECT * FROM users WHERE username = '{username}' AND password_hash = '{pwd_hash}'"
        cursor = conn.execute(query)
        user = cursor.fetchone()
        conn.close()

        if user:
            return f"Welcome back, {username}!"
        return "Invalid credentials", 401

    return """
        <form method="post">
            Username: <input name="username"><br>
            Password: <input name="password" type="password"><br>
            <input type="submit">
        </form>
    """


@app.route("/register", methods=["POST"])
def register():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # VULN-6: Weak cryptographic hash (MD5) used for password storage.
    # MD5 is fast and broken; it should never be used for passwords.
    password_hash = hashlib.md5(password.encode()).hexdigest()

    conn = get_db()
    conn.execute(
        "INSERT INTO users (username, password_hash) VALUES (?, ?)",
        (username, password_hash),
    )
    conn.commit()
    conn.close()
    return "Registered", 201


@app.route("/greet")
def greet():
    name = request.args.get("name", "guest")

    # VULN-3: Reflected Cross-Site Scripting (XSS). User-controlled
    # input is rendered directly into an HTML template without escaping,
    # via render_template_string, so <script> payloads execute in-browser.
    template = "<h1>Hello, " + name + "!</h1>"
    return render_template_string(template)


@app.route("/load-session", methods=["POST"])
def load_session():
    # VULN-4: Insecure deserialization. Untrusted bytes from the request
    # body are passed straight into pickle.loads(), which can execute
    # arbitrary code during unpickling.
    data = request.get_data()
    session_obj = pickle.loads(data)
    return {"loaded": str(session_obj)}


@app.route("/download")
def download():
    filename = request.args.get("file", "readme.txt")

    # VULN-5: Path Traversal / Local File Inclusion. The filename comes
    # straight from the query string with no sanitization, so a value
    # like "../../../../etc/passwd" escapes the intended directory.
    file_path = os.path.join("files", filename)
    with open(file_path, "r") as f:
        content = f.read()
    return content


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")

    # VULN-7: OS Command Injection. User input is concatenated into a
    # shell command executed via os.system(), allowing command chaining
    # (e.g. "127.0.0.1; rm -rf /") to run arbitrary shell commands.
    result = os.system("ping -c 1 " + host)
    return f"Ping exit code: {result}"


if __name__ == "__main__":
    # VULN-8: Debug mode enabled + bound to 0.0.0.0 in what looks like a
    # "production" entry point. This exposes the Werkzeug debugger
    # (remote code execution) to anyone who can reach the host.
    app.run(host="0.0.0.0", port=5000, debug=True)
