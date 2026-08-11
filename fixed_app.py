"""
fixed_app.py
-------------
CodSoft Internship - Task 3: Secure Code Assessment

This is the PATCHED version of vulnerable_app.py, written after finishing
the review, to check that the fixes actually hold up when re-scanned and
re-read manually. Each FIX comment matches the VULN-n label it corrects
in the original file.
"""

import json
import os
import re
import subprocess
import sqlite3

from flask import Flask, request, render_template_string, abort
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# FIX-2: secret key now comes from the environment, never from source.
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")
if not app.config["SECRET_KEY"]:
    raise RuntimeError("SECRET_KEY environment variable must be set before running this app")

DB_PATH = "app.db"
FILES_BASE_DIR = os.path.realpath("files")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, "
        "username TEXT, password_hash TEXT)"
    )
    return conn


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # FIX-1: parameterized query - the driver escapes the values,
        # so user input can never change the shape of the SQL statement.
        conn = get_db()
        cursor = conn.execute(
            "SELECT username, password_hash FROM users WHERE username = ?",
            (username,),
        )
        user = cursor.fetchone()
        conn.close()

        # FIX-6: verify against a salted PBKDF2 hash instead of MD5.
        if user and check_password_hash(user[1], password):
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

    # FIX-6: generate_password_hash() uses PBKDF2 with a random salt.
    password_hash = generate_password_hash(password)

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

    # FIX-3: pass name as a Jinja2 template VARIABLE, not string
    # concatenation, so autoescaping neutralizes any <script> payload.
    return render_template_string("<h1>Hello, {{ name }}!</h1>", name=name)


@app.route("/load-session", methods=["POST"])
def load_session():
    # FIX-4: JSON instead of pickle - it can only represent data, never
    # executable code, so there's nothing for an attacker to run.
    try:
        session_obj = json.loads(request.get_data())
    except (json.JSONDecodeError, UnicodeDecodeError):
        return {"error": "invalid JSON"}, 400
    return {"loaded": session_obj}


@app.route("/download")
def download():
    filename = request.args.get("file", "readme.txt")

    # FIX-5: resolve the real path and make sure it's still inside
    # FILES_BASE_DIR before opening it. "../" tricks resolve outside
    # the base dir and get rejected with 403.
    requested_path = os.path.realpath(os.path.join(FILES_BASE_DIR, filename))
    if not requested_path.startswith(FILES_BASE_DIR + os.sep):
        abort(403)

    with open(requested_path, "r") as f:
        content = f.read()
    return content


HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9.\-]{1,253}$")


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")

    # FIX-7: validate the input against a strict allow-list pattern,
    # then call subprocess with a list of arguments (shell=False) so
    # there is no shell to inject into.
    if not HOSTNAME_RE.match(host):
        return "Invalid host", 400

    result = subprocess.run(
        ["ping", "-c", "1", host], shell=False, capture_output=True, timeout=5
    )
    return f"Ping exit code: {result.returncode}"


if __name__ == "__main__":
    # FIX-8: debug mode off. Run behind gunicorn/uWSGI for real deployment.
    app.run(host="127.0.0.1", port=5000, debug=False)
