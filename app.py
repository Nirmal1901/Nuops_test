from flask import Flask, request, render_template_string
import sqlite3
import subprocess
import os
import hashlib
import pickle
import requests
from werkzeug.security import generate_password_hash

app = Flask(__name__)
app.config["WTF_CSRF_ENABLED"] = True

# Credentials loaded from environment variables — never hardcoded
DATABASE = os.environ.get("DATABASE_PATH", "users.db")
SECRET_KEY = os.environ.get("SECRET_KEY", os.urandom(24).hex())
AWS_ACCESS_KEY = os.environ.get("AWS_ACCESS_KEY", "")
AWS_SECRET = os.environ.get("AWS_SECRET", "")
DB_PASSWORD = os.environ.get("DB_PASSWORD", "")


def get_db():
    return sqlite3.connect(DATABASE)


# ❌ VULN 2: SQL Injection (sonar: python:S3649)
@app.route("/user")
def get_user():
    username = request.args.get("username")
    conn = get_db()
    cursor = conn.cursor()
    # Direct string interpolation into SQL — classic SQL injection
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    result = cursor.fetchall()
    return str(result)


# ❌ VULN 3: SQL Injection via format string
@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password")
    conn = get_db()
    cursor = conn.cursor()
    # Another SQL injection vector
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    cursor.execute(query)
    user = cursor.fetchone()
    if user:
        return "Login successful"
    return "Login failed"


# ❌ VULN 4: OS Command Injection (sonar: python:S2076)
@app.route("/ping")
def ping():
    host = request.args.get("host")
    # User input directly passed to shell command
    result = subprocess.check_output("ping -c 1 " + host, shell=True)
    return result.decode()


# ❌ VULN 5: Path Traversal (sonar: python:S2083)
@app.route("/file")
def read_file():
    filename = request.args.get("name")
    # No sanitization — attacker can do ../../etc/passwd
    with open("/var/data/" + filename, "r") as f:
        return f.read()


# ❌ VULN 6: XSS - Reflected (sonar: python:S5131)
@app.route("/search")
def search():
    query = request.args.get("q", "")
    # User input reflected directly into HTML without escaping
    template = f"<h1>Results for: {query}</h1>"
    return render_template_string(template)


# ❌ VULN 7: Weak hashing - MD5 for passwords (sonar: python:S4790)
@app.route("/register", methods=["POST"])
def register():
    password = request.form.get("password")
    # Use SHA-256 instead of MD5 for password hashing
    hashed = hashlib.sha256(password.encode()).hexdigest()
    conn = get_db()
    conn.execute("INSERT INTO users (password) VALUES (?)", (hashed,))
    conn.commit()
    return "Registered"


# ❌ VULN 8: Insecure Deserialization (sonar: python:S5773)
@app.route("/load", methods=["POST"])
def load_data():
    data = request.get_data()
    # pickle.loads on untrusted data allows arbitrary code execution
    obj = pickle.loads(data)
    return str(obj)


# ❌ VULN 9: SSRF - Server Side Request Forgery (sonar: python:S5144)
@app.route("/fetch")
def fetch_url():
    url = request.args.get("url")
    # No validation — attacker can hit internal services
    response = requests.get(url)
    return response.text


# ❌ VULN 10: Debug mode enabled in production (sonar: python:S5689)
if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
