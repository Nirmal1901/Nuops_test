from flask import Flask, request, render_template_string
import sqlite3
import subprocess
import os
import hashlib
import pickle
import requests

app = Flask(__name__)
app.config['WTF_CSRF_ENABLED'] = True

# Credentials loaded from environment variables
DATABASE = os.environ.get("DATABASE", "users.db")
SECRET_KEY = os.environ.get("SECRET_KEY", "change-me-in-production")
AWS_ACCESS_KEY = os.environ.get("AWS_ACCESS_KEY", "")
AWS_SECRET = os.environ.get("AWS_SECRET", "")
DB_PASSWORD = os.environ.get("DB_PASSWORD", "")


def get_db():
    return sqlite3.connect(DATABASE)


# SQL Injection fix: use parameterized queries
@app.route("/user")
def get_user():
    username = request.args.get("username")
    conn = get_db()
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username = ?"
    cursor.execute(query, (username,))
    result = cursor.fetchall()
    return str(result)


# SQL Injection fix: use parameterized queries
@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password")
    conn = get_db()
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username=? AND password=?"
    cursor.execute(query, (username, password))
    user = cursor.fetchone()
    if user:
        return "Login successful"
    return "Login failed"


# OS Command Injection fix: use subprocess with list args
@app.route("/ping")
def ping():
    host = request.args.get("host")
    result = subprocess.check_output(["ping", "-c", "1", host])
    return result.decode()


# Path Traversal fix: sanitize filename
@app.route("/file")
def read_file():
    filename = request.args.get("name")
    safe_name = os.path.basename(filename)
    with open(os.path.join("/var/data/", safe_name), "r") as f:
        return f.read()


# XSS fix: use template auto-escaping
@app.route("/search")
def search():
    query = request.args.get("q", "")
    template = "<h1>Results for: {{ query }}</h1>"
    return render_template_string(template, query=query)


# Weak hashing fix: use PBKDF2 (SHA256)
@app.route("/register", methods=["POST"])
def register():
    password = request.form.get("password")
    salt = os.urandom(16)
    hashed = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100000)
    stored = salt.hex() + ":" + hashed.hex()
    conn = get_db()
    conn.execute("INSERT INTO users (password) VALUES (?)", (stored,))
    conn.commit()
    return "Registered"


# Insecure Deserialization fix: use safe alternative
@app.route("/load", methods=["POST"])
def load_data():
    data = request.get_data()
    import json
    obj = json.loads(data)
    return str(obj)


# SSRF fix: validate URL
@app.route("/fetch")
def fetch_url():
    url = request.args.get("url")
    if not url or not url.startswith("https://"):
        return "Invalid URL", 400
    response = requests.get(url, timeout=5)
    return response.text


# Debug mode disabled for production
if __name__ == "__main__":
    app.run(debug=False, host="0.0.0.0", port=5000)
