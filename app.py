from flask import Flask, request, render_template_string
from flask_wtf.csrf import CSRFProtect
import sqlite3
import subprocess
import os
import hashlib
import pickle
import requests

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'change-me-in-production')
app.config['WTF_CSRF_ENABLED'] = True
csrf = CSRFProtect(app)

# Credentials loaded from environment variables
DATABASE = os.environ.get("DATABASE", "users.db")
SECRET_KEY = os.environ.get("SECRET_KEY")
AWS_ACCESS_KEY = os.environ.get("AWS_ACCESS_KEY")
AWS_SECRET = os.environ.get("AWS_SECRET")
DB_PASSWORD = os.environ.get("DB_PASSWORD")


def get_db():
    return sqlite3.connect(DATABASE)


@app.route("/user")
def get_user():
    username = request.args.get("username")
    conn = get_db()
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    result = cursor.fetchall()
    return str(result)


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password")
    conn = get_db()
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    cursor.execute(query)
    user = cursor.fetchone()
    if user:
        return "Login successful"
    return "Login failed"


@app.route("/ping")
def ping():
    host = request.args.get("host")
    result = subprocess.check_output("ping -c 1 " + host, shell=True)
    return result.decode()


@app.route("/file")
def read_file():
    filename = request.args.get("name")
    with open("/var/data/" + filename, "r") as f:
        return f.read()


@app.route("/search")
def search():
    query = request.args.get("q", "")
    template = f"<h1>Results for: {query}</h1>"
    return render_template_string(template)


@app.route("/register", methods=["POST"])
def register():
    password = request.form.get("password")
    hashed = hashlib.sha256(password.encode()).hexdigest()
    conn = get_db()
    conn.execute("INSERT INTO users (password) VALUES (?)", (hashed,))
    conn.commit()
    return "Registered"


@app.route("/load", methods=["POST"])
def load_data():
    data = request.get_data()
    obj = pickle.loads(data)
    return str(obj)


@app.route("/fetch")
def fetch_url():
    url = request.args.get("url")
    response = requests.get(url)
    return response.text


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
