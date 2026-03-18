from flask import Flask, request, jsonify
import sqlite3
import os

app = Flask(__name__)

# VULN #1 — secret en dur (GitLeaks va le détecter)
SECRET_KEY = "Simonsecret1143+)"
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
DB_PATH = "users.db"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)"
    )
    conn.execute("INSERT OR IGNORE INTO users (id, name, email) VALUES (1, 'Alice', 'alice@example.com')")
    conn.execute("INSERT OR IGNORE INTO users (id, name, email) VALUES (2, 'Bob', 'bob@example.com')")
    conn.commit()
    conn.close()


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/users")
def list_users():
    conn = get_db()
    users = conn.execute("SELECT * FROM users").fetchall()
    conn.close()
    return jsonify([dict(u) for u in users])


# VULN #2 — injection SQL (Semgrep va le détecter)
@app.route("/user")
def get_user():
    name = request.args.get("name", "")
    conn = get_db()
    # Dangereux : concaténation directe dans la requête
    query = f"SELECT * FROM users WHERE name = '{name}'"
    result = conn.execute(query).fetchall()
    conn.close()
    return jsonify([dict(r) for r in result])


# VULN #3 — path traversal (Semgrep va le détecter)
@app.route("/file")
def read_file():
    filename = request.args.get("name", "")
    with open(os.path.join("/tmp", filename)) as f:
        return f.read()


if __name__ == "__main__":
    init_db()
    # VULN #4 — debug=True en production
    app.run(host="0.0.0.0", port=5000, debug=True)
