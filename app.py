from flask import Flask, request, jsonify

import sqlite3

from werkzeug.security import generate_password_hash, check_password_hash

import jwt

import datetime

from functools import wraps

app = Flask(__name__)

app.config['SECRET_KEY'] = 'your_secret_key'  # Change to something strong


# ---------------- JWT decorator ----------------

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):

        token = request.headers.get('x-access-token')

        if not token:
            return jsonify({"error": "Token is missing!"}), 401

        try:

            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])

            current_user_id = data['user_id']

        except:

            return jsonify({"error": "Invalid token!"}), 401

        return f(current_user_id, *args, **kwargs)

    return decorated


# ---------------- DB connection ----------------

def get_db():
    conn = sqlite3.connect("database.db")

    conn.row_factory = sqlite3.Row

    return conn


# ---------------- Init DB ----------------

@app.route("/init")
def init_db():
    conn = get_db()

    conn.execute("""

        CREATE TABLE IF NOT EXISTS users (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            username TEXT UNIQUE,

            password TEXT

        )

    """)

    conn.commit()

    conn.close()

    return jsonify({"message": "Database initialized"}), 200


# ---------------- Register ----------------

@app.route("/register", methods=["POST"])
def register():
    data = request.get_json()

    if not data or "username" not in data or "password" not in data:
        return jsonify({"error": "Invalid input"}), 400

    hashed_password = generate_password_hash(data["password"])

    conn = get_db()

    try:

        conn.execute(

            "INSERT INTO users (username, password) VALUES (?, ?)",

            (data["username"], hashed_password)

        )

        conn.commit()

    except sqlite3.IntegrityError:

        conn.close()

        return jsonify({"error": "Username already exists"}), 409

    conn.close()

    return jsonify({"message": "User created successfully"}), 201


# ---------------- Login ----------------

@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()

    conn = get_db()

    user = conn.execute(

        "SELECT * FROM users WHERE username=?",

        (data["username"],)

    ).fetchone()

    conn.close()

    if user and check_password_hash(user["password"], data["password"]):
        token = jwt.encode({

            'user_id': user['id'],

            'exp': datetime.datetime.utcnow() + datetime.timedelta(minutes=30)

        }, app.config['SECRET_KEY'], algorithm="HS256")

        return jsonify({"token": token}), 200

    return jsonify({"error": "Invalid username or password"}), 401


# ---------------- View users ----------------

@app.route("/users", methods=["GET"])
@token_required
def users(current_user_id):
    conn = get_db()

    rows = conn.execute("SELECT id, username FROM users").fetchall()

    conn.close()

    return jsonify([dict(row) for row in rows]), 200


# ---------------- Update user ----------------

@app.route("/user/<int:id>", methods=["PUT"])
@token_required
def update_user(current_user_id, id):
    data = request.get_json()

    if not data:
        return jsonify({"error": "Invalid input"}), 400

    conn = get_db()

    user = conn.execute("SELECT * FROM users WHERE id=?", (id,)).fetchone()

    if not user:
        conn.close()

        return jsonify({"error": "User not found"}), 404

    new_username = data.get("username", user["username"])

    new_password = user["password"]

    if "password" in data:
        new_password = generate_password_hash(data["password"])

    try:

        conn.execute(

            "UPDATE users SET username=?, password=? WHERE id=?",

            (new_username, new_password, id)

        )

        conn.commit()

    except sqlite3.IntegrityError:

        conn.close()

        return jsonify({"error": "Username already exists"}), 409

    conn.close()

    return jsonify({"message": "User updated successfully"}), 200


# ---------------- Delete user ----------------

@app.route("/user/<int:id>", methods=["DELETE"])
@token_required
def delete_user(current_user_id, id):
    conn = get_db()

    user = conn.execute("SELECT * FROM users WHERE id=?", (id,)).fetchone()

    if not user:
        conn.close()

        return jsonify({"error": "User not found"}), 404

    conn.execute("DELETE FROM users WHERE id=?", (id,))

    conn.commit()

    conn.close()

    return jsonify({"message": "User deleted successfully"}), 200


if __name__ == "__main__":
    app.run(debug=True)
