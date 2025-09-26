from flask import Flask, request, jsonify
import psycopg2
import jwt
import datetime
import sys

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your_secret_key_here'

DB_CONFIG = {
    "dbname": "databasemain",
    "user": "postgres",
    "password": "1234",
    "host": "localhost",
    "port": "5432"
}

def get_db_connection():
    return psycopg2.connect(**DB_CONFIG)


# --------- ---------------
# SIGNUP
# ------------------------
@app.route('/signup', methods=['POST'])
def signup_post():
    data = request.get_json() or {}
    username = data.get("username")
    email = data.get("email")
    password = data.get("password")

    if not username or not email or not password:
        return jsonify({"error": "username, email, and password required"}), 400

    try:
        conn = get_db_connection()
        cur = conn.cursor()

        cur.execute("SELECT * FROM users WHERE username=%s OR email=%s", (username, email))
        if cur.fetchone():
            return jsonify({"error": "User already exists!"}), 400

        cur.execute(
            "INSERT INTO users (username, email, password) VALUES (%s, %s, %s)",
            (username, email, password)
        )
        conn.commit()

        cur.close()
        conn.close()

        return jsonify({"message": f"User {username} registered successfully!"}), 201

    except Exception as e:
        print(">>> DB Error:", e, file=sys.stderr)
        return jsonify({"error": str(e)}), 500


# ------------------------
# LOGIN
# ------------------------
@app.route('/login', methods=['POST'])
def login_post():
    data = request.get_json() or {}
    username = data.get("username")
    password = data.get("password")

    if not username or not password:
        return jsonify({"error": "username and password required"}), 400

    try:
        conn = get_db_connection()
        cur = conn.cursor()

        cur.execute("SELECT * FROM users WHERE username=%s AND password=%s", (username, password))
        user = cur.fetchone()
        cur.close()
        conn.close()

        if not user:
            return jsonify({"error": "Invalid username or password!"}), 401

        # Generate JWT
        payload = {
            "username": username,
            "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=30)
        }
        token = jwt.encode(payload, app.config['SECRET_KEY'], algorithm="HS256")
        if isinstance(token, bytes):
            token = token.decode('utf-8')

        return jsonify({"message": "Login successful!", "token": token})

    except Exception as e:
        print(">>> DB Error:", e, file=sys.stderr)
        return jsonify({"error": str(e)}), 500


# ------------------------
# PROFILE (Protected Route)
# ------------------------
@app.route('/profile', methods=['GET'])
def profile():
    auth = request.headers.get("Authorization")
    if not auth:
        return jsonify({"error": "Token is missing!"}), 401
    if auth.startswith("Bearer "):
        token = auth.split(" ", 1)[1]
    else:
        token = auth

    try:
        decoded = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
        username = decoded.get("username")

        return jsonify({"message": f"Hello {username}, this is your profile!", "decoded": decoded})

    except jwt.ExpiredSignatureError:
        return jsonify({"error": "Token has expired!"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"error": "Invalid token!"}), 401


# ------------------------
# FORGOT PASSWORD (generate reset token)
# ------------------------
@app.route('/forgot-password', methods=['POST'])
def forgot_password():
    data = request.get_json() or {}
    email = data.get("email")

    if not email:
        return jsonify({"error": "Email is required"}), 400

    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT username FROM users WHERE email=%s", (email,))
        row = cur.fetchone()
        cur.close()
        conn.close()

        if not row:
            return jsonify({"error": "Email not found!"}), 404

        username = row[0]
        payload = {
            "username": username,
            "email": email,
            "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=15)
        }
        reset_token = jwt.encode(payload, app.config['SECRET_KEY'], algorithm="HS256")
        if isinstance(reset_token, bytes):
            reset_token = reset_token.decode('utf-8')

        # ⚠️ In real app: send reset_token via email, not in API response
        return jsonify({"message": "Password reset token generated!", "reset_token": reset_token})

    except Exception as e:
        print(">>> DB Error in /forgot-password:", e, file=sys.stderr)
        return jsonify({"error": str(e)}), 500


# ------------------------
# RESET PASSWORD (use reset token)
# ------------------------
@app.route('/reset-password', methods=['POST'])
def reset_password():
    data = request.get_json() or {}
    token = data.get("token") or data.get("reset_token")
    new_password = data.get("new_password")

    if not token or not new_password:
        return jsonify({"error": "Token and new password required"}), 400

    try:
        decoded = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
        email = decoded.get("email")
        if not email:
            return jsonify({"error": "Invalid token data"}), 400

        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("UPDATE users SET password=%s WHERE email=%s", (new_password, email))
        conn.commit()
        updated = cur.rowcount
        cur.close()
        conn.close()

        if updated == 0:
            return jsonify({"error": "No user updated (email might not exist)"}), 404

        return jsonify({"message": "Password has been reset successfully!"})

    except jwt.ExpiredSignatureError:
        return jsonify({"error": "Reset token has expired!"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"error": "Invalid reset token!"}), 401
    except Exception as e:
        print(">>> DB Error in /reset-password:", e, file=sys.stderr)
        return jsonify({"error": str(e)}), 500


if __name__ == '__main__':
    print("Starting Flask app with PostgreSQL + JWT...", file=sys.stderr)
    app.run(debug=True)
