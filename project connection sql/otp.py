from flask import Flask, request, jsonify
import psycopg2
import jwt
import datetime
import random
from werkzeug.security import generate_password_hash, check_password_hash
from flasgger import Swagger, swag_from

# Flask App
app = Flask(__name__)
app.config['SECRET_KEY'] = "your_secret_key_here"

# DB Config
DB_CONFIG = {
    "dbname": "databasemain",
    "user": "postgres",
    "password": "1234",
    "host": "localhost",
    "port": "5432"
}

def get_db_connection():
    return psycopg2.connect(**DB_CONFIG)

# Swagger Config with Authorization button
swagger_template = {
    "swagger": "2.0",
    "info": {
        "title": "Flask Auth API",
        "description": "JWT Auth + OTP Password Reset APIs",
        "version": "1.0.0"
    },
    "securityDefinitions": {
        "Bearer": {
            "type": "apiKey",
            "name": "Authorization",
            "in": "header",
            "description": "JWT Authorization header using the Bearer scheme. Example: 'Bearer {token}'"
        }
    },
    "security": [
        {"Bearer": []}
    ]
}

swagger_config = {
    "headers": [],
    "specs": [
        {
            "endpoint": "apispec",
            "route": "/apispec.json",
            "rule_filter": lambda rule: True,
            "model_filter": lambda tag: True,
        }
    ],
    "static_url_path": "/flasgger_static",
    "swagger_ui": True,
    "specs_route": "/apidocs/"
}

Swagger(app, template=swagger_template, config=swagger_config)


# -------------------- ROUTES --------------------

# Signup
@app.route('/signup', methods=['POST'])
@swag_from({
    'tags': ['Auth'],
    'parameters': [
        {"name": "username", "in": "formData", "type": "string", "required": True},
        {"name": "email", "in": "formData", "type": "string", "required": True},
        {"name": "password", "in": "formData", "type": "string", "required": True}
    ],
    'responses': {200: {"description": "User created successfully"}}
})
def signup():
    data = request.form
    username, email, password = data['username'], data['email'], data['password']

    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("SELECT * FROM users WHERE username=%s OR email=%s", (username, email))
    if cur.fetchone():
        return jsonify({"error": "User already exists"}), 400

    hashed_pw = generate_password_hash(password)
    cur.execute("INSERT INTO users (username, email, password) VALUES (%s, %s, %s)",
                (username, email, hashed_pw))
    conn.commit()
    cur.close()
    conn.close()

    return jsonify({"message": "User registered successfully"})


# Login
@app.route('/login', methods=['POST'])
@swag_from({
    'tags': ['Auth'],
    'parameters': [
        {"name": "username", "in": "formData", "type": "string", "required": True},
        {"name": "password", "in": "formData", "type": "string", "required": True}
    ],
    'responses': {200: {"description": "JWT token returned"}}
})
def login():
    data = request.form
    username, password = data['username'], data['password']

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE username=%s", (username,))
    user = cur.fetchone()
    cur.close()
    conn.close()

    if not user or not check_password_hash(user[3], password):
        return jsonify({"error": "Invalid credentials"}), 401

    token = jwt.encode({
        "username": username,
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1)
    }, app.config['SECRET_KEY'], algorithm="HS256")

    return jsonify({"token": token})


# Protected Profile
@app.route('/profile', methods=['GET'])
@swag_from({
    'tags': ['User'],
    'security': [{"Bearer": []}],
    'responses': {200: {"description": "User profile"}}
})
def profile():
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"error": "Missing token"}), 403

    try:
        token = token.replace("Bearer ", "")
        data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
    except Exception as e:
        return jsonify({"error": "Invalid token", "details": str(e)}), 403

    return jsonify({"message": f"Welcome {data['username']}!"})


# Forgot Password (Generate OTP)
@app.route('/forgot-password', methods=['POST'])
@swag_from({
    'tags': ['Password Reset'],
    'parameters': [{"name": "email", "in": "formData", "type": "string", "required": True}],
    'responses': {200: {"description": "OTP sent"}}
})
def forgot_password():
    email = request.form['email']
    otp = ''.join(random.choices("0123456789", k=6))
    expiry = datetime.datetime.utcnow() + datetime.timedelta(minutes=10)

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("UPDATE users SET reset_otp=%s, reset_otp_expiry=%s WHERE email=%s",
                (otp, expiry, email))
    conn.commit()
    cur.close()
    conn.close()

    # Normally send OTP via email/SMS, here we just return for demo
    return jsonify({"message": "OTP generated", "otp": otp})


# Reset Password
@app.route('/reset-password', methods=['POST'])
@swag_from({
    'tags': ['Password Reset'],
    'parameters': [
        {"name": "email", "in": "formData", "type": "string", "required": True},
        {"name": "otp", "in": "formData", "type": "string", "required": True},
        {"name": "new_password", "in": "formData", "type": "string", "required": True}
    ],
    'responses': {200: {"description": "Password updated"}}
})
def reset_password():
    email = request.form['email']
    otp = request.form['otp']
    new_password = request.form['new_password']

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT reset_otp, reset_otp_expiry FROM users WHERE email=%s", (email,))
    record = cur.fetchone()

    if not record or record[0] != otp:
        return jsonify({"error": "Invalid OTP"}), 400

    if datetime.datetime.utcnow() > record[1]:
        return jsonify({"error": "OTP expired"}), 400

    hashed_pw = generate_password_hash(new_password)
    cur.execute("UPDATE users SET password=%s, reset_otp=NULL, reset_otp_expiry=NULL WHERE email=%s",
                (hashed_pw, email))
    conn.commit()
    cur.close()
    conn.close()

    return jsonify({"message": "Password updated successfully"})


# -------------------- MAIN --------------------
if __name__ == '__main__':
    app.run(debug=True)
