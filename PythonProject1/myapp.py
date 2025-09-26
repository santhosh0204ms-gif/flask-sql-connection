from flask import Flask, request, jsonify
import jwt
import datetime
import sys

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your_secret_key_here'  # keep same value everywhere

users_db = {}

@app.route('/signup', methods=['POST'])
def signup_post():
    data = request.get_json() or {}
    username = data.get('username')
    password = data.get('password')
    if not username or not password:
        return jsonify({"error": "username and password required"}), 400
    if username in users_db:
        return jsonify({"error": "User already exists!"}), 400
    users_db[username] = password
    return jsonify({"message": f"User {username} registered successfully!"}), 201

@app.route('/login', methods=['POST'])
def login_post():
    data = request.get_json() or {}
    username = data.get('username')
    password = data.get('password')

    if username not in users_db:
        return jsonify({"error": "User not found!"}), 404
    if users_db[username] != password:
        return jsonify({"error": "Invalid password!"}), 401

    payload = {
        "username": username,
        "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=30)
    }
    token = jwt.encode(payload, app.config['SECRET_KEY'], algorithm="HS256")
    # ensure token is a str (PyJWT <2 returns bytes)
    if isinstance(token, bytes):
        token = token.decode('utf-8')

    print(">>> Generated token:", token, file=sys.stderr)
    response = jsonify({"message": "Login successful!", "token": token})
    # also add header so you can copy it easily from response headers
    response.headers['x-access-token'] = token
    return response

@app.route('/profile', methods=['GET'])
def profile():
    auth = request.headers.get("Authorization")
    print(">>> Raw Authorization header:", repr(auth), file=sys.stderr)
    if not auth:
        return jsonify({"error": "Token is missing!"}), 401
    if auth.startswith("Bearer "):
        token = auth.split(" ", 1)[1]
    else:
        token = auth

    token = token.strip()
    print(">>> Token to decode (trimmed):", token, file=sys.stderr)

    try:
        decoded = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
        print(">>> Decoded payload:", decoded, file=sys.stderr)
        return jsonify({"message": f"Hello {decoded.get('username')}, this is your profile!", "decoded": decoded})
    except jwt.ExpiredSignatureError:
        return jsonify({"error": "Token has expired!"}), 401
    except jwt.InvalidTokenError as e:
        print(">>> jwt.InvalidTokenError:", repr(e), file=sys.stderr)
        # return the exception string (safe for local dev) to help debugging
        return jsonify({"error": "Invalid token!", "debug": str(e)}), 401

@app.route('/debug-token', methods=['POST'])
def debug_token():
    """POST {"token":"..."} or send Authorization header. Returns decode result or error string."""
    data = request.get_json() or {}
    token = data.get("token") or request.headers.get("Authorization")
    if token and token.startswith("Bearer "):
        token = token.split(" ", 1)[1]
    if not token:
        return jsonify({"error": "Provide token in JSON or Authorization header"}), 400
    token = token.strip()
    try:
        decoded = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
        return jsonify({"valid": True, "decoded": decoded})
    except Exception as e:
        return jsonify({"valid": False, "error": str(e)}), 401

if __name__ == '__main__':
    print("Starting app with SECRET_KEY:", app.config['SECRET_KEY'], file=sys.stderr)
    app.run(debug=True)
