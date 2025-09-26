from flask import Flask, request, jsonify
import hashlib

app = Flask(__name__)

# Dummy database for demonstration purposes
users_db = {}


# Helper function to hash passwords
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


# Signup API - Create a new user
@app.route('/signup', methods=['POST'])
def signup():
    data = request.get_json()

    # Validate required fields
    if not data.get('username') or not data.get('password'):
        return jsonify({"message": "Username and Password are required!"}), 400

    username = data['username']
    password = data['password']

    # Check if user already exists
    if username in users_db:
        return jsonify({"message": "User already exists!"}), 400

    # Hash the password before saving
    users_db[username] = hash_password(password)

    return jsonify({"message": "User created successfully!"}), 201


# Login API - Authenticate a user
@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()

    # Validate required fields
    if not data.get('username') or not data.get('password'):
        return jsonify({"message": "Username and Password are required!"}), 400

    username = data['username']
    password = data['password']

    # Check if user exists
    if username not in users_db:
        return jsonify({"message": "User not found!"}), 404

    # Validate the password
    if users_db[username] != hash_password(password):
        return jsonify({"message": "Invalid password!"}), 401

    return jsonify({"message": "Login successful!"}), 200


# Get all users (just for demo, not secure in real-world usage)
@app.route('/users', methods=['GET'])
def get_users():
    return jsonify({"users": list(users_db.keys())}), 200


if __name__ == '__main__':
    app.run(debug=True)
