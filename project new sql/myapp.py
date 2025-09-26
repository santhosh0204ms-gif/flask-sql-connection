import psycopg2
from fastapi import FastAPI, HTTPException, Depends
from jose import jwt, JWTError
from datetime import datetime, timedelta
from passlib.hash import bcrypt

app = FastAPI()

# JWT configuration
SECRET_KEY = "123"
ALGORITHM = "HS256"
EXPIRY_MINUTES = 30


# Database connection dependency
def get_db():
    conn = psycopg2.connect(
        dbname="testdb",  # your DB name
        user="postgres",  # your DB username
        password="Ragul@2002",  # your DB password
        host="localhost",
        port="5432"
    )
    try:
        # Create table if not exists
        cur = conn.cursor()
        cur.execute("""
                    CREATE TABLE IF NOT EXISTS sample
                    (
                        id
                        SERIAL
                        PRIMARY
                        KEY,
                        username
                        VARCHAR
                    (
                        50
                    ) UNIQUE NOT NULL,
                        password VARCHAR
                    (
                        100
                    ) NOT NULL,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                        );
                    """)
        conn.commit()
        cur.close()
        yield conn
    finally:
        conn.close()


# JWT token helpers
def create_token(username: str):
    expire = datetime.utcnow() + timedelta(minutes=EXPIRY_MINUTES)
    data = {"sub": username, "exp": expire}
    return jwt.encode(data, SECRET_KEY, algorithm=ALGORITHM)


def verify_token(token: str):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload.get("sub")
    except JWTError:
        return None


# Signup endpoint
@app.post("/signup")
def signup(username: str, password: str, conn=Depends(get_db)):
    cur = conn.cursor()
    cur.execute("SELECT * FROM sample WHERE username = %s", (username,))
    if cur.fetchone():
        cur.close()
        raise HTTPException(status_code=400, detail="User already exists")

    hashed_password = bcrypt.hash(password)
    cur.execute("INSERT INTO sample (username, password) VALUES (%s, %s)", (username, hashed_password))
    conn.commit()
    cur.close()
    return {"message": "User registered successfully", "username": username}


# Login endpoint
@app.post("/login")
def login(username: str, password: str, conn=Depends(get_db)):
    cur = conn.cursor()
    cur.execute("SELECT password FROM sample WHERE username = %s", (username,))
    result = cur.fetchone()
    cur.close()

    if not result:
        raise HTTPException(status_code=404, detail="User not found")

    if not bcrypt.verify(password, result[0]):
        raise HTTPException(status_code=401, detail="Invalid password")

    token = create_token(username)
    return {"access_token": token}


# Profile endpoint (requires token)
@app.get("/profile")
def profile(token: str):
    username = verify_token(token)
    if not username:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    return {"message": f"Welcome {username}"}