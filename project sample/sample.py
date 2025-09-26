from fastapi import FastAPI, Depends, HTTPException, Form
from fastapi.security import OAuth2PasswordBearer
from jose import jwt, JWTError
from datetime import datetime, timedelta
import psycopg2

app = FastAPI()

SECRET_KEY = "your-secret-key"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

def get_db():
    return psycopg2.connect(
        dbname="abishek",
        user="postgres",
        password="root",
        host="localhost",
        port="5432"
    )

def create_access_token(data: dict, expires_delta: timedelta = timedelta(minutes=30)):
    to_encode = data.copy()
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


@app.post("/signup")
def signup(username: str = Form(...), password: str = Form(...)):
    try:
        conn = get_db()
        cur = conn.cursor()

        # You should also store password (hashed in real apps!)
        cur.execute("INSERT INTO users (name, email) VALUES (%s, %s)", (username, username + "@example.com"))
        conn.commit()
        cur.close()
        conn.close()
        return {"message": "User created successfully", "username": username}
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Error: {e}")


@app.post("/login")
def login(username: str = Form(...), password: str = Form(...)):
    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT name FROM users WHERE name = %s", (username,))
    user = cur.fetchone()
    cur.close()
    conn.close()

    if not user:
        raise HTTPException(status_code=401, detail="Invalid username or password")

    # ✅ Create token
    token = create_access_token({"sub": username})
    return {"access_token": token, "token_type": "bearer"}   # <-- You forgot this


@app.get("/me")
def read_users_me(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return {"username": username}
    except JWTError:
        raise HTTPException(status_code=401, detail="Token is invalid or expired")