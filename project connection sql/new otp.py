from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel, EmailStr
import psycopg2
import jwt
import datetime
import smtplib
import random
from passlib.context import CryptContext
import os

# ------------------------
# FastAPI app
# ------------------------
app = FastAPI(
    title="User Auth API",
    description="FastAPI app with JWT, PostgreSQL, email OTP, and password hashing",
    version="1.0.0"
)

# ------------------------
# Config / Secret Keys
# ------------------------
SECRET_KEY = os.getenv("SECRET_KEY", "your_secret_key_here")
ALGORITHM = "HS256"

# ------------------------
# Password hashing
# ------------------------
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# ------------------------
# PostgreSQL config
# ------------------------
DB_CONFIG = {
    "dbname": os.getenv("DB_NAME", "databasemain"),
    "user": os.getenv("DB_USER", "postgres"),
    "password": os.getenv("DB_PASSWORD", "1234"),
    "host": os.getenv("DB_HOST", "localhost"),
    "port": os.getenv("DB_PORT", "5432")
}

def get_db_connection():
    return psycopg2.connect(**DB_CONFIG)

# ------------------------
# Pydantic Schemas
# ------------------------
class SignupSchema(BaseModel):
    username: str
    email: EmailStr
    password: str

class LoginSchema(BaseModel):
    username: str
    password: str

class ForgotPasswordSchema(BaseModel):
    email: EmailStr

class ResetPasswordSchema(BaseModel):
    email: EmailStr
    otp: str
    new_password: str

# ------------------------
# JWT token OAuth
# ------------------------
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

# ------------------------
# Email config
# ------------------------
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
SENDER_EMAIL = os.getenv("SENDER_EMAIL", "santhosh0204ms@gmail.com")
SENDER_PASSWORD = os.getenv("SENDER_PASSWORD", "san")  # Gmail App password

def send_email(receiver_email: str, subject: str, body: str):
    try:
        server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT)
        server.starttls()
        server.login(SENDER_EMAIL, SENDER_PASSWORD)
        message = f"Subject: {subject}\n\n{body}"
        server.sendmail(SENDER_EMAIL, receiver_email, message)
        server.quit()
    except Exception as e:
        print("Email sending error:", e)
        raise

# ------------------------
# SIGNUP
# ------------------------
@app.post("/signup", summary="Register a new user", tags=["Auth"])
def signup(user: SignupSchema):
    try:
        conn = get_db_connection()
        cur = conn.cursor()

        cur.execute("SELECT * FROM users WHERE username=%s OR email=%s", (user.username, user.email))
        if cur.fetchone():
            raise HTTPException(status_code=400, detail="User already exists!")

        hashed_password = pwd_context.hash(user.password)

        cur.execute(
            "INSERT INTO users (username, email, password) VALUES (%s, %s, %s)",
            (user.username, user.email, hashed_password)
        )
        conn.commit()
        cur.close()
        conn.close()

        return {"message": f"User {user.username} registered successfully!"}

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# ------------------------
# LOGIN
# ------------------------
@app.post("/login", summary="Login and get JWT token", tags=["Auth"])
def login(user: LoginSchema):
    try:
        conn = get_db_connection()
        cur = conn.cursor()

        cur.execute("SELECT password FROM users WHERE username=%s", (user.username,))
        record = cur.fetchone()
        cur.close()
        conn.close()

        if not record:
            raise HTTPException(status_code=401, detail="Invalid username or password!")

        hashed_password = record[0]
        if not pwd_context.verify(user.password, hashed_password):
            raise HTTPException(status_code=401, detail="Invalid username or password!")

        payload = {
            "username": user.username,
            "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=30)
        }
        token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
        if isinstance(token, bytes):
            token = token.decode("utf-8")

        return {"message": "Login successful!", "token": token}

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# ------------------------
# PROFILE
# ------------------------
@app.get("/profile", summary="Get user profile", tags=["User"])
def profile(token: str = Depends(oauth2_scheme)):
    try:
        decoded = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = decoded.get("username")
        return {"message": f"Hello {username}, this is your profile!"}
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token has expired!")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token!")

# ------------------------
# FORGOT PASSWORD (Send OTP)
# ------------------------
@app.post("/forgot-password", summary="Send OTP to email", tags=["Auth"])
def forgot_password(data: ForgotPasswordSchema):
    try:
        conn = get_db_connection()
        cur = conn.cursor()

        cur.execute("SELECT * FROM users WHERE email=%s", (data.email,))
        user = cur.fetchone()
        if not user:
            raise HTTPException(status_code=404, detail="Email not registered!")

        otp = ''.join(random.choices("0123456789", k=6))
        cur.execute("UPDATE thor SET reset_otp=%s WHERE email=%s", (otp, data.email))
        conn.commit()
        cur.close()
        conn.close()

        send_email(
            receiver_email=data.email,
            subject="Password Reset OTP",
            body=f"Your OTP is {otp}. It is valid for 10 minutes."
        )

        return {"message": "OTP sent to your email!"}

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# ------------------------
# RESET PASSWORD (with OTP)
# ------------------------
@app.post("/reset-password", summary="Reset password with OTP", tags=["Auth"])
def reset_password(data: ResetPasswordSchema):
    try:
        conn = get_db_connection()
        cur = conn.cursor()

        cur.execute("SELECT reset_otp FROM users WHERE email=%s", (data.email,))
        record = cur.fetchone()
        if not record:
            raise HTTPException(status_code=404, detail="Email not registered!")

        stored_otp = record[0]
        if stored_otp != data.otp:
            raise HTTPException(status_code=400, detail="Invalid OTP!")

        hashed_password = pwd_context.hash(data.new_password)
        cur.execute("UPDATE thor SET password=%s, reset_otp=NULL WHERE email=%s", (hashed_password, data.email))
        conn.commit()
        cur.close()
        conn.close()

        return {"message": "Password reset successfully!"}

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
