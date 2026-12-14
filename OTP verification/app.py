import os
import hmac
import hashlib
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, flash, redirect, render_template, request, session, url_for
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from twilio.rest import Client
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY")
if not app.config["SECRET_KEY"]:
    raise RuntimeError("Set FLASK_SECRET_KEY in your .env file.")
CSRFProtect(app)

DB_PATH = os.environ.get("DATABASE_PATH", "otp_app.db")
OTP_TTL_SECONDS = int(os.environ.get("OTP_TTL_SECONDS", "300"))
OTP_RESEND_SECONDS = int(os.environ.get("OTP_RESEND_SECONDS", "60"))
OTP_MAX_ATTEMPTS = int(os.environ.get("OTP_MAX_ATTEMPTS", "5"))
OTP_MAX_SENDS_PER_HOUR = int(os.environ.get("OTP_MAX_SENDS_PER_HOUR", "5"))
OTP_PEPPER = os.environ.get("OTP_PEPPER")
if not OTP_PEPPER:
    raise RuntimeError("Set a long random OTP_PEPPER in your .env file.")

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            phone TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS otp_challenges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            phone TEXT NOT NULL,
            otp_hash TEXT NOT NULL,
            purpose TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            consumed_at INTEGER,
            last_sent_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_otp_phone ON otp_challenges(phone, purpose, created_at);
        """)
init_db()

def now_ts():
    return int(time.time())

def normalize_phone(value):
    # Accept international E.164 format, e.g. +919876543210.
    value = (value or "").strip().replace(" ", "").replace("-", "")
    if not value.startswith("+") or not value[1:].isdigit() or not (8 <= len(value[1:]) <= 15):
        raise ValueError("Enter a phone number in international format, e.g. +919876543210.")
    return value

def otp_digest(otp, phone, purpose):
    message = f"{phone}:{purpose}:{otp}".encode()
    return hmac.new(OTP_PEPPER.encode(), message, hashlib.sha256).hexdigest()

def send_sms(to_number, message):
    sid = os.environ.get("TWILIO_ACCOUNT_SID")
    token = os.environ.get("TWILIO_AUTH_TOKEN")
    from_number = os.environ.get("TWILIO_PHONE_NUMBER")
    if not all([sid, token, from_number]):
        raise RuntimeError("SMS is not configured. Add Twilio credentials to .env.")
    Client(sid, token).messages.create(body=message, from_=from_number, to=to_number)

def send_otp(phone, purpose):
    now = now_ts()
    with db() as con:
        recent = con.execute(
            "SELECT COUNT(*) FROM otp_challenges WHERE phone=? AND created_at>?",
            (phone, now - 3600)
        ).fetchone()[0]
        latest = con.execute(
            "SELECT created_at FROM otp_challenges WHERE phone=? AND purpose=? ORDER BY id DESC LIMIT 1",
            (phone, purpose)
        ).fetchone()
        if recent >= OTP_MAX_SENDS_PER_HOUR:
            raise ValueError("Too many OTP requests. Try again later.")
        if latest and now - latest["created_at"] < OTP_RESEND_SECONDS:
            wait = OTP_RESEND_SECONDS - (now - latest["created_at"])
            raise ValueError(f"Please wait {wait} seconds before requesting another OTP.")

        otp = f"{secrets.randbelow(1_000_000):06d}"
        con.execute(
            "INSERT INTO otp_challenges(phone, otp_hash, purpose, created_at, expires_at, last_sent_at) VALUES(?,?,?,?,?,?)",
            (phone, otp_digest(otp, phone, purpose), purpose, now, now + OTP_TTL_SECONDS, now)
        )
    # Do not store or log the plaintext OTP. If SMS fails, the challenge expires naturally.
    send_sms(phone, f"Your verification code is {otp}. It expires in {OTP_TTL_SECONDS // 60} minutes. Do not share it.")

def verify_otp(phone, purpose, submitted):
    if not (submitted.isdigit() and len(submitted) == 6):
        return False, "Enter the 6-digit OTP."
    now = now_ts()
    with db() as con:
        row = con.execute(
            """SELECT * FROM otp_challenges
               WHERE phone=? AND purpose=? AND consumed_at IS NULL
               ORDER BY id DESC LIMIT 1""", (phone, purpose)
        ).fetchone()
        if not row:
            return False, "No active OTP found. Request a new one."
        if now > row["expires_at"]:
            return False, "OTP expired. Request a new one."
        if row["attempts"] >= OTP_MAX_ATTEMPTS:
            return False, "Too many incorrect attempts. Request a new OTP later."
        expected = otp_digest(submitted, phone, purpose)
        if not hmac.compare_digest(expected, row["otp_hash"]):
            con.execute("UPDATE otp_challenges SET attempts=attempts+1 WHERE id=?", (row["id"],))
            return False, "Incorrect OTP."
        con.execute("UPDATE otp_challenges SET consumed_at=? WHERE id=?", (now, row["id"]))
        return True, "Verified."

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

@app.get("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("register"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        try:
            phone = normalize_phone(request.form.get("phone"))
            password = request.form.get("password", "")
            if len(password) < 12:
                raise ValueError("Password must contain at least 12 characters.")
            with db() as con:
                exists = con.execute("SELECT id FROM users WHERE phone=?", (phone,)).fetchone()
                if exists:
                    raise ValueError("This phone number is already registered. Please log in.")
                con.execute(
                    "INSERT INTO users(phone,password_hash,created_at) VALUES(?,?,?)",
                    (phone, generate_password_hash(password), now_ts())
                )
            session["pending_phone"] = phone
            send_otp(phone, "registration")
            flash("Registration saved. Enter the OTP sent by SMS.", "success")
            return redirect(url_for("verify", purpose="registration"))
        except (ValueError, RuntimeError) as exc:
            flash(str(exc), "error")
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        try:
            phone = normalize_phone(request.form.get("phone"))
            password = request.form.get("password", "")
            with db() as con:
                user = con.execute("SELECT * FROM users WHERE phone=?", (phone,)).fetchone()
            if not user or not check_password_hash(user["password_hash"], password):
                raise ValueError("Invalid phone number or password.")
            session["pending_phone"] = phone
            send_otp(phone, "login")
            flash("OTP sent. Verify to finish logging in.", "success")
            return redirect(url_for("verify", purpose="login"))
        except (ValueError, RuntimeError) as exc:
            flash(str(exc), "error")
    return render_template("login.html")

@app.route("/verify/<purpose>", methods=["GET", "POST"])
def verify(purpose):
    if purpose not in ("registration", "login"):
        return redirect(url_for("login"))
    phone = session.get("pending_phone")
    if not phone:
        flash("Start the registration or login process first.", "error")
        return redirect(url_for("login"))
    if request.method == "POST":
        ok, message = verify_otp(phone, purpose, request.form.get("otp", "").strip())
        if ok:
            if purpose == "registration":
                with db() as con:
                    user = con.execute("SELECT id FROM users WHERE phone=?", (phone,)).fetchone()
                session["user_id"] = user["id"]
            else:
                with db() as con:
                    user = con.execute("SELECT id FROM users WHERE phone=?", (phone,)).fetchone()
                if not user:
                    flash("Account not found.", "error")
                    return redirect(url_for("login"))
                session["user_id"] = user["id"]
            session.pop("pending_phone", None)
            flash("Phone number verified successfully.", "success")
            return redirect(url_for("dashboard"))
        flash(message, "error")
    return render_template("verify.html", phone=phone, purpose=purpose)

@app.post("/resend/<purpose>")
def resend(purpose):
    phone = session.get("pending_phone")
    if not phone or purpose not in ("registration", "login"):
        return redirect(url_for("login"))
    try:
        send_otp(phone, purpose)
        flash("A new OTP has been sent.", "success")
    except (ValueError, RuntimeError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("verify", purpose=purpose))

@app.get("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")

@app.post("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "false").lower() == "true")
