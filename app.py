"""
IronPeak Fitness - Member App (v2.0 - Hardened)
-----------------------------------------------
TRAINING APPLICATION - ITM Secure Application Development course.
Hardened for Assignment 2: parameterised queries, Werkzeug salted slow hashing,
env secret key, cookie flags, session regeneration, role from DB, login
throttling/lockout, password policy, secure reset, and TOTP for trainers/admins.

Run:   python3 app.py      then open  http://127.0.0.1:5050
"""
import os
import re
import secrets
import sqlite3
import time
from datetime import date

import pyotp
from flask import (Flask, g, jsonify, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "gym.db")

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
)

MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 300
OTP_EXPIRY_SECONDS = 300
MAX_OTP_ATTEMPTS = 5
TOTP_ROLES = ("trainer", "admin")


# ---------------------------------------------------------------- database
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def hash_password(password):
    return generate_password_hash(password)


def verify_password(stored_hash, password):
    return check_password_hash(stored_hash, password)


def validate_password(password):
    if len(password) < 8:
        return False, "Password must be at least 8 characters long"
    if not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter"
    if not re.search(r"[a-z]", password):
        return False, "Password must include at least one lowercase letter"
    if not re.search(r"\d", password):
        return False, "Password must include at least one digit"
    if not re.search(r"[^A-Za-z0-9]", password):
        return False, "Password must include at least one special character"
    return True, None


def init_db():
    if os.path.exists(DB_PATH):
        return
    db = sqlite3.connect(DB_PATH)
    db.executescript("""
    CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        full_name TEXT NOT NULL,
        role TEXT NOT NULL,            -- member | trainer | admin
        phone TEXT,
        plan TEXT,                     -- Monthly | Quarterly | Annual
        plan_expiry TEXT,
        trainer_id INTEGER,
        goals TEXT,                    -- written by the member
        health_notes TEXT,             -- injuries / conditions the trainer must know
        workout_plan TEXT,             -- written by the trainer
        reset_otp TEXT,
        reset_otp_expires REAL,
        reset_otp_attempts INTEGER DEFAULT 0,
        failed_logins INTEGER DEFAULT 0,
        locked_until REAL DEFAULT 0,
        totp_secret TEXT,
        totp_enabled INTEGER DEFAULT 0
    );
    CREATE TABLE bookings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        member_id INTEGER NOT NULL,
        trainer_id INTEGER NOT NULL,
        slot_date TEXT NOT NULL,
        slot_time TEXT NOT NULL
    );
    """)
    users = [
        ("coach.vikas", "Trainer@123", "Vikas Shetty", "trainer", "9300000001", None, None, None, None, None, None),
        ("coach.anjali", "Trainer@123", "Anjali Kadam", "trainer", "9300000002", None, None, None, None, None, None),
        ("rahul", "Rahul@123", "Rahul Mhatre", "member", "9311111111", "Annual", "2027-03-31", 1,
         "Lose 8 kg before my wedding in February", "Mild asthma - carries inhaler",
         "Mon/Wed/Fri: 30 min cardio + circuit training\nTue/Thu: core and mobility"),
        ("sneha", "Sneha@123", "Sneha Pawar", "member", "9322222222", "Quarterly", "2026-12-15", 2,
         "Build strength for a half-marathon", "Old knee ligament injury (left)",
         "Mon/Thu: lower body (no deep squats)\nTue/Sat: running drills"),
        ("tejas", "Tejas@123", "Tejas Naik", "member", "9333333333", "Monthly", "2026-11-20", 1,
         "Gain muscle", None, "Push / pull / legs split, 5 days a week"),
    ]
    db.executemany("INSERT INTO users (username,password,full_name,role,phone,plan,plan_expiry,trainer_id,"
                   "goals,health_notes,workout_plan) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                   [(u[0], hash_password(u[1])) + u[2:] for u in users])
    db.executemany("INSERT INTO bookings (member_id,trainer_id,slot_date,slot_time) VALUES (?,?,?,?)",
                   [(3, 1, "2026-11-02", "07:00"), (4, 2, "2026-11-03", "18:00")])
    db.commit()
    db.close()


# ---------------------------------------------------------------- helpers
def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    row = get_db().execute(
        "SELECT id, full_name, role FROM users WHERE id = ?", (uid,)
    ).fetchone()
    if not row:
        session.clear()
        return None
    return {"id": row["id"], "name": row["full_name"], "role": row["role"]}


def login_required(role=None):
    def wrap(fn):
        def inner(*args, **kwargs):
            user = current_user()
            if not user:
                return redirect(url_for("login"))
            if role and user["role"] != role:
                return render_template("error.html", msg="Access denied"), 403
            return fn(*args, **kwargs)
        inner.__name__ = fn.__name__
        return inner
    return wrap


# ---------------------------------------------------------------- web pages
@app.route("/")
def index():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    return redirect(url_for(user["role"] + "_home"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if user and user["locked_until"] and user["locked_until"] > time.time():
            return render_template("login.html", error="Too many failed attempts. Try again later."), 429
        if user and verify_password(user["password"], password):
            db.execute("UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?", (user["id"],))
            db.commit()
            session.clear()
            if user["role"] in TOTP_ROLES:
                session["pending_totp_user_id"] = user["id"]
                if user["totp_enabled"]:
                    return redirect(url_for("totp_verify"))
                return redirect(url_for("totp_setup"))
            session["user_id"] = user["id"]
            return redirect(url_for("index"))
        if user:
            attempts = (user["failed_logins"] or 0) + 1
            locked_until = time.time() + LOCKOUT_SECONDS if attempts >= MAX_LOGIN_ATTEMPTS else 0
            db.execute("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                       (attempts, locked_until, user["id"]))
            db.commit()
        error = "Invalid username or password"
    return render_template("login.html", error=error)


@app.route("/totp/setup", methods=["GET", "POST"])
def totp_setup():
    uid = session.get("pending_totp_user_id")
    if not uid:
        return redirect(url_for("login"))
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    if not user or user["role"] not in TOTP_ROLES:
        session.clear()
        return redirect(url_for("login"))
    secret = session.get("setup_totp_secret")
    if not secret:
        secret = pyotp.random_base32()
        session["setup_totp_secret"] = secret
    uri = pyotp.TOTP(secret).provisioning_uri(name=user["username"], issuer_name="IronPeak Fitness")
    error = None
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        if pyotp.TOTP(secret).verify(code, valid_window=1):
            db.execute("UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE id = ?", (secret, uid))
            db.commit()
            session.clear()
            session["user_id"] = uid
            return redirect(url_for("index"))
        error = "Invalid authenticator code. Please try again."
    return render_template("totp_setup.html", secret=secret, uri=uri, error=error)


@app.route("/totp/verify", methods=["GET", "POST"])
def totp_verify():
    uid = session.get("pending_totp_user_id")
    if not uid:
        return redirect(url_for("login"))
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    if not user or not user["totp_enabled"] or not user["totp_secret"]:
        session.clear()
        return redirect(url_for("login"))
    error = None
    if request.method == "POST":
        attempts = session.get("totp_attempts", 0)
        if attempts >= MAX_OTP_ATTEMPTS:
            session.clear()
            return render_template("error.html", msg="Too many invalid TOTP attempts. Please log in again."), 429
        code = request.form.get("code", "").strip()
        if pyotp.TOTP(user["totp_secret"]).verify(code, valid_window=1):
            session.clear()
            session["user_id"] = uid
            return redirect(url_for("index"))
        session["totp_attempts"] = attempts + 1
        error = "Invalid authenticator code"
    return render_template("totp_verify.html", error=error)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = request.form
        ok, pw_err = validate_password(f.get("password", ""))
        if not ok:
            return render_template("register.html", error=pw_err)
        try:
            get_db().execute("INSERT INTO users (username,password,full_name,role,phone,plan,plan_expiry,trainer_id) "
                             "VALUES (?,?,?,?,?,?,?,?)",
                             (f["username"].strip(), hash_password(f["password"]), f["full_name"].strip(), "member",
                              f.get("phone"), "Monthly", "2026-12-31", 1))
            get_db().commit()
        except sqlite3.IntegrityError:
            return render_template("register.html", error="Username already taken")
        return redirect(url_for("login"))
    return render_template("register.html", error=None)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------- forgot password (secure token + expiry + limit)
@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        db = get_db()
        username = request.form.get("username", "").strip()
        user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user:
            token = secrets.token_urlsafe(12)
            expires = time.time() + OTP_EXPIRY_SECONDS
            db.execute(
                "UPDATE users SET reset_otp=?, reset_otp_expires=?, reset_otp_attempts=0 WHERE id=?",
                (token, expires, user["id"]),
            )
            db.commit()
            print("[RESET TOKEN for %s] %s (expires in 5 min)" % (user["username"], token))
        return render_template("forgot.html", error=None, sent=True, username=username, phone_end="**")
    return render_template("forgot.html", error=None, sent=False)


@app.route("/reset", methods=["POST"])
def reset():
    f = request.form
    db = get_db()
    username = f.get("username", "").strip()
    user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not user or not user["reset_otp"] or not user["reset_otp_expires"]:
        return render_template("forgot.html", error="Invalid or expired reset code", sent=True,
                               username=username, phone_end="**")
    if time.time() > user["reset_otp_expires"]:
        return render_template("forgot.html", error="Reset code expired. Request a new one.", sent=False)
    attempts = user["reset_otp_attempts"] or 0
    if attempts >= MAX_OTP_ATTEMPTS:
        return render_template("forgot.html", error="Too many failed attempts. Request a new code.", sent=False)
    if not secrets.compare_digest(f.get("otp", "").strip(), user["reset_otp"]):
        db.execute("UPDATE users SET reset_otp_attempts=? WHERE id=?", (attempts + 1, user["id"]))
        db.commit()
        return render_template("forgot.html", error="Invalid reset code", sent=True,
                               username=username, phone_end="**")
    ok, pw_err = validate_password(f.get("new_password", ""))
    if not ok:
        return render_template("forgot.html", error=pw_err, sent=True, username=username, phone_end="**")
    db.execute(
        "UPDATE users SET password=?, reset_otp=NULL, reset_otp_expires=NULL, reset_otp_attempts=0 WHERE id=?",
        (hash_password(f["new_password"]), user["id"]),
    )
    db.commit()
    return render_template("error.html", msg="Password changed. You can now log in."), 200


# ---------------------------------------------------------------- member and trainer pages
@app.route("/member")
@login_required("member")
def member_home():
    db = get_db()
    me = db.execute("SELECT u.*, t.full_name AS trainer FROM users u LEFT JOIN users t ON t.id=u.trainer_id "
                    "WHERE u.id=?", (session["user_id"],)).fetchone()
    bookings = db.execute("SELECT * FROM bookings WHERE member_id=? ORDER BY slot_date", (session["user_id"],)).fetchall()
    return render_template("member.html", user=current_user(), me=me, bookings=bookings,
                           today=date.today().isoformat())


@app.route("/goals", methods=["POST"])
@login_required("member")
def update_goals():
    db = get_db()
    db.execute("UPDATE users SET goals=?, health_notes=? WHERE id=?",
               (request.form.get("goals", ""), request.form.get("health_notes", ""), session["user_id"]))
    db.commit()
    return redirect(url_for("member_home"))


@app.route("/book", methods=["POST"])
@login_required("member")
def book():
    db = get_db()
    me = db.execute("SELECT trainer_id FROM users WHERE id=?", (session["user_id"],)).fetchone()
    db.execute("INSERT INTO bookings (member_id,trainer_id,slot_date,slot_time) VALUES (?,?,?,?)",
               (session["user_id"], me["trainer_id"], request.form["slot_date"], request.form["slot_time"]))
    db.commit()
    return redirect(url_for("member_home"))


@app.route("/trainer")
@login_required("trainer")
def trainer_home():
    db = get_db()
    members = db.execute("SELECT * FROM users WHERE trainer_id=? ORDER BY full_name", (session["user_id"],)).fetchall()
    bookings = db.execute("SELECT b.*, u.full_name FROM bookings b JOIN users u ON u.id=b.member_id "
                          "WHERE b.trainer_id=? ORDER BY slot_date, slot_time", (session["user_id"],)).fetchall()
    return render_template("trainer.html", user=current_user(), members=members, bookings=bookings)


@app.route("/trainer/plan", methods=["POST"])
@login_required("trainer")
def save_plan():
    db = get_db()
    db.execute("UPDATE users SET workout_plan=? WHERE id=? AND trainer_id=?",
               (request.form["workout_plan"], request.form["member_id"], session["user_id"]))
    db.commit()
    return redirect(url_for("trainer_home"))


# ---------------------------------------------------------------- JSON API (used by mobile app)
@app.route("/api/v1/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if user and user["locked_until"] and user["locked_until"] > time.time():
        return jsonify({"ok": False, "error": "account temporarily locked"}), 429
    if not user or not verify_password(user["password"], password):
        if user:
            attempts = (user["failed_logins"] or 0) + 1
            locked_until = time.time() + LOCKOUT_SECONDS if attempts >= MAX_LOGIN_ATTEMPTS else 0
            db.execute("UPDATE users SET failed_logins=?, locked_until=? WHERE id=?",
                       (attempts, locked_until, user["id"]))
            db.commit()
        return jsonify({"ok": False, "error": "invalid credentials"}), 401
    db.execute("UPDATE users SET failed_logins=0, locked_until=0 WHERE id=?", (user["id"],))
    db.commit()
    session.clear()
    session["user_id"] = user["id"]
    return jsonify({"ok": True, "user_id": user["id"], "role": user["role"]})


@app.route("/api/v1/members/<int:member_id>")
@login_required()
def api_member(member_id):
    user = current_user()
    m = get_db().execute(
        "SELECT id, username, full_name, role, phone, plan, plan_expiry, trainer_id, goals, health_notes, workout_plan "
        "FROM users WHERE id=?",
        (member_id,),
    ).fetchone()
    if not m:
        return jsonify({"error": "not found"}), 404
    if user["role"] == "member" and user["id"] != m["id"]:
        return jsonify({"error": "forbidden"}), 403
    if user["role"] == "trainer" and m["trainer_id"] != user["id"]:
        return jsonify({"error": "forbidden"}), 403
    return jsonify(dict(m))


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5050")), debug=False)
