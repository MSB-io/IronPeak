"""
IronPeak Fitness - Member App (v1.0)
------------------------------------
TRAINING APPLICATION - ITM Secure Application Development course.
This app is intentionally insecure. Run it only on your own machine
(it listens on 127.0.0.1 only). Never deploy it on a server.

Run:   python3 app.py      then open  http://127.0.0.1:5050
"""
import hashlib
import os
import random
import sqlite3
from datetime import date

from flask import (Flask, g, jsonify, redirect, render_template, request,
                   session, url_for)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "gym.db")

app = Flask(__name__)
app.secret_key = "ironpeak"

# SMS provider used to send password-reset OTPs
SMS_API_KEY = "sms_live_IRONPEAK_55c9a1e7"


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
    return hashlib.md5(password.encode()).hexdigest()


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
        role TEXT NOT NULL,            -- member | trainer
        phone TEXT,
        plan TEXT,                     -- Monthly | Quarterly | Annual
        plan_expiry TEXT,
        trainer_id INTEGER,
        goals TEXT,                    -- written by the member
        health_notes TEXT,             -- injuries / conditions the trainer must know
        workout_plan TEXT,             -- written by the trainer
        reset_otp TEXT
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
    if "user_id" not in session:
        return None
    return {"id": session["user_id"], "name": session["name"], "role": session["role"]}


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
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        query = ("SELECT * FROM users WHERE username = '" + username +
                 "' AND password = '" + hash_password(password) + "'")
        try:
            user = get_db().execute(query).fetchone()
        except Exception as e:
            return render_template("error.html", msg="Database error: " + str(e) + " | Query: " + query), 500
        if user:
            session["user_id"] = user["id"]
            session["name"] = user["full_name"]
            session["role"] = user["role"]
            return redirect(url_for("index"))
        error = "Invalid username or password"
    return render_template("login.html", error=error)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = request.form
        try:
            get_db().execute("INSERT INTO users (username,password,full_name,role,phone,plan,plan_expiry,trainer_id) "
                             "VALUES (?,?,?,?,?,?,?,?)",
                             (f["username"], hash_password(f["password"]), f["full_name"], "member",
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


# ---------------------------------------------------------------- forgot password (OTP by SMS)
@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username=?", (request.form["username"],)).fetchone()
        if not user:
            return render_template("forgot.html", error="No such user", sent=False)
        otp = str(random.randint(1000, 9999))
        db.execute("UPDATE users SET reset_otp=? WHERE id=?", (otp, user["id"]))
        db.commit()
        print("[SMS to %s] Your IronPeak password reset OTP is %s" % (user["phone"], otp))
        return render_template("forgot.html", error=None, sent=True, username=user["username"],
                               phone_end=(user["phone"] or "")[-2:])
    return render_template("forgot.html", error=None, sent=False)


@app.route("/reset", methods=["POST"])
def reset():
    f = request.form
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username=?", (f["username"],)).fetchone()
    if not user or not user["reset_otp"] or f["otp"] != user["reset_otp"]:
        return render_template("forgot.html", error="Wrong OTP, please try again", sent=True,
                               username=f["username"], phone_end="")
    db.execute("UPDATE users SET password=? WHERE id=?", (hash_password(f["new_password"]), user["id"]))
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
    db.execute("UPDATE users SET workout_plan=? WHERE id=?", (request.form["workout_plan"], request.form["member_id"]))
    db.commit()
    return redirect(url_for("trainer_home"))


# ---------------------------------------------------------------- JSON API (used by mobile app)
@app.route("/api/v1/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    user = get_db().execute("SELECT * FROM users WHERE username=? AND password=?",
                            (data.get("username", ""), hash_password(data.get("password", "")))).fetchone()
    if not user:
        return jsonify({"ok": False, "error": "invalid credentials"}), 401
    session["user_id"] = user["id"]
    session["name"] = user["full_name"]
    session["role"] = user["role"]
    return jsonify({"ok": True, "user_id": user["id"], "role": user["role"]})


@app.route("/api/v1/members/<int:member_id>")
@login_required()
def api_member(member_id):
    m = get_db().execute("SELECT * FROM users WHERE id=?", (member_id,)).fetchone()
    if not m:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(m))


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5050")), debug=True)
