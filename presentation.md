# Assignment 2: Secure Login and TOTP — IronPeak Fitness (Group 6)

---

## 1. Context & Scope
- **App:** `G6_IronPeak_Gym` (Flask + SQLite, port `5050`)
- **TOTP Requirement:** Enforce TOTP for **trainer** and **admin** accounts, and **replace the weak 4-digit SMS reset OTP**.
- **Test Accounts:**
  - Member: `rahul` / `Rahul@123`
  - Trainer: `coach.vikas` / `Trainer@123`
- **Git Commits:**
  - **Before:** `d959af9` (`Before: original insecure IronPeak app`)
  - **After:** `ca81e5c` (`After: hardened login, Werkzeug hashing, sessions, and TOTP`)

---

## 2. Attacks on the Original App (`d959af9`)

| # | Attack | How to Demo | What Happened (Before) | Weakness (CWE) |
|---|---|---|---|---|
| **1** | **SQL Injection in `/login`** | Enter `' OR '1'='1` as username, any password | Logs in as the first user (`coach.vikas`) without a password | **CWE-89** (SQL Injection) |
| **2** | **SQL Error Leak** | Enter `'` as username | Crashes with `500` showing the raw SQL query & SQLite error | **CWE-209** (Error Info Exposure) |
| **3** | **Weak MD5 Hashing** | Inspect `hash_password()` / `gym.db` | Plain unsalted `hashlib.md5()` — crackable in seconds | **CWE-328 / CWE-916** |
| **4** | **Unlimited Guessing** | Submit wrong password 10+ times | No lockout or rate limit | **CWE-307** (Brute Force) |
| **5** | **Weak 4-digit Reset OTP** | Request `/forgot`, brute-force `0000–9999` on `/reset` | `random.randint(1000, 9999)` never expires & has unlimited tries | **CWE-330 / CWE-640** |
| **6** | **Hardcoded Secret & Stale Session** | Inspect `app.secret_key = "ironpeak"` | Anyone can forge Flask session cookies; no session regeneration; role trusted from cookie | **CWE-798 / CWE-384** |

---

## 3. Code Changes and Explanations

### Fix 1: Parameterised Query + Generic Error + Lockout (`/login`)
**Before (`d959af9`):**
```python
query = ("SELECT * FROM users WHERE username = '" + username +
         "' AND password = '" + hash_password(password) + "'")
try:
    user = get_db().execute(query).fetchone()
except Exception as e:
    return render_template("error.html", msg="Database error: " + str(e) + " | Query: " + query), 500
```

**After (`ca81e5c`):**
```python
user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
if user and user["locked_until"] and user["locked_until"] > time.time():
    return render_template("login.html", error="Too many failed attempts. Try again later."), 429
if user and verify_password(user["password"], password):
    db.execute("UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?", (user["id"],))
    db.commit()
    session.clear()
    ...
```
- Parameterised queries (`?` placeholders) treat user input as data, not SQL code. The `try/except` SQL error leak is removed, and a 5-attempt / 5-minute lockout (`429`) is enforced.

---

### Fix 2: Salted Slow Hashing (Werkzeug) + Password Policy
**Before (`d959af9`):**
```python
def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()
```

**After (`ca81e5c`):**
```python
def hash_password(password):
    return generate_password_hash(password)

def verify_password(stored_hash, password):
    return check_password_hash(stored_hash, password)

def validate_password(password):
    # Min 8 chars, 1 uppercase, 1 lowercase, 1 digit, 1 special char
```
- Fast, unsalted MD5 is replaced with Werkzeug salted slow hashing (`generate_password_hash` / `check_password_hash`), and password complexity rules are enforced on `/register` and `/reset`.

---

### Fix 3: Secret Key, Cookie Flags, Session Regeneration & Role from DB
**Before (`d959af9`):**
```python
app.secret_key = "ironpeak"

def current_user():
    if "user_id" not in session:
        return None
    return {"id": session["user_id"], "name": session["name"], "role": session["role"]}
```

**After (`ca81e5c`):**
```python
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
)

def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    row = get_db().execute("SELECT id, full_name, role FROM users WHERE id = ?", (uid,)).fetchone()
    if not row:
        session.clear()
        return None
    return {"id": row["id"], "name": row["full_name"], "role": row["role"]}
```
- `SECRET_KEY` is read from the environment; cookies set `HttpOnly` and `SameSite=Lax`; `session.clear()` runs at login to prevent session fixation; and `role` is queried from the database.

---

### Fix 4: TOTP Enrolment & Verification (`trainer` & `admin` accounts)
**After (`ca81e5c`):**
```python
TOTP_ROLES = ("trainer", "admin")
# In /login:
if user["role"] in TOTP_ROLES:
    session["pending_totp_user_id"] = user["id"]
    if user["totp_enabled"]:
        return redirect(url_for("totp_verify"))
    return redirect(url_for("totp_setup"))
```
- **`/totp/setup`:** Generates `pyotp.random_base32()`, displays the secret & provisioning URI (`templates/totp_setup.html`), and verifies the first 6-digit code before enabling TOTP.
- **`/totp/verify`:** Verifies the 6-digit code with `pyotp.TOTP(secret).verify(code, valid_window=1)` and locks out after `MAX_OTP_ATTEMPTS = 5` failed tries.

---

### Fix 5: Replace Weak 4-Digit SMS Reset OTP
**Before (`d959af9`):**
```python
otp = str(random.randint(1000, 9999))  # never expires, unlimited tries
```

**After (`ca81e5c`):**
```python
token = secrets.token_urlsafe(12)
expires = time.time() + OTP_EXPIRY_SECONDS  # 5 minutes
# In /reset: checks expiry, max 5 attempts, and uses secrets.compare_digest()
```
- Predictable 4-digit `random.randint` is replaced with a cryptographically random `secrets.token_urlsafe(12)` token that expires in 5 minutes and locks after 5 failed attempts.

---

### Fix 6: Trainer & API Authorization (IDOR Fix)
- **`/trainer/plan`:** Added `AND trainer_id=?` so a trainer can only update workout plans for their *own* assigned members.
- **`/api/v1/members/<id>`:** Removed `password`, `totp_secret`, and `reset_otp` from JSON output, and enforced that members can only view themselves and trainers can only view assigned members.

---

## 4. Verification Steps
1. **Run the hardened app:**
   ```bash
   ./venv/bin/python app.py
   ```
   Open `http://127.0.0.1:5050`.
2. **Show SQLi failing:** Enter `' OR '1'='1` on `/login` → shows generic `"Invalid username or password"` (no SQL error, no login).
3. **Show Lockout:** Enter wrong password 5 times for `tejas` → 6th attempt returns `429 Too many failed attempts`.
4. **Show Normal Member Login:** Log in as `rahul` / `Rahul@123` → lands on `/member`.
5. **Show Trainer TOTP Enrolment & Login:**
   - Log in as `coach.vikas` / `Trainer@123` → redirects to `/totp/setup`.
   - Add the secret to Google Authenticator (or generate via `pyotp`), enter the 6-digit code → lands on `/trainer`.
   - Log out and log back in as `coach.vikas` → redirects to `/totp/verify`.

---

## 5. One Thing We'd Still Fix With More Time
- **CSRF Protection:** Add `Flask-WTF` (`CSRFProtect`) tokens to all `POST` forms (`/login`, `/goals`, `/book`, `/trainer/plan`, `/reset`) and enforce `SESSION_COOKIE_SECURE=1` behind HTTPS in production.

---

## 6. 2 MCQs for the Class

1. **Why do we call `session.clear()` right before setting `session["user_id"]` on a successful login?**
   - A) To delete the user's database row
   - B) **To prevent session fixation by issuing a fresh session state after authentication** ✅
   - C) To disable cookies in the browser
   - D) To reset the user's password

2. **Which change fixes SQL Injection (`CWE-89`) in the `/login` route?**
   - A) Switching from `md5` to `sha256`
   - B) **Using parameterised queries (`?` placeholders) instead of string concatenation** ✅
   - C) Hiding the submit button with CSS
   - D) Increasing `LOCKOUT_SECONDS`
