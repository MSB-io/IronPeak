# IronPeak Fitness – Member App (Group 6)

**Training application, ITM Secure Application Development course.**
You'll work on this app for the whole subject. Treat it as your company's real product.

## About IronPeak Fitness
IronPeak Fitness runs 3 gyms in Thane and Dombivli with about 2,000 members and 18 personal trainers.
Members use the app to see their plan, read the workout plan their trainer writes, record their goals and any injuries, and book personal training sessions.
Trainers see their assigned members, read their goals and health notes, and update workout plans.
If a member forgets their password, the app sends a one-time password (OTP) by SMS.
A JSON API (`/api/v1/...`) serves the upcoming mobile app.

The app stores phone numbers and health notes (injuries, conditions), which are sensitive personal data under the DPDP Act 2023.

## Run it (5 minutes)
**Mac / Linux (AWS lab):**
```bash
cd G6_IronPeak_Gym
python3 -m venv venv
source venv/bin/activate
python3 -m pip install -r requirements.txt
python3 app.py
```

**Windows (PowerShell):**
```powershell
cd G6_IronPeak_Gym
python -m venv venv
venv\Scripts\activate
python -m pip install -r requirements.txt
python app.py
```
Open **http://127.0.0.1:5050** in your browser.
To reset all data, stop the app (Ctrl+C), delete `gym.db` and start it again.
If port 5050 is busy, choose another: `PORT=5051 python3 app.py` (Mac/Linux) or `$env:PORT=5051; python app.py` (Windows).

> Always use `python -m pip …` rather than plain `pip` – it also works on machines where security policies block `pip.exe`.
> The app only listens on your own machine. Never host it on a public server.

## Test accounts
| Role | Username | Password | Trainer |
|---|---|---|---|
| Member | rahul | Rahul@123 | coach.vikas |
| Member | sneha | Sneha@123 | coach.anjali |
| Trainer | coach.vikas | Trainer@123 | – |

You can also register new member accounts.

## Forgot password
1. Click **Forgot password?** on the sign-in page and enter a username.
2. The app "sends" a 4-digit OTP by SMS. In this training copy there is no real SMS: the message is printed in the terminal window where `app.py` is running.
3. Enter the OTP and a new password.

## Map of the app
| URL | What it does |
|---|---|
| `/login`, `/register`, `/logout` | Sign in, member sign-up, sign out |
| `/forgot`, `POST /reset` | Forgot password: request an OTP, then set a new password |
| `/member` | My plan, workout plan, goals and health notes, book a session |
| `POST /goals` | Save my goals and health notes |
| `POST /book` | Book a personal training session |
| `/trainer` | My members, their goals and health notes, sessions |
| `POST /trainer/plan` | Save a member's workout plan |
| `POST /api/v1/login` | JSON login: `{"username": "...", "password": "..."}` |
| `GET /api/v1/members/<id>` | One member profile (JSON) |

## Files
- `app.py`: all application logic (about 280 lines)
- `templates/`: HTML pages (Jinja2)
- `gym.db`: SQLite database, created on first run

## Ground rules
1. Test only your own copy running on `127.0.0.1`.
2. Keep every change in Git so you can show "before vs after".
3. You may use AI tools, but every team member must be able to explain any line you changed.
