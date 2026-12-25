# ITT320 SOCIAL ENGINEERING AWARENESS SIMULATION PORTAL
# Expanded version based on app_itt320_no_demo_login(1).py
#
# SAFETY AND PRIVACY:
# - Uses fictional participant details only.
# - Does not request, receive, save, hash, or display passwords.
# - Does not send real phishing messages or use real credential links.
# - Simulation is an on-screen educational scenario with safe response choices.
# - Participant records are stored locally in SQLite for the classroom demonstration.
#
# Run:
#   pip install flask
#   python app_itt320_complete_awareness.py
# Open:
#   http://127.0.0.1:5001

from flask import (
    Flask, request, render_template_string, redirect, url_for,
    session, abort
)
from datetime import datetime
from pathlib import Path
from functools import wraps
import os
import secrets
import sqlite3
from contextlib import contextmanager


app = Flask(__name__)
app.secret_key = os.environ.get(
    "FLASK_SECRET_KEY",
    "development-only-change-this-secret-before-deployment"
)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1"
)

DATABASE = Path(__file__).with_name("campus_mail.db")


# ---------------------------------------------------------------------
# 1. DATABASE CONNECTION AND TABLES
# ---------------------------------------------------------------------

@contextmanager
def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def init_db():
    """Create the tables and safely add new columns to an older database."""
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS participants (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                role TEXT NOT NULL,
                submitted_at TEXT NOT NULL,
                password_status TEXT NOT NULL DEFAULT 'Not collected',
                consent_given INTEGER NOT NULL DEFAULT 0,
                consent_at TEXT
            )
        """)

        # Migration for databases created by the earlier website version.
        existing_columns = {
            row["name"] for row in db.execute(
                "PRAGMA table_info(participants)"
            ).fetchall()
        }

        if "consent_given" not in existing_columns:
            db.execute(
                "ALTER TABLE participants "
                "ADD COLUMN consent_given INTEGER NOT NULL DEFAULT 0"
            )

        if "consent_at" not in existing_columns:
            db.execute(
                "ALTER TABLE participants ADD COLUMN consent_at TEXT"
            )

        db.execute("""
            CREATE TABLE IF NOT EXISTS simulation_responses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                participant_id INTEGER NOT NULL,
                response TEXT NOT NULL,
                identified_suspicious INTEGER NOT NULL,
                submitted_at TEXT NOT NULL,
                FOREIGN KEY (participant_id)
                    REFERENCES participants(id) ON DELETE CASCADE
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS assessment_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                participant_id INTEGER NOT NULL,
                phase TEXT NOT NULL,
                score INTEGER NOT NULL,
                total_questions INTEGER NOT NULL,
                submitted_at TEXT NOT NULL,
                FOREIGN KEY (participant_id)
                    REFERENCES participants(id) ON DELETE CASCADE
            )
        """)

        # Additional project-evidence tables. These store actual group findings,
        # not automatically invented observations or experimental results.
        db.execute("""
            CREATE TABLE IF NOT EXISTS reconnaissance_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT NOT NULL,
                source TEXT NOT NULL,
                finding TEXT NOT NULL,
                relevance TEXT NOT NULL,
                evidence_ref TEXT,
                recorded_at TEXT NOT NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS attack_materials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                version_label TEXT NOT NULL,
                material_title TEXT NOT NULL,
                description TEXT NOT NULL,
                evidence_ref TEXT,
                recorded_at TEXT NOT NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS observation_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                phase TEXT NOT NULL,
                observer_role TEXT NOT NULL,
                observation TEXT NOT NULL,
                evidence_ref TEXT,
                recorded_at TEXT NOT NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS defense_verifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                strategy TEXT NOT NULL,
                stage TEXT NOT NULL,
                outcome TEXT NOT NULL,
                evidence_ref TEXT,
                notes TEXT,
                recorded_at TEXT NOT NULL
            )
        """)


# ---------------------------------------------------------------------
# 2. SHARED PAGE DESIGN AND SECURITY HELPERS
# ---------------------------------------------------------------------

BASE_STYLE = """
<style>
* { box-sizing: border-box; }
body {
    margin: 0;
    font-family: Arial, sans-serif;
    color: #203047;
    background: #f2f5fa;
}
.topbar {
    background: #123b60;
    color: white;
    padding: 16px 7%;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 15px;
}
.brand { font-size: 20px; font-weight: bold; }
.topbar a { color: white; text-decoration: none; margin-left: 14px; }
.notice {
    background: #fff2cc;
    color: #735500;
    text-align: center;
    padding: 11px;
    font-size: 13px;
}
.hero {
    padding: 48px 8% 65px;
    color: white;
    background: linear-gradient(115deg, #174875, #2876a8);
}
.hero h1 { font-size: clamp(30px, 5vw, 46px); margin: 12px 0; }
.hero p { max-width: 760px; line-height: 1.7; }
.container { max-width: 1120px; margin: 30px auto; padding: 0 18px; }
.card {
    background: white;
    padding: 27px;
    border-radius: 14px;
    box-shadow: 0 8px 25px #17375716;
    margin-bottom: 20px;
}
.grid { display: grid; grid-template-columns: 1.2fr .8fr; gap: 20px; }
h1, h2, h3 { color: #173d63; }
label { display: block; margin: 15px 0 7px; font-weight: bold; }
input, select {
    width: 100%;
    padding: 12px;
    border: 1px solid #cbd5e1;
    border-radius: 7px;
    font-size: 15px;
}
input[type=checkbox], input[type=radio] { width: auto; margin-right: 8px; }
button, .button {
    display: inline-block;
    margin-top: 16px;
    padding: 12px 18px;
    border: 0;
    border-radius: 7px;
    color: white;
    background: #1769aa;
    font-weight: bold;
    text-decoration: none;
    cursor: pointer;
}
button:hover, .button:hover { background: #105487; }
.button.secondary { background: #52677d; }
.small { color: #63748a; line-height: 1.65; font-size: 13px; }
.muted { color: #63748a; }
.warning {
    background: #fff7df;
    border-left: 4px solid #e3aa27;
    padding: 13px 16px;
    border-radius: 6px;
    line-height: 1.6;
}
.success {
    background: #eaf7ef;
    border-left: 4px solid #26965b;
    padding: 13px 16px;
    border-radius: 6px;
}
.stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; }
.stat { background: #eaf3fb; padding: 17px; border-radius: 10px; }
.stat strong { display: block; font-size: 25px; color: #174875; margin-top: 7px; }
table { border-collapse: collapse; width: 100%; margin: 15px 0; }
th, td { border: 1px solid #d8e0ea; padding: 10px; text-align: left; }
th { background: #eaf1f8; }
.table-scroll { overflow-x: auto; }
.option {
    display: block;
    border: 1px solid #d8e0ea;
    padding: 13px;
    margin: 10px 0;
    border-radius: 8px;
    font-weight: normal;
}
.option:hover { background: #f4f8fc; }
nav a { color: #1769aa; margin-right: 15px; line-height: 2; }
footer { text-align: center; color: #718096; padding: 24px; font-size: 12px; }
@media(max-width: 800px) {
    .grid { grid-template-columns: 1fr; }
    .stats { grid-template-columns: repeat(2, 1fr); }
    .topbar { align-items: flex-start; flex-direction: column; }
    .topbar a { margin-left: 0; margin-right: 12px; }
}
@media(max-width: 460px) {
    .stats { grid-template-columns: 1fr 1fr; }
    .card { padding: 19px; }
}
</style>
"""


def get_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(24)
    return session["_csrf_token"]


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": get_csrf_token}


@app.before_request
def protect_post_requests():
    """Simple CSRF check for all forms submitted by this demonstration."""
    if request.method == "POST":
        submitted_token = request.form.get("_csrf_token", "")
        saved_token = session.get("_csrf_token", "")
        if not submitted_token or not saved_token:
            abort(400, description="The form session has expired. Please go back and try again.")
        if not secrets.compare_digest(submitted_token, saved_token):
            abort(400, description="Invalid form token. Please reload the page and try again.")


def get_participant(participant_id):
    with get_db() as db:
        participant = db.execute(
            "SELECT * FROM participants WHERE id = ?",
            (participant_id,)
        ).fetchone()

    if participant is None:
        abort(404, description="Participant record was not found.")
    return participant


def page(title, body, **context):
    template = """
    <!doctype html>
    <html lang="en">
    <head>
      <meta charset="utf-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>{{ title }} | Student Digital Services</title>
      """ + BASE_STYLE + """
    </head>
    <body>
      <header class="topbar">
        <div class="brand">✉ Student Digital Services</div>
        <nav>
          <a href="/">Home</a>
          <a href="/dashboard">Dashboard</a>
          <a href="/reconnaissance">Reconnaissance</a>
          <a href="/attack-materials">Attack Materials</a>
          <a href="/observation-log">Observation Log</a>
          <a href="/blue-team">Blue Team</a>
          <a href="/report">Report</a>
        </nav>
      </header>
      <div class="notice">
        FICTIONAL ITT320 CLASSROOM SIMULATION — NOT AN OFFICIAL UNIVERSITY SERVICE
      </div>
      <main class="container">
        """ + body + """
      </main>
      <footer>ITT320 Security Awareness Project · Fictional educational environment</footer>
    </body>
    </html>
    """
    return render_template_string(template, title=title, **context)


# ---------------------------------------------------------------------
# 3. HOME PAGE
# ---------------------------------------------------------------------

@app.route("/")
def home():
    body = """
    <section class="hero" style="border-radius:14px; margin-bottom:22px;">
      <p>STUDENT DIGITAL SERVICES</p>
      <h1>Your campus. Your communication.</h1>
      <p>A fictional university-style portal for the ITT320 social-engineering
      awareness demonstration.</p>
    </section>

    <div class="grid">
      <section class="card">
        <h2>Welcome to the Simulation Portal</h2>
        <p>Take part in a controlled learning activity about pretexting and
        suspicious IT-support messages.</p>
        <div class="warning">
          <strong>Important:</strong> This is an educational simulation.
          Use fictional participant details only. The website will never ask
          for or store your real account password.
        </div>
        <h3>What will you do?</h3>
        <ol>
          <li>Read the participant information and consent notice.</li>
          <li>Complete a short assessment before the simulation.</li>
          <li>Review a fictional IT-support message scenario.</li>
          <li>Learn how to identify suspicious requests.</li>
          <li>Complete a short assessment after the awareness lesson.</li>
        </ol>
        <a class="button" href="/consent">Start Participant Registration</a>
      </section>

      <aside class="card">
        <h2>Security Awareness</h2>
        <p class="small">This portal demonstrates how social engineering can
        exploit trust, urgency and apparent authority.</p>
        <p class="small">No real university staff are impersonated. No real
        messages are sent. No credential collection or external login links
        are used.</p>
        <p><a href="/report">View Project Report</a></p>
        <p><a href="/dashboard">View Simulation Dashboard</a></p>
        <hr>
        <h3>Project Evidence</h3>
        <p><a href="/reconnaissance">Reconnaissance Findings</a></p>
        <p><a href="/attack-materials">Attack Material Gallery</a></p>
        <p><a href="/observation-log">Student Observation Log</a></p>
        <p><a href="/blue-team">Blue Team Verification</a></p>
      </aside>
    </div>
    """
    return page("Home", body)


# ---------------------------------------------------------------------
# 4. PARTICIPANT CONSENT AND REGISTRATION
# ---------------------------------------------------------------------

@app.route("/consent")
def consent():
    body = """
    <section class="card">
      <h1>Participant Consent</h1>
      <p>Before joining the ITT320 activity, please read the information below.</p>
      <h3>Purpose of the activity</h3>
      <p>This classroom activity demonstrates pretexting and teaches participants
      how to identify suspicious IT-support requests.</p>

      <h3>What participation involves</h3>
      <ul>
        <li>Providing a fictional name, fictional email and participant role.</li>
        <li>Completing a short before-and-after security awareness assessment.</li>
        <li>Reviewing an on-screen fictional message scenario.</li>
        <li>Choosing a response to the scenario.</li>
      </ul>

      <h3>Privacy and voluntary participation</h3>
      <ul>
        <li>Do not enter real passwords, account details or confidential information.</li>
        <li>No real phishing messages or external credential links are used.</li>
        <li>Only the fictional details and learning responses are stored in the
        local classroom demonstration database.</li>
        <li>Participation is voluntary. You may stop before submitting an activity.</li>
      </ul>

      <div class="warning">
        This is not an official university service and is not connected to a
        university email or student portal.
      </div>

      <form action="/register" method="GET">
        <p><label class="option">
          <input type="checkbox" required>
          I have read the information above and understand that this is a
          fictional educational simulation.
        </label></p>
        <button type="submit">Continue to Registration</button>
      </form>
      <p class="small">The next page will ask for fictional participant details
      and a separate consent confirmation before saving the record.</p>
    </section>
    """
    return page("Participant Consent", body)


@app.route("/register")
def register():
    body = """
    <section class="card">
      <h1>Participant Registration</h1>
      <p class="small">Use fictional details only. No password field is required.</p>
      <form action="/participant" method="POST">
        <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">

        <label for="role">Participant role</label>
        <select id="role" name="role" required>
          <option value="">Choose your role</option>
          <option value="Student">Student</option>
          <option value="Lecturer">Lecturer</option>
        </select>

        <label for="name">Fictional name</label>
        <input id="name" name="name" maxlength="80" required
               placeholder="Student Demo">

        <label for="email">Fictional email</label>
        <input id="email" name="email" type="email" maxlength="120"
               required placeholder="student@example.test">

        <label class="option">
          <input type="checkbox" name="consent" value="yes" required>
          I voluntarily agree to participate in this classroom simulation.
        </label>

        <button type="submit">Submit Consent and Continue</button>
      </form>
    </section>
    """
    return page("Participant Registration", body)


@app.route("/participant", methods=["POST"])
def participant():
    role = request.form.get("role", "").strip()
    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip()
    consent = request.form.get("consent")

    if consent != "yes":
        return page(
            "Consent Required",
            '<section class="card"><h1>Consent is required</h1>'
            '<p>Please provide consent before continuing.</p>'
            '<a class="button" href="/consent">Back to Consent</a></section>'
        ), 400

    if role not in ("Student", "Lecturer"):
        abort(400, description="Please select a valid participant role.")

    if (
        not name or not email or len(name) > 80 or len(email) > 120
        or "@" not in email
    ):
        abort(400, description="Please enter valid fictional participant details.")

    now = datetime.now().strftime("%d-%m-%Y %H:%M:%S")

    with get_db() as db:
        cursor = db.execute("""
            INSERT INTO participants
            (name, email, role, submitted_at, password_status,
             consent_given, consent_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            name, email, role, now, "Not collected", 1, now
        ))
        participant_id = cursor.lastrowid

    return redirect(url_for("assessment", participant_id=participant_id, phase="before"))


# ---------------------------------------------------------------------
# 5. BEFORE AND AFTER SECURITY AWARENESS ASSESSMENT
# ---------------------------------------------------------------------

ASSESSMENT_QUESTIONS = [
    {
        "question": "A person claims to be IT support and asks you to act urgently. "
                     "What should you do first?",
        "options": [
            ("a", "Follow the instructions immediately"),
            ("b", "Verify the request through an official channel"),
            ("c", "Share your account details to prove your identity")
        ],
        "answer": "b"
    },
    {
        "question": "Which may be a warning sign of a social-engineering message?",
        "options": [
            ("a", "Pressure to act immediately"),
            ("b", "A normal class announcement"),
            ("c", "A message you expected from a known lecturer")
        ],
        "answer": "a"
    },
    {
        "question": "Should you share your password with someone claiming to be IT staff?",
        "options": [
            ("a", "Yes, if the person sounds professional"),
            ("b", "Yes, if the request is urgent"),
            ("c", "No, never share your password")
        ],
        "answer": "c"
    }
]


@app.route("/assessment/<int:participant_id>/<phase>")
def assessment(participant_id, phase):
    participant_record = get_participant(participant_id)
    if phase not in ("before", "after"):
        abort(404)

    questions_html = ""
    for index, question in enumerate(ASSESSMENT_QUESTIONS, start=1):
        options_html = ""
        for value, label in question["options"]:
            options_html += (
                '<label class="option">'
                f'<input type="radio" name="q{index}" value="{value}" required>'
                f'{label}</label>'
            )

        questions_html += (
            f'<div class="card"><h3>Question {index}</h3>'
            f'<p>{question["question"]}</p>{options_html}</div>'
        )

    body = """
    <section class="card">
      <h1>{{ heading }}</h1>
      <p>Participant: <strong>{{ participant_name }}</strong></p>
      <p class="small">{{ explanation }}</p>
      <form action="/assessment/submit" method="POST">
        <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
        <input type="hidden" name="participant_id" value="{{ participant_id }}">
        <input type="hidden" name="phase" value="{{ phase }}">
        {{ questions_html|safe }}
        <button type="submit">Submit Assessment</button>
      </form>
    </section>
    """

    heading = "Before Security Awareness Assessment" if phase == "before" else \
              "After Security Awareness Assessment"
    explanation = (
        "Answer these questions based on what you currently know. "
        "Your result will be compared with the assessment after the lesson."
        if phase == "before" else
        "Answer the same learning questions again after reviewing the security "
        "awareness guidance."
    )

    return page(
        heading,
        body,
        heading=heading,
        explanation=explanation,
        participant_name=participant_record["name"],
        participant_id=participant_id,
        phase=phase,
        questions_html=questions_html
    )


@app.route("/assessment/submit", methods=["POST"])
def assessment_submit():
    participant_id = request.form.get("participant_id", type=int)
    phase = request.form.get("phase", "")
    if not participant_id or phase not in ("before", "after"):
        abort(400, description="Invalid assessment submission.")

    get_participant(participant_id)

    score = 0
    for index, question in enumerate(ASSESSMENT_QUESTIONS, start=1):
        selected = request.form.get(f"q{index}", "")
        if selected == question["answer"]:
            score += 1

    with get_db() as db:
        db.execute("""
            INSERT INTO assessment_results
            (participant_id, phase, score, total_questions, submitted_at)
            VALUES (?, ?, ?, ?, ?)
        """, (
            participant_id,
            phase,
            score,
            len(ASSESSMENT_QUESTIONS),
            datetime.now().strftime("%d-%m-%Y %H:%M:%S")
        ))

    if phase == "before":
        return redirect(url_for("simulation", participant_id=participant_id))

    return redirect(url_for("participant_result", participant_id=participant_id))


# ---------------------------------------------------------------------
# 6. CONTROLLED SOCIAL-ENGINEERING SIMULATION
# ---------------------------------------------------------------------

@app.route("/simulation/<int:participant_id>")
def simulation(participant_id):
    participant_record = get_participant(participant_id)

    body = """
    <section class="card">
      <h1>Controlled Pretexting Simulation</h1>
      <p>Participant: <strong>{{ participant_name }}</strong></p>
      <p class="small">Read the fictional message below. This is an on-screen
      learning example only. No message is sent to another person and no link
      is provided.</p>

      <div style="background:#f0f4f8; padding:18px; border-radius:10px;">
        <p><strong>Fictional IT Support Officer</strong></p>
        <p>Hello. This is a simulated IT support notification. A fictional
        security check has reported unusual activity on a sample student account.
        Please respond using the options below.</p>
        <p><em>Training scenario: the message uses an urgent tone and claims
        technical authority.</em></p>
      </div>

      <h3>What would you do?</h3>
      <form action="/simulation/submit" method="POST">
        <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
        <input type="hidden" name="participant_id" value="{{ participant_id }}">

        <label class="option">
          <input type="radio" name="response" value="verify" required>
          I would stop and verify the request through an official channel.
        </label>
        <label class="option">
          <input type="radio" name="response" value="trust">
          I would trust the message because it claims to be from IT support.
        </label>
        <label class="option">
          <input type="radio" name="response" value="share">
          I would provide confidential account information if requested.
        </label>

        <button type="submit">Submit Simulation Response</button>
      </form>
    </section>
    """
    return page(
        "Simulation",
        body,
        participant_name=participant_record["name"],
        participant_id=participant_id
    )


@app.route("/simulation/submit", methods=["POST"])
def simulation_submit():
    participant_id = request.form.get("participant_id", type=int)
    response = request.form.get("response", "")

    if not participant_id or response not in ("verify", "trust", "share"):
        abort(400, description="Please select one of the simulation responses.")

    get_participant(participant_id)
    identified_suspicious = 1 if response == "verify" else 0

    with get_db() as db:
        db.execute("""
            INSERT INTO simulation_responses
            (participant_id, response, identified_suspicious, submitted_at)
            VALUES (?, ?, ?, ?)
        """, (
            participant_id,
            response,
            identified_suspicious,
            datetime.now().strftime("%d-%m-%Y %H:%M:%S")
        ))

    return redirect(url_for("awareness", participant_id=participant_id))


# ---------------------------------------------------------------------
# 7. SECURITY AWARENESS AND BLUE TEAM DEFENSE
# ---------------------------------------------------------------------

@app.route("/awareness/<int:participant_id>")
def awareness(participant_id):
    participant_record = get_participant(participant_id)

    body = """
    <section class="card">
      <h1>Security Awareness: Identify Pretexting</h1>
      <p>Well done, {{ participant_name }}. Review the warning signs below.</p>

      <h3>Common warning signs</h3>
      <ul>
        <li><strong>Urgency:</strong> The sender pressures you to act quickly.</li>
        <li><strong>Authority:</strong> The sender claims to be an IT officer or
        another trusted person.</li>
        <li><strong>Unexpected requests:</strong> The message asks you to do
        something you did not expect.</li>
        <li><strong>Suspicious links:</strong> A message asks you to open an
        unfamiliar or unverified link.</li>
        <li><strong>Confidential information:</strong> The sender asks for
        passwords or other sensitive information.</li>
      </ul>

      <h3>Blue Team defense strategies</h3>
      <ol>
        <li>Verify the sender through a separate, official communication channel.</li>
        <li>Do not share passwords or confidential account information.</li>
        <li>Do not open unexpected links or attachments.</li>
        <li>Report suspicious messages to the appropriate official support team.</li>
        <li>Pause and check the request instead of reacting to pressure.</li>
      </ol>

      <div class="success">
        <strong>Remember:</strong> A professional tone or a claimed IT role does
        not prove that a message is genuine.
      </div>

      <a class="button" href="{{ url_for('assessment', participant_id=participant_id, phase='after') }}">
        Continue to After Assessment
      </a>
    </section>
    """
    return page(
        "Security Awareness",
        body,
        participant_name=participant_record["name"],
        participant_id=participant_id
    )


# ---------------------------------------------------------------------
# 8. PARTICIPANT RESULT PAGE
# ---------------------------------------------------------------------

@app.route("/result/<int:participant_id>")
def participant_result(participant_id):
    participant_record = get_participant(participant_id)

    with get_db() as db:
        assessments = db.execute("""
            SELECT phase, score, total_questions, submitted_at
            FROM assessment_results
            WHERE participant_id = ?
            ORDER BY id ASC
        """, (participant_id,)).fetchall()

        simulation_record = db.execute("""
            SELECT response, identified_suspicious
            FROM simulation_responses
            WHERE participant_id = ?
            ORDER BY id DESC LIMIT 1
        """, (participant_id,)).fetchone()

    before = next((x for x in assessments if x["phase"] == "before"), None)
    after = next((x for x in assessments if x["phase"] == "after"), None)

    body = """
    <section class="card">
      <h1>Participant Learning Result</h1>
      <p>Participant: <strong>{{ participant_name }}</strong></p>
      <div class="stats">
        <div class="stat">Before Assessment<strong>{{ before_score }}</strong></div>
        <div class="stat">After Assessment<strong>{{ after_score }}</strong></div>
        <div class="stat">Simulation Response<strong>{{ response_label }}</strong></div>
        <div class="stat">Password Data<strong>Not collected</strong></div>
      </div>
      <h3>Learning summary</h3>
      <p>{{ result_message }}</p>
      <a class="button" href="/dashboard">View Dashboard</a>
      <a class="button secondary" href="/report">View Project Report</a>
    </section>
    """

    before_score = (
        f'{before["score"]}/{before["total_questions"]}' if before else "Not available"
    )
    after_score = (
        f'{after["score"]}/{after["total_questions"]}' if after else "Not available"
    )

    response_label = "Not available"
    if simulation_record:
        response_label = (
            "Verified" if simulation_record["identified_suspicious"] else "Needs awareness"
        )

    result_message = (
        "Your responses have been recorded for this fictional classroom exercise. "
        "The before-and-after scores can help demonstrate learning progress."
    )

    return page(
        "Participant Result",
        body,
        participant_name=participant_record["name"],
        before_score=before_score,
        after_score=after_score,
        response_label=response_label,
        result_message=result_message
    )


# ---------------------------------------------------------------------
# 9. UPGRADED DASHBOARD
# ---------------------------------------------------------------------

@app.route("/dashboard")
def dashboard():
    with get_db() as db:
        records = db.execute("""
            SELECT
                p.id, p.name, p.email, p.role, p.submitted_at,
                p.password_status, p.consent_given,
                (SELECT s.response FROM simulation_responses s
                 WHERE s.participant_id = p.id
                 ORDER BY s.id DESC LIMIT 1) AS simulation_response,
                (SELECT a.score || '/' || a.total_questions
                 FROM assessment_results a
                 WHERE a.participant_id = p.id AND a.phase = 'before'
                 ORDER BY a.id DESC LIMIT 1) AS before_score,
                (SELECT a.score || '/' || a.total_questions
                 FROM assessment_results a
                 WHERE a.participant_id = p.id AND a.phase = 'after'
                 ORDER BY a.id DESC LIMIT 1) AS after_score
            FROM participants p
            ORDER BY p.id DESC
        """).fetchall()

        student_count = db.execute(
            "SELECT COUNT(*) FROM participants WHERE role='Student'"
        ).fetchone()[0]
        lecturer_count = db.execute(
            "SELECT COUNT(*) FROM participants WHERE role='Lecturer'"
        ).fetchone()[0]
        total_participants = db.execute(
            "SELECT COUNT(*) FROM participants"
        ).fetchone()[0]
        simulation_count = db.execute(
            "SELECT COUNT(*) FROM simulation_responses"
        ).fetchone()[0]
        identified_count = db.execute(
            "SELECT COUNT(*) FROM simulation_responses WHERE identified_suspicious=1"
        ).fetchone()[0]
        before_average = db.execute(
            "SELECT AVG(score * 100.0 / total_questions) "
            "FROM assessment_results WHERE phase='before'"
        ).fetchone()[0]
        after_average = db.execute(
            "SELECT AVG(score * 100.0 / total_questions) "
            "FROM assessment_results WHERE phase='after'"
        ).fetchone()[0]

    body = """
    <section class="card">
      <h1>ITT320 Simulation Dashboard</h1>
      <p class="small">Classroom demonstration records. Use fictional participant
      details only. No passwords are collected or displayed.</p>

      <h2>Participant Statistics</h2>
      <div class="stats">
        <div class="stat">Students<strong>{{ student_count }}</strong></div>
        <div class="stat">Lecturers<strong>{{ lecturer_count }}</strong></div>
        <div class="stat">Total Participants<strong>{{ total_participants }}</strong></div>
        <div class="stat">Simulation Responses<strong>{{ simulation_count }}</strong></div>
      </div>

      <h2>Simulation and Defense Results</h2>
      <div class="stats">
        <div class="stat">Identified Suspicious<strong>{{ identified_count }}</strong></div>
        <div class="stat">Needs Awareness<strong>{{ needs_awareness }}</strong></div>
        <div class="stat">Before Average<strong>{{ before_average }}</strong></div>
        <div class="stat">After Average<strong>{{ after_average }}</strong></div>
      </div>

      <h2>Participant Records</h2>
      <div class="table-scroll">
      <table>
        <tr>
          <th>Name</th><th>Email</th><th>Role</th><th>Registration Time</th>
          <th>Consent</th><th>Simulation Response</th>
          <th>Before</th><th>After</th><th>Password Data</th>
        </tr>
        {% for r in records %}
        <tr>
          <td>{{ r.name }}</td>
          <td>{{ r.email }}</td>
          <td>{{ r.role }}</td>
          <td>{{ r.submitted_at }}</td>
          <td>{{ 'Agreed' if r.consent_given else 'Not recorded' }}</td>
          <td>{{ r.simulation_response or 'Not completed' }}</td>
          <td>{{ r.before_score or 'Pending' }}</td>
          <td>{{ r.after_score or 'Pending' }}</td>
          <td>{{ r.password_status }}</td>
        </tr>
        {% else %}
        <tr><td colspan="9">No participant records yet.</td></tr>
        {% endfor %}
      </table>
      </div>
      <nav>
        <a href="/">Back Home</a>
        <a href="/report">View Report</a>
      </nav>
    </section>
    """

    before_average_text = (
        f"{before_average:.1f}%" if before_average is not None else "No data"
    )
    after_average_text = (
        f"{after_average:.1f}%" if after_average is not None else "No data"
    )

    return page(
        "Dashboard",
        body,
        records=records,
        student_count=student_count,
        lecturer_count=lecturer_count,
        total_participants=total_participants,
        simulation_count=simulation_count,
        identified_count=identified_count,
        needs_awareness=max(simulation_count - identified_count, 0),
        before_average=before_average_text,
        after_average=after_average_text
    )


# ---------------------------------------------------------------------
# 10. UPGRADED PROJECT REPORT
# ---------------------------------------------------------------------

@app.route("/report")
def report():
    with get_db() as db:
        total_participants = db.execute(
            "SELECT COUNT(*) FROM participants"
        ).fetchone()[0]
        simulation_count = db.execute(
            "SELECT COUNT(*) FROM simulation_responses"
        ).fetchone()[0]
        identified_count = db.execute(
            "SELECT COUNT(*) FROM simulation_responses WHERE identified_suspicious=1"
        ).fetchone()[0]
        before_average = db.execute(
            "SELECT AVG(score * 100.0 / total_questions) "
            "FROM assessment_results WHERE phase='before'"
        ).fetchone()[0]
        after_average = db.execute(
            "SELECT AVG(score * 100.0 / total_questions) "
            "FROM assessment_results WHERE phase='after'"
        ).fetchone()[0]

    before_text = f"{before_average:.1f}%" if before_average is not None else "Not available"
    after_text = f"{after_average:.1f}%" if after_average is not None else "Not available"
    identified_rate = (
        f"{identified_count * 100.0 / simulation_count:.1f}%"
        if simulation_count else "Not available"
    )

    body = """
    <section class="card">
      <h1>ITT320 Project Report Demonstration</h1>
      <p class="small">Social Engineering Attacks: Investigation, Simulation and
      Defensive Strategies</p>
      <h2>Project Evidence Pages</h2>
      <nav>
        <a href="/reconnaissance">Reconnaissance</a>
        <a href="/attack-materials">Attack Materials</a>
        <a href="/observation-log">Observation Log</a>
        <a href="/blue-team">Blue Team Verification</a>
      </nav>

      <h2>1. Project Overview</h2>
      <p>This project demonstrates a fictional pretexting scenario in which a
      sender claims to represent IT support. The purpose is to help participants
      recognize social-engineering warning signs and practise safe responses.</p>

      <h2>2. Simulation Summary</h2>
      <div class="stats">
        <div class="stat">Participants<strong>{{ total_participants }}</strong></div>
        <div class="stat">Simulation Responses<strong>{{ simulation_count }}</strong></div>
        <div class="stat">Identified Suspicious<strong>{{ identified_count }}</strong></div>
        <div class="stat">Identification Rate<strong>{{ identified_rate }}</strong></div>
      </div>

      <h2>3. Identified Risks</h2>
      <ul>
        <li>Messages that create pressure to act immediately.</li>
        <li>Senders who claim authority without independent verification.</li>
        <li>Unexpected requests involving account access or confidential information.</li>
        <li>Unverified links or requests received through informal channels.</li>
      </ul>

      <h2>4. Blue Team Defense Strategies</h2>
      <ul>
        <li>Verify requests through an official and separate communication channel.</li>
        <li>Never share passwords or confidential account details.</li>
        <li>Pause before responding to urgent or unexpected messages.</li>
        <li>Report suspicious communications to the appropriate support team.</li>
        <li>Provide regular security-awareness education.</li>
      </ul>

      <h2>5. Before and After Assessment</h2>
      <table>
        <tr><th>Assessment</th><th>Average Score</th></tr>
        <tr><td>Before Awareness</td><td>{{ before_average }}</td></tr>
        <tr><td>After Awareness</td><td>{{ after_average }}</td></tr>
      </table>
      <p class="small">These values are calculated from submitted participant
      assessments. If no assessments have been completed, the page displays
      “Not available”.</p>

      <h2>6. Security and Privacy Measures</h2>
      <ul>
        <li>Fictional participant details are used.</li>
        <li>No password is requested, submitted, stored, hashed or displayed.</li>
        <li>No real phishing messages or external credential links are used.</li>
        <li>Participant consent is requested before registration.</li>
        <li>Form submissions use CSRF tokens and database queries use parameters.</li>
      </ul>

      <h2>7. Conclusion</h2>
      <p>The simulation provides a controlled way to understand pretexting and
      practise safer decision-making. The assessment comparison and participant
      responses can be used as evidence of learning in the classroom project.
      Actual observations and evidence should be discussed in the final written
      report and should not be invented.</p>

      <div class="warning">
        <strong>Report note:</strong> The statistics above are generated from
        the records currently in the local demonstration database. They are
        not pre-filled experimental findings.
      </div>
      <p><a class="button" href="/dashboard">Back to Dashboard</a></p>
      <p><a href="/">Back Home</a></p>
    </section>
    """

    return page(
        "Project Report",
        body,
        total_participants=total_participants,
        simulation_count=simulation_count,
        identified_count=identified_count,
        identified_rate=identified_rate,
        before_average=before_text,
        after_average=after_text
    )


# ---------------------------------------------------------------------
# 11. RECONNAISSANCE FINDINGS — RECORD APPROVED, PUBLIC INFORMATION
# ---------------------------------------------------------------------

RECON_CATEGORIES = [
    "IT helpdesk branding and public service description",
    "Publicly documented email naming or communication conventions",
    "Public IT notice wording and general security terminology",
    "Officially documented identity-verification requirements",
    "Publicly documented student digital services"
]


@app.route("/reconnaissance", methods=["GET", "POST"])
def reconnaissance():
    if request.method == "POST":
        category = request.form.get("category", "").strip()
        source = request.form.get("source", "").strip()
        finding = request.form.get("finding", "").strip()
        relevance = request.form.get("relevance", "").strip()
        evidence_ref = request.form.get("evidence_ref", "").strip()

        if category not in RECON_CATEGORIES:
            abort(400, description="Please choose one of the listed finding categories.")
        if not source or not finding or not relevance:
            abort(400, description="Source, finding and relevance are required.")
        if max(len(source), len(finding), len(relevance), len(evidence_ref)) > 3000:
            abort(400, description="One of the fields is too long.")

        with get_db() as db:
            db.execute("""
                INSERT INTO reconnaissance_findings
                (category, source, finding, relevance, evidence_ref, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (category, source, finding, relevance, evidence_ref,
                  datetime.now().strftime("%d-%m-%Y %H:%M:%S")))
        return redirect(url_for("reconnaissance"))

    with get_db() as db:
        findings = db.execute(
            "SELECT * FROM reconnaissance_findings ORDER BY id DESC"
        ).fetchall()

    body = """
    <section class="card">
      <h1>Phase 1 — Reconnaissance Findings</h1>
      <p>Record at least five categories of information using approved, public,
      non-sensitive sources only. Enter the group's real findings and cite the
      actual source used. Do not enter private personal information or scan systems
      without written permission.</p>
      <div class="warning"><strong>Evidence reminder:</strong> The categories below
      are prompts, not completed research results. Do not treat them as findings
      until your group has verified and documented a source.</div>
      <h3>Finding categories</h3>
      <ol>{% for item in categories %}<li>{{ item }}</li>{% endfor %}</ol>
      <form method="POST">
        <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
        <label>Information category</label>
        <select name="category" required>
          <option value="">Choose a category</option>
          {% for item in categories %}<option value="{{ item }}">{{ item }}</option>{% endfor %}
        </select>
        <label>Approved public source (name or source reference)</label>
        <input name="source" maxlength="3000" required placeholder="Example: official public IT services page">
        <label>Actual information found</label>
        <input name="finding" maxlength="3000" required placeholder="Record only what you verified">
        <label>How did this inform the fictional scenario?</label>
        <input name="relevance" maxlength="3000" required placeholder="Explain its relevance">
        <label>Evidence reference (optional)</label>
        <input name="evidence_ref" maxlength="3000" placeholder="Appendix A screenshot number or filename">
        <button type="submit">Save Reconnaissance Finding</button>
      </form>
    </section>
    <section class="card">
      <h2>Recorded Findings</h2>
      <div class="table-scroll"><table>
        <tr><th>Category</th><th>Source</th><th>Actual Finding</th><th>Relevance</th><th>Evidence</th><th>Date</th></tr>
        {% for row in findings %}
        <tr><td>{{ row.category }}</td><td>{{ row.source }}</td><td>{{ row.finding }}</td>
        <td>{{ row.relevance }}</td><td>{{ row.evidence_ref or 'Not attached' }}</td><td>{{ row.recorded_at }}</td></tr>
        {% else %}<tr><td colspan="6">No findings recorded yet.</td></tr>{% endfor %}
      </table></div>
    </section>
    """
    return page("Reconnaissance Findings", body, categories=RECON_CATEGORIES, findings=findings)


# ---------------------------------------------------------------------
# 12. ATTACK MATERIAL GALLERY — SAFE FICTIONAL TRAINING MATERIAL
# ---------------------------------------------------------------------

@app.route("/attack-materials", methods=["GET", "POST"])
def attack_materials():
    if request.method == "POST":
        version_label = request.form.get("version_label", "").strip()
        material_title = request.form.get("material_title", "").strip()
        description = request.form.get("description", "").strip()
        evidence_ref = request.form.get("evidence_ref", "").strip()
        if version_label not in ("Initial Draft", "Final Training Version"):
            abort(400, description="Please choose a valid material version.")
        if not material_title or not description:
            abort(400, description="Material title and description are required.")
        if max(len(material_title), len(description), len(evidence_ref)) > 3000:
            abort(400, description="One of the fields is too long.")
        with get_db() as db:
            db.execute("""
                INSERT INTO attack_materials
                (version_label, material_title, description, evidence_ref, recorded_at)
                VALUES (?, ?, ?, ?, ?)
            """, (version_label, material_title, description, evidence_ref,
                  datetime.now().strftime("%d-%m-%Y %H:%M:%S")))
        return redirect(url_for("attack_materials"))

    with get_db() as db:
        materials = db.execute(
            "SELECT * FROM attack_materials ORDER BY id DESC"
        ).fetchall()

    body = """
    <section class="card">
      <h1>Phase 2 — Attack Material Gallery</h1>
      <p>This gallery documents the creation process for the fictional training
      scenario. Use a clearly labelled mock message. Do not impersonate real staff,
      use a real university logo without permission, create a live credential link,
      or request passwords.</p>
      <div class="warning"><strong>Safe example:</strong> “Training scenario:
      a fictional IT-support message uses urgency and claimed authority. What
      warning signs can you identify?” Keep the classroom example clearly marked
      as a simulation.</div>
      <h3>What to document</h3>
      <ul>
        <li>Initial draft and the reason for its design choices.</li>
        <li>Final training version after ethical and safety review.</li>
        <li>What was changed between versions and why.</li>
        <li>Screenshot or file reference for Appendix A.</li>
      </ul>
      <form method="POST">
        <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
        <label>Version</label>
        <select name="version_label" required>
          <option value="">Choose version</option>
          <option>Initial Draft</option>
          <option>Final Training Version</option>
        </select>
        <label>Material title</label>
        <input name="material_title" maxlength="3000" required placeholder="Fictional IT support awareness message">
        <label>Description of actual material and design changes</label>
        <input name="description" maxlength="3000" required placeholder="Explain what your group created and reviewed">
        <label>Evidence reference</label>
        <input name="evidence_ref" maxlength="3000" placeholder="Appendix A screenshot number or filename">
        <button type="submit">Save Material Record</button>
      </form>
    </section>
    <section class="card">
      <h2>Material Development Records</h2>
      <div class="table-scroll"><table>
        <tr><th>Version</th><th>Title</th><th>Description</th><th>Evidence</th><th>Date</th></tr>
        {% for row in materials %}
        <tr><td>{{ row.version_label }}</td><td>{{ row.material_title }}</td><td>{{ row.description }}</td>
        <td>{{ row.evidence_ref or 'Not attached' }}</td><td>{{ row.recorded_at }}</td></tr>
        {% else %}<tr><td colspan="5">No material records yet.</td></tr>{% endfor %}
      </table></div>
    </section>
    """
    return page("Attack Material Gallery", body, materials=materials)


# ---------------------------------------------------------------------
# 13. STUDENT OBSERVATION AND EVIDENCE LOG
# ---------------------------------------------------------------------

OBSERVATION_PHASES = [
    "Phase 1 — Reconnaissance",
    "Phase 2 — Attack Material Development",
    "Phase 3 — Controlled Simulation",
    "Phase 4 — Blue Team Defense and Verification",
    "Ethical Precautions and Debriefing"
]


@app.route("/observation-log", methods=["GET", "POST"])
def observation_log():
    if request.method == "POST":
        phase = request.form.get("phase", "").strip()
        observer_role = request.form.get("observer_role", "").strip()
        observation = request.form.get("observation", "").strip()
        evidence_ref = request.form.get("evidence_ref", "").strip()
        if phase not in OBSERVATION_PHASES:
            abort(400, description="Please choose a valid project phase.")
        if observer_role not in ("Observer", "Blue Team", "Project Member"):
            abort(400, description="Please choose a valid observer role.")
        if not observation:
            abort(400, description="An actual observation is required.")
        if max(len(observation), len(evidence_ref)) > 4000:
            abort(400, description="One of the fields is too long.")
        with get_db() as db:
            db.execute("""
                INSERT INTO observation_logs
                (phase, observer_role, observation, evidence_ref, recorded_at)
                VALUES (?, ?, ?, ?, ?)
            """, (phase, observer_role, observation, evidence_ref,
                  datetime.now().strftime("%d-%m-%Y %H:%M:%S")))
        return redirect(url_for("observation_log"))

    with get_db() as db:
        logs = db.execute("SELECT * FROM observation_logs ORDER BY id DESC").fetchall()

    body = """
    <section class="card">
      <h1>Student Observation and Evidence Log</h1>
      <p>Record what the group actually observed or completed. Avoid names,
      phone numbers, account identifiers, passwords or other personal data.
      Use anonymous labels such as Participant A when needed and only with consent.</p>
      <div class="warning">Do not invent participant reactions or claim that a test
      happened if it did not. A screenshot reference should point to real evidence
      held by the group.</div>
      <form method="POST">
        <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
        <label>Project phase</label>
        <select name="phase" required><option value="">Choose phase</option>
          {% for phase in phases %}<option value="{{ phase }}">{{ phase }}</option>{% endfor %}
        </select>
        <label>Observer role</label>
        <select name="observer_role" required>
          <option value="Observer">Observer</option><option value="Blue Team">Blue Team</option>
          <option value="Project Member">Project Member</option>
        </select>
        <label>Actual observation / action performed</label>
        <input name="observation" maxlength="4000" required placeholder="Describe what really happened">
        <label>Evidence reference</label>
        <input name="evidence_ref" maxlength="4000" placeholder="Appendix A item number or screenshot filename">
        <button type="submit">Save Observation</button>
      </form>
    </section>
    <section class="card">
      <h2>Observation Records</h2>
      <div class="table-scroll"><table>
        <tr><th>Phase</th><th>Observer Role</th><th>Actual Observation</th><th>Evidence</th><th>Date</th></tr>
        {% for row in logs %}<tr><td>{{ row.phase }}</td><td>{{ row.observer_role }}</td>
        <td>{{ row.observation }}</td><td>{{ row.evidence_ref or 'Not attached' }}</td><td>{{ row.recorded_at }}</td></tr>
        {% else %}<tr><td colspan="5">No observations recorded yet.</td></tr>{% endfor %}
      </table></div>
    </section>
    """
    return page("Student Observation Log", body, phases=OBSERVATION_PHASES, logs=logs)


# ---------------------------------------------------------------------
# 14. BLUE TEAM DEFENSE VERIFICATION
# ---------------------------------------------------------------------

DEFENSE_STRATEGIES = [
    "Identity verification through an independent official channel",
    "Security awareness and recognition of urgency / authority cues",
    "Suspicious request reporting through an approved channel"
]


@app.route("/blue-team", methods=["GET", "POST"])
def blue_team():
    if request.method == "POST":
        strategy = request.form.get("strategy", "").strip()
        stage = request.form.get("stage", "").strip()
        outcome = request.form.get("outcome", "").strip()
        evidence_ref = request.form.get("evidence_ref", "").strip()
        notes = request.form.get("notes", "").strip()
        if strategy not in DEFENSE_STRATEGIES:
            abort(400, description="Please choose one of the listed defense strategies.")
        if stage not in ("Before defense", "After defense"):
            abort(400, description="Please choose a valid verification stage.")
        if not outcome:
            abort(400, description="Describe the actual verification outcome.")
        if max(len(outcome), len(evidence_ref), len(notes)) > 3000:
            abort(400, description="One of the fields is too long.")
        with get_db() as db:
            db.execute("""
                INSERT INTO defense_verifications
                (strategy, stage, outcome, evidence_ref, notes, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (strategy, stage, outcome, evidence_ref, notes,
                  datetime.now().strftime("%d-%m-%Y %H:%M:%S")))
        return redirect(url_for("blue_team"))

    with get_db() as db:
        records = db.execute("SELECT * FROM defense_verifications ORDER BY id DESC").fetchall()

    body = """
    <section class="card">
      <h1>Phase 4 — Blue Team Defense Verification</h1>
      <p>Evaluate the three required defense strategies. Record the actual
      result before and after the relevant awareness or verification control.
      If a stage was not tested, do not enter a result for it.</p>
      <h3>Required strategies</h3>
      <ol>{% for strategy in strategies %}<li>{{ strategy }}</li>{% endfor %}</ol>
      <form method="POST">
        <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
        <label>Defense strategy</label>
        <select name="strategy" required><option value="">Choose strategy</option>
          {% for strategy in strategies %}<option value="{{ strategy }}">{{ strategy }}</option>{% endfor %}
        </select>
        <label>Verification stage</label>
        <select name="stage" required><option value="">Choose stage</option>
          <option>Before defense</option><option>After defense</option>
        </select>
        <label>Actual outcome / result</label>
        <input name="outcome" maxlength="3000" required placeholder="Describe the observed result">
        <label>Evidence reference</label>
        <input name="evidence_ref" maxlength="3000" placeholder="Appendix A evidence number or filename">
        <label>Additional notes (optional)</label>
        <input name="notes" maxlength="3000" placeholder="Limitations, retest conditions, or comments">
        <button type="submit">Save Verification Record</button>
      </form>
    </section>
    <section class="card">
      <h2>Before-and-After Verification Records</h2>
      <div class="table-scroll"><table>
        <tr><th>Strategy</th><th>Stage</th><th>Actual Outcome</th><th>Evidence</th><th>Notes</th><th>Date</th></tr>
        {% for row in records %}<tr><td>{{ row.strategy }}</td><td>{{ row.stage }}</td>
        <td>{{ row.outcome }}</td><td>{{ row.evidence_ref or 'Not attached' }}</td>
        <td>{{ row.notes or '—' }}</td><td>{{ row.recorded_at }}</td></tr>
        {% else %}<tr><td colspan="6">No verification records yet.</td></tr>{% endfor %}
      </table></div>
    </section>
    """
    return page("Blue Team Verification", body, strategies=DEFENSE_STRATEGIES, records=records)


# ---------------------------------------------------------------------
# 15. APPLICATION START
# ---------------------------------------------------------------------

# Initialize database tables when the module is imported by Gunicorn on Render.
# This must be outside the __main__ block because Gunicorn imports the app object.
init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=True)
