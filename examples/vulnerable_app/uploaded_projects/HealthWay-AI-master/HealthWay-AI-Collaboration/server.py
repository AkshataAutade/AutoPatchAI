import hashlib
import http.server
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http import cookies
from pathlib import Path
from urllib.parse import urlparse
from dotenv import load_dotenv

load_dotenv()

ROOT = Path(__file__).parent
DB_PATH = ROOT / "healthway_users.db"
SESSIONS = {}
SESSION_TTL = 60 * 60 * 8
SESSION_LOCK = threading.Lock()

MONGODB_URI = os.getenv("MONGODB_URI", "").strip()
MONGODB_DATABASE = os.getenv("MONGODB_DATABASE", "healthway").strip()
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()

BLOCKED_FILES = ('.env', '.db', '.py', '.bat', '.gitignore', 'requirements.txt', '.git')

try:
    from pymongo import ASCENDING, MongoClient
except ImportError:
    MongoClient = None

mongo_client = None
mongo_database = None
_mongo_available = None


def mongo_enabled():
    global _mongo_available, mongo_client
    if not (MONGODB_URI and MongoClient):
        return False
    if _mongo_available is not None:
        return _mongo_available
    try:
        try:
            import certifi
            mongo_client = MongoClient(MONGODB_URI, serverSelectionTimeoutMS=2500, tlsCAFile=certifi.where())
        except Exception:
            mongo_client = MongoClient(MONGODB_URI, serverSelectionTimeoutMS=2500)
        mongo_client.admin.command("ping")
        _mongo_available = True
    except Exception as err:
        print(f"[Notice] MongoDB connection not available ({err}). Using local SQLite database.")
        _mongo_available = False
    return _mongo_available


def mongo_db():
    global mongo_client, mongo_database
    if not mongo_enabled():
        return None
    if mongo_database is None:
        mongo_database = mongo_client[MONGODB_DATABASE]
        mongo_database.users.create_index([("email", ASCENDING)], unique=True)
        mongo_database.profiles.create_index([("email", ASCENDING)], unique=True)
        mongo_database.daily_health.create_index([("email", ASCENDING), ("created_at", ASCENDING)])
        mongo_database.health_checks.create_index([("email", ASCENDING), ("created_at", ASCENDING)])
        mongo_database.sessions.create_index([("expires_at", ASCENDING)])
    return mongo_database


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def database():
    connection = sqlite3.connect(DB_PATH, check_same_thread=False)
    connection.row_factory = sqlite3.Row
    connection.execute(
        """CREATE TABLE IF NOT EXISTS users (
            email TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            password_salt TEXT NOT NULL,
            created_at TEXT NOT NULL
        )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS profiles (
            email TEXT PRIMARY KEY,
            data TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS daily_health (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            data TEXT NOT NULL,
            created_at TEXT NOT NULL
        )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS health_checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            data TEXT NOT NULL,
            created_at TEXT NOT NULL
        )"""
    )
    connection.commit()
    return connection


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 210000).hex()
    return salt, digest


def json_response(handler, status, payload, extra_headers=None):
    body = json.dumps(payload, default=str).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    for key, value in (extra_headers or {}).items():
        handler.send_header(key, value)
    handler.end_headers()
    handler.wfile.write(body)


def request_body(handler):
    length = int(handler.headers.get("Content-Length", "0"))
    if length == 0:
        return {}
    return json.loads(handler.rfile.read(length).decode("utf-8") or "{}")


def session_user(handler):
    jar = cookies.SimpleCookie(handler.headers.get("Cookie", ""))
    token = jar.get("healthway_session_v2")
    if not token:
        return None

    if mongo_enabled():
        try:
            session = mongo_db().sessions.find_one({"_id": token.value})
            if not session:
                return None
            if session["expires_at"] < datetime.now(timezone.utc).replace(tzinfo=None):
                mongo_db().sessions.delete_one({"_id": token.value})
                return None
            return session["email"]
        except Exception:
            return None

    with SESSION_LOCK:
        session = SESSIONS.get(token.value)
        if not session or session["expires"] < time.time():
            SESSIONS.pop(token.value, None)
            return None
        return session["email"]


def session_cookie(token, max_age=SESSION_TTL):
    value = f"healthway_session_v2={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}"
    return {"Set-Cookie": value}


def verify_google_token(credential):
    """Verifies a Google ID token with Google's public tokeninfo endpoint."""
    try:
        url = f"https://oauth2.googleapis.com/tokeninfo?id_token={urllib.parse.quote(credential)}"
        req = urllib.request.Request(url, headers={"User-Agent": "HealthWay-AI-Server"})
        with urllib.request.urlopen(req, timeout=5) as response:
            if response.status == 200:
                payload = json.loads(response.read().decode("utf-8"))
                if "email" in payload:
                    return payload
    except Exception as err:
        print(f"[Warning] Google token verification failed: {err}")
    return None


def run_gemini_analysis(context):
    """Invokes Google Gemini API if GEMINI_API_KEY is available."""
    if not GEMINI_API_KEY:
        return None
    try:
        concern = context.get("concern", "")
        profile = context.get("profile", {})
        answers = context.get("answers", [])
        daily = context.get("latestDaily", {})

        system_instruction = (
            "You are HealthWay AI, a medical wellness and triage assistant. "
            "Analyze the patient's reported symptoms and health context carefully. "
            "You must respond ONLY with a valid JSON object matching the requested schema. "
            "Do NOT include markdown formatting like ```json, just the raw JSON string."
        )

        patient_details = f"Patient Name: {profile.get('name', 'Anonymous')}\n"
        if profile.get("age"):
            patient_details += f"Age: {profile.get('age')}\n"
        if profile.get("gender"):
            patient_details += f"Gender: {profile.get('gender')}\n"
        if profile.get("healthArea"):
            patient_details += f"Focus Health Area: {profile.get('healthArea')}\n"

        metrics = f"Recent Sleep: {daily.get('sleep', 'N/A')} hours, Steps: {daily.get('steps', 'N/A')}, Mood: {daily.get('mood', 'N/A')}, Water: {daily.get('water', 'N/A')} glasses\n"
        qa_pairs = "\n".join([f"- Q: {item.get('question')} | A: {item.get('answer')}" for item in answers])

        prompt = f"""
{system_instruction}

Patient Profile:
{patient_details}
Primary Concern: {concern}
Daily Metrics:
{metrics}
Assessment Q&A:
{qa_pairs}

Return a valid JSON object with the following schema:
{{
  "summary": "2-3 sentence clinical summary of the reported symptoms and wellbeing.",
  "urgency": "Self-Care & Monitor" | "Routine Doctor Review" | "Prompt Medical Review" | "Immediate Emergency Attention",
  "insights": [
    {{
      "pattern": "Identified pattern or symptom cluster name",
      "why": ["symptom or observation 1", "symptom or observation 2"],
      "urgency": "Monitor" | "Doctor Review" | "Prompt Medical Review" | "Immediate Care",
      "recommendation": "Clear actionable advice"
    }}
  ],
  "doctorQuestions": [
    "Specific question 1 the patient can ask their doctor",
    "Specific question 2"
  ],
  "lifestyleGuidance": [
    "Evidence-based lifestyle or self-care suggestion 1",
    "Evidence-based lifestyle suggestion 2"
  ],
  "safetyDisclaimer": "HealthWay AI provides health information and triage guidance, not formal medical diagnosis. If you experience severe chest pain, sudden weakness, difficulty breathing, or severe sudden symptoms, seek emergency care immediately."
}}
"""

        # Try gemini-1.5-flash endpoint
        url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key={GEMINI_API_KEY}"
        req_data = json.dumps({
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"}
        }).encode("utf-8")

        req = urllib.request.Request(url, data=req_data, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as response:
            if response.status == 200:
                res_body = json.loads(response.read().decode("utf-8"))
                text = res_body["candidates"][0]["content"]["parts"][0]["text"].strip()
                text = re.sub(r"^```json\s*", "", text)
                text = re.sub(r"\s*```$", "", text)
                parsed = json.loads(text)
                parsed["poweredBy"] = "Gemini AI"
                return parsed
    except Exception as err:
        print(f"[Warning] Gemini AI request failed: {err}. Using clinical rules engine.")
    return None


def run_clinical_analysis_fallback(context):
    """High-accuracy clinical rule engine used as default or when AI is offline."""
    concern = context.get("concern", "").lower()
    answers = context.get("answers", [])
    profile = context.get("profile", {})
    daily = context.get("latestDaily", {})

    all_text = " ".join([concern] + [str(a.get("answer", "")).lower() for a in answers])
    insights = []
    urgency = "Self-Care & Monitor"
    doctor_questions = [
        "How long should I monitor these symptoms before further clinical tests?",
        "Are there any specific warning signs that should prompt an immediate visit?"
    ]
    lifestyle = [
        "Maintain adequate hydration (at least 6-8 glasses of water daily).",
        "Keep a consistent sleep schedule to support natural immune and nervous recovery."
    ]

    # Red flags
    red_flag = bool(re.search(r"chest pain|shortness of breath|severe breath|fainted|fainting|confusion|worst headache|paralysis", all_text))
    if red_flag:
        urgency = "Immediate Emergency Attention"
        insights.append({
            "pattern": "High-Priority Warning Signs",
            "why": ["Potentially severe symptoms reported in assessment"],
            "urgency": "Immediate Care",
            "recommendation": "Please seek prompt or emergency medical care immediately."
        })
        doctor_questions.insert(0, "Should I be evaluated in urgent care or an emergency department right now?")

    # Headaches / Neurological
    if re.search(r"headache|migraine|light sensitiv|nausea", all_text):
        if urgency != "Immediate Emergency Attention":
            urgency = "Routine Doctor Review"
        insights.append({
            "pattern": "Migraine / Neurological Tension Pattern",
            "why": ["Headache, light sensitivity, or tension symptoms reported"],
            "urgency": "Doctor Review",
            "recommendation": "Track potential triggers (sleep deprivation, caffeine, stress) and discuss with a physician."
        })
        doctor_questions.append("Could my headache pattern indicate migraines, tension, or another underlying issue?")
        lifestyle.append("Rest in a dim, quiet room and avoid prolonged digital screen exposure.")

    # Sleep disruption & fatigue
    sleep_val = daily.get("sleep")
    try:
        sleep_hours = float(sleep_val) if sleep_val is not None else 7.0
    except (ValueError, TypeError):
        sleep_hours = 7.0

    if re.search(r"sleep|insomnia|tired|fatigue|waking", all_text) or (sleep_hours > 0 and sleep_hours < 6):
        insights.append({
            "pattern": "Sleep Debt & Fatigue Cluster",
            "why": [f"Sleep disruption noted (logged sleep: {sleep_hours} hrs)"],
            "urgency": "Monitor",
            "recommendation": "Prioritize a calming wind-down routine and avoid caffeine 6 hours before bedtime."
        })
        doctor_questions.append("Would a sleep assessment or lab work for nutrient deficiencies be beneficial?")

    # Viral / flu symptoms
    if re.search(r"fever|cough|sore throat|chills|body ache", all_text):
        if urgency != "Immediate Emergency Attention":
            urgency = "Routine Doctor Review"
        insights.append({
            "pattern": "Viral / Upper Respiratory Pattern",
            "why": ["Fever, throat irritation, or body aches reported"],
            "urgency": "Doctor Review",
            "recommendation": "Rest, hydrate, and monitor your temperature. Seek care if fever persists beyond 3 days."
        })
        doctor_questions.append("Do you recommend testing for influenza, COVID-19, or strep?")

    # Default insight if empty
    if not insights:
        insights.append({
            "pattern": "General Wellness & Symptom Baseline",
            "why": ["No acute high-risk markers identified"],
            "urgency": "Monitor",
            "recommendation": "Continue healthy lifestyle habits and log daily metrics to track trends."
        })

    summary = (
        f"Assessment recorded for {profile.get('name', 'User')}. Primary concern relates to '{concern or 'general wellness'}'. "
        f"Overall assessment urgency level is classified as '{urgency}' with {len(insights)} clinical observation patterns identified."
    )

    return {
        "summary": summary,
        "urgency": urgency,
        "insights": insights,
        "doctorQuestions": doctor_questions,
        "lifestyleGuidance": lifestyle,
        "safetyDisclaimer": "HealthWay AI provides screening guidance and personalized preparation for medical visits, not a formal diagnosis. Always consult a licensed healthcare practitioner for medical diagnosis and treatment.",
        "poweredBy": "HealthWay Clinical Rules Engine"
    }


class HealthWayServer(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        path_lower = path.lower()

        # Security: Deny access to sensitive files and directories
        if any(path_lower.endswith(ext) or f"/{ext}" in path_lower for ext in BLOCKED_FILES) or "/." in path_lower:
            return json_response(self, 403, {"error": "Access denied."})

        if path == "/api/me":
            email = session_user(self)
            if not email:
                return json_response(self, 401, {"authenticated": False})
            if mongo_enabled():
                user = mongo_db().users.find_one({"email": email}, {"_id": 0, "email": 1, "name": 1})
                return json_response(self, 200, {"authenticated": True, "account": user})
            with database() as connection:
                user = connection.execute("SELECT email, name FROM users WHERE email = ?", (email,)).fetchone()
            if not user:
                return json_response(self, 401, {"authenticated": False})
            return json_response(self, 200, {"authenticated": True, "account": dict(user)})

        if path == "/api/profile":
            email = session_user(self)
            if not email:
                return json_response(self, 401, {"error": "Authentication required."})
            if mongo_enabled():
                profile = mongo_db().profiles.find_one({"email": email}, {"_id": 0}) or {"email": email}
                return json_response(self, 200, {"profile": profile})
            with database() as connection:
                row = connection.execute("SELECT data FROM profiles WHERE email = ?", (email,)).fetchone()
                profile = json.loads(row["data"]) if row else {"email": email}
            return json_response(self, 200, {"profile": profile})

        if path == "/api/daily-health":
            email = session_user(self)
            if not email:
                return json_response(self, 401, {"error": "Authentication required."})
            if mongo_enabled():
                records = list(mongo_db().daily_health.find({"email": email}, {"_id": 0}).sort("created_at", -1).limit(30))
                records.reverse()
                return json_response(self, 200, {"daily": records})
            with database() as connection:
                rows = connection.execute("SELECT data FROM daily_health WHERE email = ? ORDER BY id DESC LIMIT 30", (email,)).fetchall()
                records = [json.loads(r["data"]) for r in reversed(rows)]
                return json_response(self, 200, {"daily": records})

        if path == "/api/health-check":
            email = session_user(self)
            if not email:
                return json_response(self, 401, {"error": "Authentication required."})
            if mongo_enabled():
                records = list(mongo_db().health_checks.find({"email": email}, {"_id": 0}).sort("created_at", -1).limit(10))
                records.reverse()
                return json_response(self, 200, {"checks": records})
            with database() as connection:
                rows = connection.execute("SELECT data FROM health_checks WHERE email = ? ORDER BY id DESC LIMIT 10", (email,)).fetchall()
                records = [json.loads(r["data"]) for r in reversed(rows)]
                return json_response(self, 200, {"checks": records})

        return super().do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            data = request_body(self)
        except (json.JSONDecodeError, ValueError):
            return json_response(self, 400, {"error": "Invalid request."})

        if path == "/api/auth/google":
            credential = data.get("credential", "").strip()
            if not credential:
                return json_response(self, 400, {"error": "Missing Google credential."})
            payload = verify_google_token(credential)
            if not payload:
                return json_response(self, 401, {"error": "Invalid Google credential token."})

            email = payload.get("email", "").lower().strip()
            name = payload.get("name", "Google User").strip()
            picture = payload.get("picture", "")

            if not email:
                return json_response(self, 400, {"error": "Google account did not provide an email."})

            # Create or update user in database
            if mongo_enabled():
                mongo_db().users.update_one(
                    {"email": email},
                    {"$set": {"email": email, "name": name, "provider": "Google", "last_login": utc_now()},
                     "$setOnInsert": {"created_at": utc_now()}},
                    upsert=True
                )
                if picture:
                    mongo_db().profiles.update_one(
                        {"email": email},
                        {"$set": {"photo": picture, "email": email, "name": name}},
                        upsert=True
                    )
            else:
                with database() as connection:
                    connection.execute(
                        """INSERT INTO users (email, name, password_hash, password_salt, created_at)
                           VALUES (?, ?, 'oauth-google', 'oauth-google', ?)
                           ON CONFLICT(email) DO UPDATE SET name = excluded.name""",
                        (email, name, utc_now())
                    )
                    if picture:
                        connection.execute(
                            """INSERT INTO profiles (email, data, updated_at)
                               VALUES (?, ?, ?)
                               ON CONFLICT(email) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at""",
                            (email, json.dumps({"email": email, "name": name, "photo": picture}), utc_now())
                        )
            return self.create_session(email, name)

        if path == "/api/register":
            name = str(data.get("name", "")).strip()
            email = str(data.get("email", "")).strip().lower()
            password = str(data.get("password", ""))
            if not name or "@" not in email or len(password) < 8:
                return json_response(self, 400, {"error": "Enter a name, valid email, and password of at least 8 characters."})
            salt, password_hash = hash_password(password)
            if mongo_enabled():
                try:
                    mongo_db().users.insert_one({"email": email, "name": name, "password_hash": password_hash, "password_salt": salt, "created_at": utc_now()})
                except Exception as error:
                    if "duplicate" in str(error).lower() or "e11000" in str(error).lower():
                        return json_response(self, 409, {"error": "An account with this email already exists. Please sign in."})
                    return json_response(self, 503, {"error": f"MongoDB is unavailable: {error}"})
                return self.create_session(email, name)
            try:
                with database() as connection:
                    connection.execute("INSERT INTO users VALUES (?, ?, ?, ?, ?)", (email, name, password_hash, salt, utc_now()))
            except sqlite3.IntegrityError:
                return json_response(self, 409, {"error": "An account with this email already exists. Please sign in."})
            return self.create_session(email, name)

        if path == "/api/login":
            email = str(data.get("email", "")).strip().lower()
            password = str(data.get("password", ""))
            if mongo_enabled():
                user = mongo_db().users.find_one({"email": email})
            else:
                with database() as connection:
                    user = connection.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            if not user or not user.get("password_salt") or user.get("password_salt") == "oauth-google":
                return json_response(self, 401, {"error": "Incorrect email or password. If registered with Google, use Google Sign-in."})
            _, password_hash = hash_password(password, user["password_salt"])
            if not secrets.compare_digest(password_hash, user["password_hash"]):
                return json_response(self, 401, {"error": "Incorrect email or password."})
            return self.create_session(user["email"], user["name"])

        if path == "/api/profile":
            email = session_user(self)
            if not email:
                return json_response(self, 401, {"error": "Authentication required."})
            profile = dict(data)
            profile["email"] = email
            profile["updated_at"] = utc_now()
            if mongo_enabled():
                mongo_db().profiles.replace_one({"email": email}, profile, upsert=True)
            else:
                with database() as connection:
                    connection.execute(
                        """INSERT INTO profiles (email, data, updated_at) VALUES (?, ?, ?)
                           ON CONFLICT(email) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at""",
                        (email, json.dumps(profile), profile["updated_at"])
                    )
            return json_response(self, 200, {"profile": profile})

        if path == "/api/daily-health":
            email = session_user(self)
            if not email:
                return json_response(self, 401, {"error": "Authentication required."})
            record = {"email": email, "created_at": utc_now(), **data}
            if mongo_enabled():
                mongo_db().daily_health.insert_one(record)
            else:
                with database() as connection:
                    connection.execute(
                        "INSERT INTO daily_health (email, data, created_at) VALUES (?, ?, ?)",
                        (email, json.dumps(record), record["created_at"])
                    )
            return json_response(self, 201, {"ok": True})

        if path == "/api/health-check":
            email = session_user(self)
            if not email:
                return json_response(self, 401, {"error": "Authentication required."})
            record = {"email": email, "created_at": utc_now(), **data}
            if mongo_enabled():
                mongo_db().health_checks.insert_one(record)
            else:
                with database() as connection:
                    connection.execute(
                        "INSERT INTO health_checks (email, data, created_at) VALUES (?, ?, ?)",
                        (email, json.dumps(record), record["created_at"])
                    )
            return json_response(self, 201, {"ok": True})

        if path == "/api/ai-analyze":
            email = session_user(self)
            if not email:
                return json_response(self, 401, {"error": "Authentication required."})
            # Run AI analysis (Gemini or clinical fallback)
            result = run_gemini_analysis(data) or run_clinical_analysis_fallback(data)
            return json_response(self, 200, result)

        if path == "/api/logout":
            jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
            token = jar.get("healthway_session_v2")
            if token:
                if mongo_enabled():
                    try:
                        mongo_db().sessions.delete_one({"_id": token.value})
                    except Exception:
                        pass
                with SESSION_LOCK:
                    SESSIONS.pop(token.value, None)
            return json_response(self, 200, {"ok": True}, session_cookie("", 0))

        return json_response(self, 404, {"error": "Not found."})

    def create_session(self, email, name):
        token = secrets.token_urlsafe(32)
        expires = time.time() + SESSION_TTL
        with SESSION_LOCK:
            SESSIONS[token] = {"email": email, "expires": expires}

        if mongo_enabled():
            mongo_db().sessions.insert_one({
                "_id": token,
                "email": email,
                "expires_at": datetime.fromtimestamp(expires, timezone.utc)
            })

        return json_response(self, 200, {"account": {"email": email, "name": name}}, session_cookie(token))

    def log_message(self, format, *args):
        if not urlparse(self.path).path.startswith("/api/"):
            super().log_message(format, *args)


if __name__ == "__main__":
    database().close()
    storage = "MongoDB" if mongo_enabled() else "SQLite fallback (set MONGODB_URI for MongoDB)"
    server = http.server.ThreadingHTTPServer(("localhost", 8000), HealthWayServer)
    print(f"HealthWay AI running at http://localhost:8000 | Storage: {storage}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nHealthWay AI stopped.")
    finally:
        server.server_close()











