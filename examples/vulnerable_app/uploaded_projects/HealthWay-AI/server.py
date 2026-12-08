import hashlib
import http.server
import json
import os
from dotenv import load_dotenv
load_dotenv()
import secrets
import sqlite3
import time
import email.utils
from datetime import datetime, timezone
from http import cookies
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).parent
DB_PATH = ROOT / "healthway_users.db"
SESSIONS = {}
SESSION_TTL = 60 * 60 * 8
MONGODB_URI = os.getenv("MONGODB_URI", "").strip()
MONGODB_DATABASE = os.getenv("MONGODB_DATABASE", "healthway").strip()

try:
    from pymongo import ASCENDING, MongoClient
except ImportError:
    MongoClient = None

mongo_client = None
mongo_database = None


def mongo_enabled():
    return bool(MONGODB_URI and MongoClient)


def mongo_db():
    global mongo_client, mongo_database
    if not mongo_enabled():
        return None
    if mongo_database is None:
        mongo_client = MongoClient(MONGODB_URI, serverSelectionTimeoutMS=10000, connectTimeoutMS=10000, socketTimeoutMS=10000, tls=True)
        mongo_client.admin.command("ping")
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
    connection = sqlite3.connect(DB_PATH)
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
    connection.commit()
    return connection


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 210000).hex()
    return salt, digest


def json_response(handler, status, payload, extra_headers=None):
    body = json.dumps(payload).encode()
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    for key, value in (extra_headers or {}).items():
        handler.send_header(key, value)
    handler.end_headers()
    handler.wfile.write(body)


def request_body(handler):
    length = int(handler.headers.get("Content-Length", "0"))
    return json.loads(handler.rfile.read(length) or b"{}")


def session_user(handler):
    jar = cookies.SimpleCookie(handler.headers.get("Cookie", ""))
    token_cookie = jar.get("healthway_session_v2") or jar.get("healthway_session")

    token = token_cookie.value.strip() if token_cookie else ""

    if not token:
        token = handler.headers.get("X-HealthWay-Session", "").strip()

    if not token:
        return None

    if mongo_enabled():
        try:
            session = mongo_db().sessions.find_one({"_id": token})
            if not session:
                return None

            expires_at = session.get("expires_at")
            if not expires_at:
                return None

            if expires_at.tzinfo is not None:
                expires_at = expires_at.replace(tzinfo=None)

            if expires_at < datetime.now(timezone.utc).replace(tzinfo=None):
                mongo_db().sessions.delete_one({"_id": token})
                return None

            return session.get("email")
        except Exception:
            return None

    session = SESSIONS.get(token)
    if not session or session["expires"] < time.time():
        SESSIONS.pop(token, None)
        return None

    return session["email"]


def session_cookie(token, max_age=SESSION_TTL):
    expires = email.utils.formatdate(
        time.time() + max_age,
        usegmt=True
    )
    value = (
        f"healthway_session_v2={token}; "
        f"Path=/; "
        f"HttpOnly; "
        f"SameSite=Lax; "
        f"Max-Age={max_age}; "
        f"Expires={expires}"
    )
    return {"Set-Cookie": value}


def public_user(user):
    return {"email": user["email"], "name": user["name"]}


class HealthWayServer(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        blocked_files = {
            ".env",
            "server.py",
            "run_frontend.bat",
            "healthway.db",
        }

        requested_name = self.path.split("?", 1)[0].lstrip("/")

        if requested_name in blocked_files:
            return json_response(self, 404, {"error": "Not found."})

        if self.path == "/api/me":
            email = session_user(self)

            if not email:
                return json_response(self, 200, {
                    "authenticated": False
                })

            if mongo_enabled():
                user = mongo_db().users.find_one(
                    {"email": email},
                    {"_id": 0, "password_hash": 0, "password_salt": 0}
                )

                if not user:
                    return json_response(self, 200, {
                        "authenticated": False
                    })

                return json_response(self, 200, {
                    "authenticated": True,
                    "account": user
                })

            return json_response(self, 200, {
                "authenticated": False
            })

        if self.path == "/api/profile":
            email = session_user(self)

            if not email:
                return json_response(self, 401, {
                    "error": "Authentication required."
                })

            if mongo_enabled():
                profile = mongo_db().profiles.find_one(
                    {"email": email},
                    {"_id": 0}
                )

                return json_response(self, 200, {
                    "profile": profile or {"email": email}
                })

            return json_response(self, 200, {
                "profile": {"email": email}
            })

        return super().do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            data = request_body(self)
        except (json.JSONDecodeError, ValueError):
            return json_response(self, 400, {"error": "Invalid request."})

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
                    connection.execute("INSERT INTO users VALUES (?, ?, ?, ?, datetime('now'))", (email, name, password_hash, salt))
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
            if not user:
                return json_response(self, 401, {"error": "Incorrect email or password."})
            _, password_hash = hash_password(password, user["password_salt"])
            if not secrets.compare_digest(password_hash, user["password_hash"]):
                return json_response(self, 401, {"error": "Incorrect email or password."})
            return self.create_session(user["email"], user["name"])

        if path == "/api/profile" and self.command == "POST":
            email = session_user(self)
            if not email:
                return json_response(self, 401, {"error": "Authentication required."})
            profile = dict(data)
            profile["email"] = email
            profile["updated_at"] = utc_now()
            if mongo_enabled():
                mongo_db().profiles.replace_one({"email": email}, profile, upsert=True)
                return json_response(self, 200, {"profile": profile})
            return json_response(self, 200, {"profile": profile})

        if path == "/api/daily-health":
            email = session_user(self)
            if not email:
                return json_response(self, 401, {"error": "Authentication required."})
            if mongo_enabled():
                record = {"email": email, "created_at": utc_now(), **data}
                mongo_db().daily_health.insert_one(record)
                return json_response(self, 201, {"ok": True})
            return json_response(self, 201, {"ok": True})

        if path == "/api/health-check":
            email = session_user(self)
            if not email:
                return json_response(self, 401, {"error": "Authentication required."})
            if mongo_enabled():
                record = {"email": email, "created_at": utc_now(), **data}
                mongo_db().health_checks.insert_one(record)
                return json_response(self, 201, {"ok": True})
            return json_response(self, 201, {"ok": True})

        if path == "/api/logout":
            jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
            token = jar.get("healthway_session_v2")
            if token:
                if mongo_enabled():
                    try:
                        mongo_db().sessions.delete_one({"_id": token.value})
                    except Exception:
                        pass
                SESSIONS.pop(token.value, None)
            return json_response(self, 200, {"ok": True}, session_cookie("", 0))

        return json_response(self, 404, {"error": "Not found."})

    def create_session(self, email, name):
        token = secrets.token_urlsafe(32)
        expires = time.time() + SESSION_TTL
        SESSIONS[token] = {"email": email, "expires": expires}
    
        if mongo_enabled():
            mongo_db().sessions.insert_one({
                "_id": token,
                "email": email,
                "expires_at": datetime.fromtimestamp(expires, timezone.utc)
            })
    
        headers = session_cookie(token)
        headers["Cache-Control"] = "no-store"
    
        return json_response(
            self,
            200,
            {
                "account": {"email": email, "name": name},
                "sessionToken": token
            },
            headers
        )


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












