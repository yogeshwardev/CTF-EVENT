"""
Kali Linux Cybersecurity Workshop - CTF scoreboard.

Team side : login, challenges, hints (cost points), flag submission, remedy bonus,
            finding upload, live leaderboard.
Admin side: team accounts (single / bulk / printable slips), rounds & challenges,
            live monitor (logins, submissions, solve matrix), review queue,
            point adjustments, announcements, freeze, CSV export, round timers,
            help desk, certificates, server health and backups.
"""
import csv
import hashlib
import hmac
import html
import io
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import tempfile
import threading
import time
from datetime import datetime
from functools import wraps
from zoneinfo import ZoneInfo

from flask import (Flask, Response, abort, flash, g, jsonify, redirect, render_template, request,
                   send_from_directory, session, url_for)
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

import db as store
from db import get_db, get_setting, now, set_setting

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    MAX_CONTENT_LENGTH=10 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SEND_FILE_MAX_AGE_DEFAULT=86400,      # css/js carry a ?v=<hash>, so browsers and Cloudflare may cache them
)
app.teardown_appcontext(store.close_db)

ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
LAB_SECRET = os.environ.get("LAB_SECRET", "")
LAB_USERS = int(os.environ.get("LAB_USERS", "40"))
LAB_HOST = os.environ.get("LAB_HOST", "192.168.56.1")
LAB_SSH_PORT = os.environ.get("LAB_SSH_PORT", "2222")
WEBAPP_PORT = os.environ.get("WEBAPP_PORT", "8081")
SCOREBOARD_PORT = os.environ.get("SCOREBOARD_PORT", "8000")
TZ = ZoneInfo(os.environ.get("TZ", "Asia/Kolkata"))
ONLINE_WINDOW = 120
FINDING_EXT = {".pdf", ".docx", ".doc", ".odt", ".txt", ".md", ".png", ".jpg", ".jpeg"}

if not ADMIN_PASSWORD:
    ADMIN_PASSWORD = secrets.token_urlsafe(12)
    print(f"[!] ADMIN_PASSWORD not set; generated one for this run: {ADMIN_PASSWORD}", flush=True)

store.init_db()


# --------------------------------------------------------------------------- helpers
_CACHE, _CACHE_LOCK = {}, threading.Lock()


def cached(key, ttl, fn):
    """Per-worker cache: however many browsers poll, the work is done once every `ttl` seconds."""
    hit = _CACHE.get(key)
    if hit and hit[0] > time.monotonic():
        return hit[1]
    with _CACHE_LOCK:
        hit = _CACHE.get(key)
        if hit and hit[0] > time.monotonic():
            return hit[1]
        val = fn()
        if len(_CACHE) > 200:
            _CACHE.clear()
        _CACHE[key] = (time.monotonic() + ttl, val)
        return val


_ASSETS = {}


def asset(name):
    """URL of a static file with a content hash, so a new version is picked up at once."""
    if name not in _ASSETS or app.debug:
        with open(os.path.join(app.static_folder, name), "rb") as f:
            _ASSETS[name] = hashlib.md5(f.read()).hexdigest()[:10]
    return url_for("static", filename=name) + "?v=" + _ASSETS[name]


app.jinja_env.globals["asset"] = asset


def wants_json():
    return request.path.startswith(("/api/", "/admin/api/")) or request.headers.get("X-Requested-With") == "fetch"


def event_title():
    return get_setting("event_title", "Kali Linux Cybersecurity Workshop CTF")


def lab_password(user):
    if not LAB_SECRET or not user:
        return ""
    return hmac.new(LAB_SECRET.encode(), user.encode(), hashlib.sha256).hexdigest()[:10]


def gen_password(n=8):
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    return "".join(secrets.choice(alphabet) for _ in range(n))


_TUNNEL_IPS = {"ts": 0.0, "ips": set()}


def tunnel_ips():
    """IP(s) of the Cloudflare tunnel container ('tunnel' in docker-compose), refreshed every minute."""
    if time.time() - _TUNNEL_IPS["ts"] > 60:
        try:
            _TUNNEL_IPS["ips"] = {ai[4][0] for ai in socket.getaddrinfo(os.environ.get("TUNNEL_HOST", "tunnel"), None)}
        except OSError:
            _TUNNEL_IPS["ips"] = set()
        _TUNNEL_IPS["ts"] = time.time()
    return _TUNNEL_IPS["ips"]


def client_ip():
    ip = request.remote_addr or ""
    # Visitors through the Cloudflare tunnel: use the real address Cloudflare reports,
    # but only when the request really came from the tunnel container (cannot be spoofed on the LAN).
    cf = request.headers.get("Cf-Connecting-Ip", "")
    if cf and ip in tunnel_ips():
        return cf[:64]
    return ip


def fmt_time(ts, with_date=False):
    if not ts:
        return "-"
    d = datetime.fromtimestamp(ts, TZ)
    return d.strftime("%d %b %H:%M:%S" if with_date else "%H:%M:%S")


app.jinja_env.filters["t"] = fmt_time

CATEGORY_ICONS = [("terminal", "terminal"), ("linux", "terminal"), ("network", "globe"), ("nmap", "target"), ("service", "server"),
                  ("wireshark", "activity"), ("traffic", "activity"), ("permission", "lock"), ("nikto", "search"), ("recon", "search"),
                  ("gobuster", "folder"), ("burp", "edit"), ("sql", "database"), ("john", "key"), ("hash", "key"),
                  ("timeline", "list"), ("wazuh", "shield"), ("log", "file"), ("report", "file")]
AVATAR_COLORS = ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23", "#9887ef", "#eb6263"]


def cat_icon(category):
    c = (category or "").lower()
    return next((icon for key, icon in CATEGORY_ICONS if key in c), "flag")


def avatar_color(name):
    return AVATAR_COLORS[int(hashlib.md5((name or "").encode()).hexdigest(), 16) % len(AVATAR_COLORS)]


def initials(name):
    parts = [p for p in re.split(r"[\s_-]+", name or "") if p]
    return ("".join(p[0] for p in parts[:2]) or "?").upper()


def human_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


app.jinja_env.filters["caticon"] = cat_icon
app.jinja_env.filters["avatarcolor"] = avatar_color
app.jinja_env.filters["initials"] = initials
app.jinja_env.filters["fromjson"] = json.loads


def substitute(text, team=None):
    repl = {
        "[[LAB_HOST]]": LAB_HOST,
        "[[SSH_PORT]]": LAB_SSH_PORT,
        "[[WEBAPP_URL]]": f"http://{LAB_HOST}:{WEBAPP_PORT}",
        "[[LAB_USER]]": (team["lab_user"] if team and team["lab_user"] else "YOUR_LAB_USERNAME"),
    }
    for k, v in repl.items():
        text = text.replace(k, v)
    return text


def render_md(text, team=None):
    """Tiny, safe markdown: paragraphs, '- ' lists, `code`, ```blocks```, **bold**."""
    text = substitute(text or "", team)
    out, in_list, in_code, code_buf = [], False, False, []
    for raw in text.split("\n"):
        if raw.strip().startswith("```"):
            if in_code:
                out.append("<pre>" + html.escape("\n".join(code_buf)) + "</pre>")
                code_buf, in_code = [], False
            else:
                if in_list:
                    out.append("</ul>")
                    in_list = False
                in_code = True
            continue
        if in_code:
            code_buf.append(raw)
            continue
        line = html.escape(raw)
        line = re.sub(r"`([^`]+)`", r"<code>\1</code>", line)
        line = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", line)
        if line.strip().startswith("- "):
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append("<li>" + line.strip()[2:] + "</li>")
            continue
        if in_list:
            out.append("</ul>")
            in_list = False
        if line.strip():
            out.append("<p>" + line + "</p>")
    if in_list:
        out.append("</ul>")
    if in_code:
        out.append("<pre>" + html.escape("\n".join(code_buf)) + "</pre>")
    return Markup("\n".join(out))


app.jinja_env.filters["md"] = render_md


def normalize_flag(s):
    s = (s or "").strip()
    if not re.match(r"(?i)^flag\{.*\}$", s):
        s = "FLAG{" + s.strip("{}") + "}"
    return s


def flag_matches(chal, submitted):
    sub = normalize_flag(submitted)
    for f in json.loads(chal["flags"] or "[]"):
        f = normalize_flag(f)
        if chal["case_insensitive"]:
            if hmac.compare_digest(f.lower().encode(), sub.lower().encode()):
                return True
        elif hmac.compare_digest(f.encode(), sub.encode()):
            return True
    return False


# --------------------------------------------------------------------------- auth & csrf
def current_team():
    if "team_id" not in session:
        return None
    if "team" not in g:
        g.team = get_db().execute("SELECT * FROM teams WHERE id = ?", (session["team_id"],)).fetchone()
        if g.team is None or g.team["disabled"]:
            session.pop("team_id", None)
            g.team = None
        elif not session.get("sid") or session["sid"] != g.team["active_sid"]:
            # Another device signed in for this team (or an organiser signed this one out).
            row = get_db().execute("SELECT end_reason FROM sessions WHERE sid = ?", (session.get("sid", ""),)).fetchone()
            session.clear()
            session["signed_out"] = row["end_reason"] if row else "again"
            g.team = None
    return g.team


SIGNED_OUT = {"replaced": "Your team signed in on another device, so this one was signed out. Only one device per team can be signed in.",
              "organiser": "An organiser signed this device out. Sign in again to continue.",
              "password": "Your team's password was changed. Sign in with the new one.",
              "again": "Please sign in again."}


def end_sessions(team_id, reason):
    """Sign the team out wherever it is signed in. The caller commits."""
    db = get_db()
    db.execute("UPDATE sessions SET ended_at = ?, end_reason = ? WHERE team_id = ? AND ended_at IS NULL", (now(), reason, team_id))
    db.execute("UPDATE teams SET active_sid = '' WHERE id = ?", (team_id,))


def start_session(team_id):
    """The newest sign-in wins: every earlier device of this team is signed out. The caller commits."""
    end_sessions(team_id, "replaced")
    sid = secrets.token_urlsafe(24)
    db = get_db()
    db.execute("INSERT INTO sessions (team_id, sid, ip, user_agent, at, last_seen) VALUES (?,?,?,?,?,?)",
               (team_id, sid, client_ip(), request.headers.get("User-Agent", "")[:300], now(), now()))
    db.execute("UPDATE teams SET active_sid = ? WHERE id = ?", (sid, team_id))
    return sid


def device_name(ua):
    """'Firefox on Linux' from a user agent string."""
    ua = ua or ""
    browser = next((n for k, n in [("Edg", "Edge"), ("OPR", "Opera"), ("SamsungBrowser", "Samsung Internet"), ("Firefox", "Firefox"), ("Chrome", "Chrome"),
                                   ("CriOS", "Chrome"), ("Safari", "Safari"), ("curl", "curl"), ("python", "Python script")] if k.lower() in ua.lower()), "Unknown browser")
    system = next((n for k, n in [("Android", "Android"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("Windows", "Windows"), ("Mac OS", "Mac"),
                                  ("CrOS", "ChromeOS"), ("Linux", "Linux")] if k in ua), "")
    return browser + (" on " + system if system else "")


app.jinja_env.filters["device"] = device_name


def is_admin():
    return bool(session.get("admin"))


def team_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if not current_team():
            return redirect(url_for("login", next=request.path))
        return f(*a, **kw)
    return wrapper


def admin_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if not is_admin():
            if request.path.startswith("/admin/api"):
                abort(403)
            return redirect(url_for("admin_login"))
        return f(*a, **kw)
    return wrapper


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


def close_expired_rounds():
    """Round timers: any request that arrives after the deadline closes the round first."""
    db = get_db()
    if db.execute("SELECT 1 FROM rounds WHERE state = 'open' AND ends_at <= ?", (now(),)).fetchone():
        db.execute("UPDATE rounds SET state = 'closed', ends_at = NULL WHERE state = 'open' AND ends_at <= ?", (now(),))
        db.commit()


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    if request.endpoint != "static":
        # Everything else depends on who is logged in, so neither Cloudflare nor a shared PC may keep it.
        resp.headers["Cache-Control"] = "private, no-cache" if request.endpoint in ("download", "admin_upload") else "no-store"
    return resp


@app.before_request
def before():
    if request.endpoint in ("static", "healthz"):
        return
    close_expired_rounds()
    if request.method == "POST":
        tok = request.form.get("csrf") or request.headers.get("X-CSRF")
        if not tok or not hmac.compare_digest(tok, session.get("csrf", "")):
            abort(400, "Invalid or missing CSRF token. Reload the page and try again.")
    team = current_team()
    if team and (not team["last_seen"] or now() - team["last_seen"] > 20):
        db = get_db()
        db.execute("UPDATE teams SET last_seen = ?, last_ip = ? WHERE id = ?", (now(), client_ip(), team["id"]))
        db.execute("UPDATE sessions SET last_seen = ?, ip = ? WHERE sid = ?", (now(), client_ip(), session["sid"]))
        db.commit()


@app.context_processor
def inject():
    extra = {}
    if is_admin():
        extra["pending_reviews"] = get_db().execute("SELECT COUNT(*) FROM reviews WHERE status = 'pending'").fetchone()[0]
        extra["open_tickets"] = get_db().execute("SELECT COUNT(*) FROM tickets WHERE status = 'open'").fetchone()[0]
        extra["open_certs"] = pending_certs()
    elif current_team():
        extra["nav_rounds"] = visible_rounds()
        extra["team_points"] = team_score(current_team()["id"])
        extra["unread_help"] = unread_help(current_team()["id"])
    return {**extra, "team": current_team(), "admin": is_admin(), "event_title": event_title(),
            "lab_host": LAB_HOST, "ssh_port": LAB_SSH_PORT, "webapp_url": f"http://{LAB_HOST}:{WEBAPP_PORT}"}


# --------------------------------------------------------------------------- scoring
def score_events(until=None, round_id=None, include_hidden=False):
    """All point events as (team_id, at, points, label), optionally limited to one round / up to a time."""
    db = get_db()
    rclause = " AND c.round_id = :rid" if round_id else ""
    params = {"rid": round_id, "until": until or 1e18}
    ev = []
    for r in db.execute(f"SELECT s.team_id, s.at, c.points, c.title FROM solves s JOIN challenges c ON c.id = s.challenge_id"
                        f" WHERE c.kind = 'flag' AND s.at <= :until{rclause}", params):
        ev.append((r["team_id"], r["at"], r["points"], "Solved " + r["title"]))
    for r in db.execute(f"SELECT v.team_id, v.graded_at, v.awarded, v.kind, c.title FROM reviews v JOIN challenges c ON c.id = v.challenge_id"
                        f" WHERE v.status = 'graded' AND v.awarded != 0 AND v.graded_at <= :until{rclause}", params):
        ev.append((r["team_id"], r["graded_at"], r["awarded"], ("Remedy bonus: " if r["kind"] == "remedy" else "Finding: ") + r["title"]))
    for r in db.execute(f"SELECT u.team_id, u.at, h.cost, c.title FROM hint_unlocks u JOIN hints h ON h.id = u.hint_id"
                        f" JOIN challenges c ON c.id = h.challenge_id WHERE u.at <= :until{rclause}", params):
        ev.append((r["team_id"], r["at"], -r["cost"], "Hint: " + r["title"]))
    aclause = " AND a.round_id = :rid" if round_id else ""
    for r in db.execute(f"SELECT a.team_id, a.at, a.points, a.reason FROM adjustments a WHERE a.at <= :until{aclause}", params):
        ev.append((r["team_id"], r["at"], r["points"], "Adjustment: " + (r["reason"] or "")))
    ev.sort(key=lambda e: e[1])
    return ev


def leaderboard(until=None, round_id=None, include_hidden=False):
    db = get_db()
    q = "SELECT id, name, members, last_seen FROM teams WHERE disabled = 0" + ("" if include_hidden else " AND hidden = 0")
    teams = {r["id"]: {"id": r["id"], "name": r["name"], "members": r["members"], "score": 0, "solves": 0,
                       "last": 0, "last_seen": r["last_seen"]} for r in db.execute(q)}
    for tid, at, pts, label in score_events(until, round_id):
        if tid in teams:
            teams[tid]["score"] += pts
            if pts > 0:
                teams[tid]["last"] = at
                if label.startswith("Solved"):
                    teams[tid]["solves"] += 1
    rows = sorted(teams.values(), key=lambda t: (-t["score"], t["last"] or 1e18, t["name"].lower()))
    rank, prev = 0, None
    for i, t in enumerate(rows):
        key = (t["score"], t["last"])
        if key != prev:
            rank = i + 1
        t["rank"], prev = rank, key
    return rows


def timeline(board, until=None, round_id=None, top=8):
    ids = [t["id"] for t in board[:top] if t["score"] != 0]
    series = {tid: [] for tid in ids}
    totals = {tid: 0 for tid in ids}
    for tid, at, pts, _ in score_events(until, round_id):
        if tid in series:
            totals[tid] += pts
            series[tid].append([at, totals[tid]])
    names = {t["id"]: t["name"] for t in board}
    return [{"id": tid, "name": names[tid], "points": series[tid]} for tid in ids]


def freeze_at():
    v = get_setting("freeze_at", "")
    return float(v) if v else None


# --------------------------------------------------------------------------- team pages
@app.route("/")
def index():
    if is_admin() and not current_team():
        return redirect(url_for("admin_dashboard"))
    return redirect(url_for("challenges") if current_team() else url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        pw = request.form.get("password", "")
        db = get_db()
        fails = db.execute("SELECT COUNT(*) FROM logins WHERE at > ? AND success = 0 AND ip = ? AND name_tried = ? COLLATE NOCASE",
                           (now() - 60, client_ip(), name[:80])).fetchone()[0]
        if fails >= 20:         # generous: a whole classroom can share one public address
            flash("Too many wrong passwords for this team. Wait a minute, then try again.", "error")
            return render_template("login.html", **login_info()), 429
        t = db.execute("SELECT * FROM teams WHERE name = ?", (name,)).fetchone()
        ok = bool(t and not t["disabled"] and check_password_hash(t["password_hash"], pw))
        db.execute("INSERT INTO logins (team_id, name_tried, success, ip, user_agent, at) VALUES (?,?,?,?,?,?)",
                   (t["id"] if t else None, name[:80], 1 if ok else 0, client_ip(), request.headers.get("User-Agent", "")[:200], now()))
        sid = start_session(t["id"]) if ok else None
        db.commit()
        if ok:
            session.clear()
            session["team_id"] = t["id"]
            session["sid"] = sid
            session.permanent = True
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("challenges"))
        if t and t["disabled"]:
            flash("This team account is disabled. Ask an organiser.", "error")
        else:
            flash("Wrong team name or password.", "error")
    reason = session.pop("signed_out", None)
    return render_template("login.html", signed_out=SIGNED_OUT.get(reason), **login_info())


def login_info():
    """Live numbers for the login page."""
    def build():
        db = get_db()
        return {"nteams": db.execute("SELECT COUNT(*) FROM teams WHERE hidden = 0 AND disabled = 0").fetchone()[0],
                "nsolves": db.execute("SELECT COUNT(*) FROM solves s JOIN teams t ON t.id = s.team_id WHERE t.hidden = 0 AND s.at <= ?",
                                      (freeze_at() or 1e18,)).fetchone()[0],
                "lrounds": [dict(r) for r in visible_rounds()]}
    return cached("login_info", 3, build)


@app.route("/logout")
def logout():
    if current_team():
        end_sessions(current_team()["id"], "logout")
        get_db().commit()
    session.clear()
    return redirect(url_for("login"))


def visible_rounds():
    return get_db().execute("SELECT * FROM rounds WHERE state != 'hidden' ORDER BY position, id").fetchall()


def team_score(team_id):
    """One team's exact score with indexed look-ups (runs on every page, so it must stay cheap)."""
    return get_db().execute(
        "SELECT (SELECT COALESCE(SUM(c.points), 0) FROM solves s JOIN challenges c ON c.id = s.challenge_id WHERE s.team_id = :t AND c.kind = 'flag')"
        " + (SELECT COALESCE(SUM(awarded), 0) FROM reviews WHERE team_id = :t AND status = 'graded')"
        " - (SELECT COALESCE(SUM(h.cost), 0) FROM hint_unlocks u JOIN hints h ON h.id = u.hint_id WHERE u.team_id = :t)"
        " + (SELECT COALESCE(SUM(points), 0) FROM adjustments WHERE team_id = :t)", {"t": team_id}).fetchone()[0]


def unread_help(team_id):
    return get_db().execute("SELECT COUNT(*) FROM tickets WHERE team_id = ? AND seen = 0", (team_id,)).fetchone()[0]


def public_board():
    """Leaderboard as teams may see it (stops at the freeze time)."""
    fz = freeze_at()
    return cached(("board", fz), 2, lambda: leaderboard(until=fz))


def recent_activity(until=None, limit=14):
    """Latest captures on visible rounds, newest first, with first bloods marked."""
    rows = get_db().execute(
        "SELECT s.at, t.name AS team, c.title AS chal, c.points,"
        " NOT EXISTS (SELECT 1 FROM solves s2 JOIN teams t2 ON t2.id = s2.team_id WHERE s2.challenge_id = s.challenge_id"
        "             AND t2.hidden = 0 AND s2.id != s.id AND (s2.at < s.at OR (s2.at = s.at AND s2.id < s.id))) AS first"
        " FROM solves s JOIN teams t ON t.id = s.team_id JOIN challenges c ON c.id = s.challenge_id JOIN rounds r ON r.id = c.round_id"
        " WHERE t.hidden = 0 AND t.disabled = 0 AND r.state != 'hidden' AND c.visible = 1 AND s.at <= ? ORDER BY s.at DESC LIMIT ?",
        (until or 1e18, limit)).fetchall()
    return [{"at": fmt_time(r["at"]), "team": r["team"], "chal": r["chal"], "points": r["points"], "first": bool(r["first"]),
             "color": avatar_color(r["team"]), "initials": initials(r["team"])} for r in rows]


def team_badges(team_id):
    """Achievements, worked out from what the team has done (nothing stored, nothing to reset)."""
    db = get_db()
    solves = db.execute("SELECT s.at, s.challenge_id, c.round_id FROM solves s JOIN challenges c ON c.id = s.challenge_id WHERE s.team_id = ? ORDER BY s.at",
                        (team_id,)).fetchall()
    n = len(solves)
    wrong = db.execute("SELECT COUNT(*) FROM submissions WHERE team_id = ? AND correct = 0", (team_id,)).fetchone()[0]
    hints = db.execute("SELECT COUNT(*) FROM hint_unlocks WHERE team_id = ?", (team_id,)).fetchone()[0]
    bloods = db.execute("SELECT COUNT(*) FROM solves s WHERE s.team_id = ? AND NOT EXISTS (SELECT 1 FROM solves o JOIN teams t ON t.id = o.team_id"
                        " WHERE o.challenge_id = s.challenge_id AND o.team_id != s.team_id AND t.hidden = 0 AND o.at < s.at)", (team_id,)).fetchone()[0]
    need = {r["round_id"]: r["n"] for r in db.execute("SELECT round_id, COUNT(*) n FROM challenges WHERE kind = 'flag' AND visible = 1 GROUP BY round_id")}
    done = {}
    for s in solves:
        done[s["round_id"]] = done.get(s["round_id"], 0) + 1
    sweeps = sum(1 for r, k in done.items() if need.get(r) and k >= need[r])
    fast = any(solves[i + 2]["at"] - solves[i]["at"] <= 600 for i in range(n - 2))
    remedy = db.execute("SELECT COUNT(*) FROM reviews WHERE team_id = ? AND kind = 'remedy' AND status = 'graded' AND awarded = max_points", (team_id,)).fetchone()[0]
    report = db.execute("SELECT COUNT(*) FROM reviews WHERE team_id = ? AND kind = 'finding' AND status = 'graded' AND awarded >= 0.75 * max_points",
                        (team_id,)).fetchone()[0]
    return [
        {"icon": "flag", "name": "First capture", "how": "Capture your first flag", "got": n >= 1},
        {"icon": "zap", "name": "First blood" + (f" x{bloods}" if bloods > 1 else ""), "how": "Be the first team to solve a challenge", "got": bloods >= 1},
        {"icon": "clock", "name": "On a roll", "how": "Three flags within ten minutes", "got": fast},
        {"icon": "target", "name": "Sharpshooter", "how": "Three or more flags without one wrong try", "got": n >= 3 and wrong == 0},
        {"icon": "bulb", "name": "No help needed", "how": "Five flags without unlocking a hint", "got": n >= 5 and hints == 0},
        {"icon": "layers", "name": "Clean sweep", "how": "Every flag in one round", "got": sweeps >= 1},
        {"icon": "shield", "name": "Fixer", "how": "Full marks for a remedy", "got": remedy >= 1},
        {"icon": "file", "name": "Reporter", "how": "15 or more out of 20 for the finding", "got": report >= 1},
    ]


@app.route("/challenges")
@team_required
def challenges():
    db = get_db()
    team = current_team()
    rounds = visible_rounds()
    solved = {r["challenge_id"] for r in db.execute("SELECT challenge_id FROM solves WHERE team_id = ?", (team["id"],))}
    reviews = {(r["challenge_id"], r["kind"]): r for r in db.execute("SELECT * FROM reviews WHERE team_id = ?", (team["id"],))}
    counts = {r["challenge_id"]: r["n"] for r in db.execute(
        "SELECT s.challenge_id, COUNT(*) n FROM solves s JOIN teams t ON t.id = s.team_id WHERE t.hidden = 0 GROUP BY s.challenge_id")}
    data = []
    for r in rounds:
        chals = db.execute("SELECT * FROM challenges WHERE round_id = ? AND visible = 1 ORDER BY position, id", (r["id"],)).fetchall()
        data.append((r, chals))
    nextup = next((c for r, chals in data if r["state"] == "open" for c in chals
                   if c["id"] not in solved and (c["id"], "finding") not in reviews), None)
    board = public_board()
    rank = next((t["rank"] for t in board if t["id"] == team["id"]), None)
    return render_template("challenges.html", data=data, solved=solved, reviews=reviews, counts=counts, nextup=nextup,
                           score=team_score(team["id"]), rank=rank, nteams=len(board))


def load_challenge_for_team(cid):
    c = get_db().execute("SELECT c.*, r.state AS round_state, r.name AS round_name, r.ends_at AS ends_at FROM challenges c JOIN rounds r ON r.id = c.round_id"
                         " WHERE c.id = ?", (cid,)).fetchone()
    if not c or c["round_state"] == "hidden" or not c["visible"]:
        abort(404)
    return c


@app.route("/challenge/<int:cid>")
@team_required
def challenge(cid):
    db = get_db()
    team = current_team()
    c = load_challenge_for_team(cid)
    hints = db.execute("SELECT h.*, (SELECT 1 FROM hint_unlocks u WHERE u.hint_id = h.id AND u.team_id = ?) AS unlocked"
                       " FROM hints h WHERE h.challenge_id = ? ORDER BY position, id", (team["id"], cid)).fetchall()
    solve = db.execute("SELECT * FROM solves WHERE team_id = ? AND challenge_id = ?", (team["id"], cid)).fetchone()
    reviews = {r["kind"]: r for r in db.execute("SELECT * FROM reviews WHERE team_id = ? AND challenge_id = ?", (team["id"], cid))}
    first = db.execute("SELECT t.name, s.at FROM solves s JOIN teams t ON t.id = s.team_id WHERE s.challenge_id = ? AND t.hidden = 0"
                       " ORDER BY s.at LIMIT 1", (cid,)).fetchone()
    nsolves = db.execute("SELECT COUNT(*) FROM solves s JOIN teams t ON t.id = s.team_id WHERE s.challenge_id = ? AND t.hidden = 0",
                         (cid,)).fetchone()[0]
    files = []
    for f in json.loads(c["files"] or "[]"):
        p = os.path.join(store.FILES_DIR, f)
        files.append((f, human_size(os.path.getsize(p)) if os.path.exists(p) else "missing"))
    nteams = db.execute("SELECT COUNT(*) FROM teams WHERE hidden = 0 AND disabled = 0").fetchone()[0]
    solvers = db.execute("SELECT t.name, s.at FROM solves s JOIN teams t ON t.id = s.team_id WHERE s.challenge_id = ? AND t.hidden = 0 AND s.at <= ?"
                         " ORDER BY s.at LIMIT 8", (cid, freeze_at() or 1e18)).fetchall()
    tries = db.execute("SELECT submitted, correct, at FROM submissions WHERE team_id = ? AND challenge_id = ? ORDER BY id DESC LIMIT 6",
                       (team["id"], cid)).fetchall()
    sib = [r["id"] for r in db.execute("SELECT id FROM challenges WHERE round_id = ? AND visible = 1 ORDER BY position, id", (c["round_id"],))]
    i = sib.index(cid)
    return render_template("challenge.html", c=c, hints=hints, solve=solve, reviews=reviews, first=first, nsolves=nsolves,
                           files=files, nteams=nteams, solvers=solvers, tries=tries, pos=i + 1, total_in_round=len(sib),
                           prev_id=sib[i - 1] if i else None, next_id=sib[i + 1] if i + 1 < len(sib) else None)


def round_open_or_flash(c):
    if c["round_state"] != "open":
        flash("This round is closed for submissions.", "error")
        return False
    return True


@app.route("/challenge/<int:cid>/submit", methods=["POST"])
@team_required
def submit(cid):
    db = get_db()
    team = current_team()
    c = load_challenge_for_team(cid)

    def answer(result, msg, cat, points=0):
        if wants_json():
            return jsonify({"result": result, "message": msg, "points": points, "score": team_score(team["id"])})
        flash(msg, cat)
        return redirect(url_for("challenge", cid=cid))

    if c["kind"] != "flag":
        abort(400)
    if c["round_state"] != "open":
        return answer("closed", "This round is closed for submissions.", "error")
    if db.execute("SELECT 1 FROM solves WHERE team_id = ? AND challenge_id = ?", (team["id"], cid)).fetchone():
        return answer("already", "You already solved this one.", "info")
    wrong = db.execute("SELECT COUNT(*) FROM submissions WHERE team_id = ? AND correct = 0 AND at > ?",
                       (team["id"], now() - 60)).fetchone()[0]
    if wrong >= 10:
        return answer("slow", "Too many attempts. Wait a minute before trying again (brute forcing the scoreboard is not allowed).", "error")
    flag = request.form.get("flag", "")[:200]
    correct = flag_matches(c, flag)
    db.execute("INSERT INTO submissions (team_id, challenge_id, submitted, correct, at, ip) VALUES (?,?,?,?,?,?)",
               (team["id"], cid, flag, 1 if correct else 0, now(), client_ip()))
    if correct:
        db.execute("INSERT OR IGNORE INTO solves (team_id, challenge_id, at) VALUES (?,?,?)", (team["id"], cid, now()))
    db.commit()
    if correct:
        return answer("correct", f"Correct! +{c['points']} points.", "success", c["points"])
    left = max(0, 9 - wrong)
    return answer("wrong", f"Not quite. Check the format: FLAG{{...}} ({left} {'try' if left == 1 else 'tries'} left this minute)", "error")


@app.route("/challenge/<int:cid>/hint/<int:hid>", methods=["POST"])
@team_required
def unlock_hint(cid, hid):
    db = get_db()
    team = current_team()
    c = load_challenge_for_team(cid)
    if not round_open_or_flash(c):
        return redirect(url_for("challenge", cid=cid))
    h = db.execute("SELECT * FROM hints WHERE id = ? AND challenge_id = ?", (hid, cid)).fetchone()
    if not h:
        abort(404)
    db.execute("INSERT OR IGNORE INTO hint_unlocks (team_id, hint_id, at) VALUES (?,?,?)", (team["id"], hid, now()))
    db.commit()
    return redirect(url_for("challenge", cid=cid) + "#hints")


@app.route("/challenge/<int:cid>/review", methods=["POST"])
@team_required
def submit_review(cid):
    """Remedy bonus (after solving a flag challenge) or a written finding (manual challenge)."""
    db = get_db()
    team = current_team()
    c = load_challenge_for_team(cid)
    back = redirect(url_for("challenge", cid=cid))
    if not round_open_or_flash(c):
        return back
    kind = "finding" if c["kind"] == "manual" else "remedy"
    if kind == "remedy":
        if c["bonus_points"] <= 0:
            abort(400)
        if not db.execute("SELECT 1 FROM solves WHERE team_id = ? AND challenge_id = ?", (team["id"], cid)).fetchone():
            flash("Solve the challenge first, then state the remedy.", "error")
            return back
    existing = db.execute("SELECT * FROM reviews WHERE team_id = ? AND challenge_id = ? AND kind = ?", (team["id"], cid, kind)).fetchone()
    if existing and existing["status"] == "graded":
        flash("This has already been graded.", "info")
        return back
    text = request.form.get("text", "").strip()[:20000]
    filename = existing["filename"] if existing else ""
    orig = existing["orig_filename"] if existing else ""
    up = request.files.get("file")
    if up and up.filename:
        ext = os.path.splitext(up.filename)[1].lower()
        if kind != "finding" or ext not in FINDING_EXT:
            flash("File type not allowed. Use PDF, DOCX, ODT, TXT, MD, PNG or JPG.", "error")
            return back
        filename = f"team{team['id']}_chal{cid}_{secrets.token_hex(4)}{ext}"
        orig = secure_filename(up.filename) or ("finding" + ext)
        up.save(os.path.join(store.UPLOADS_DIR, filename))
    if not text and not filename:
        flash("Write something (or attach a file) before submitting.", "error")
        return back
    maxp = c["points"] if kind == "finding" else c["bonus_points"]
    db.execute("INSERT INTO reviews (team_id, challenge_id, kind, text, filename, orig_filename, status, max_points, at)"
               " VALUES (?,?,?,?,?,?, 'pending', ?, ?) ON CONFLICT(team_id, challenge_id, kind) DO UPDATE SET"
               " text = excluded.text, filename = excluded.filename, orig_filename = excluded.orig_filename, at = excluded.at",
               (team["id"], cid, kind, text, filename, orig, maxp, now()))
    db.commit()
    flash("Submitted! An organiser will review it shortly.", "success")
    return back


@app.route("/files/<path:name>")
def download(name):
    if not (current_team() or is_admin()):
        abort(403)
    if not is_admin():
        ok = False
        for c in get_db().execute("SELECT c.files FROM challenges c JOIN rounds r ON r.id = c.round_id WHERE r.state != 'hidden' AND c.visible = 1"):
            if name in json.loads(c["files"] or "[]"):
                ok = True
                break
        if not ok:
            abort(404)
    return send_from_directory(store.FILES_DIR, name, as_attachment=True)


@app.route("/team")
@team_required
def team_page():
    team = current_team()
    events = [e for e in score_events() if e[0] == team["id"]]
    return render_template("team.html", events=events, total=sum(e[2] for e in events), lab_pw=lab_password(team["lab_user"]),
                           badges=team_badges(team["id"]), certs=get_setting("certificates") == "1", cert=cert_status(team["id"]))


@app.route("/guide")
def guide():
    team = current_team()
    if not team and not is_admin():
        return redirect(url_for("login", next=request.path))
    return render_template("guide.html", lab_pw=lab_password(team["lab_user"]) if team else "")


@app.route("/help", methods=["GET", "POST"])
@team_required
def help_desk():
    db = get_db()
    team = current_team()
    if request.method == "POST":
        msg = request.form.get("message", "").strip()[:1000]
        cid = request.form.get("challenge_id", type=int)
        if cid and not db.execute("SELECT 1 FROM challenges c JOIN rounds r ON r.id = c.round_id WHERE c.id = ? AND c.visible = 1 AND r.state != 'hidden'",
                                  (cid,)).fetchone():
            cid = None
        waiting = db.execute("SELECT COUNT(*) FROM tickets WHERE team_id = ? AND status = 'open'", (team["id"],)).fetchone()[0]
        if not msg:
            flash("Write your question first.", "error")
        elif waiting >= 5:
            flash("You already have 5 questions waiting. An organiser will answer them soon.", "error")
        else:
            db.execute("INSERT INTO tickets (team_id, challenge_id, message, at) VALUES (?,?,?,?)", (team["id"], cid or None, msg, now()))
            db.commit()
            flash("Sent. The reply will appear here, and a dot shows on Help when it arrives.", "success")
        return redirect(url_for("help_desk"))
    rows = db.execute("SELECT k.*, c.title AS chal FROM tickets k LEFT JOIN challenges c ON c.id = k.challenge_id WHERE k.team_id = ? ORDER BY k.id DESC",
                      (team["id"],)).fetchall()
    if any(not r["seen"] for r in rows):
        db.execute("UPDATE tickets SET seen = 1 WHERE team_id = ?", (team["id"],))
        db.commit()
    chals = db.execute("SELECT c.id, c.title FROM challenges c JOIN rounds r ON r.id = c.round_id WHERE c.visible = 1 AND r.state != 'hidden'"
                       " ORDER BY r.position, c.position, c.id").fetchall()
    return render_template("help.html", rows=rows, chals=chals, pick=request.args.get("challenge", type=int))


def certificate_rows(only=None):
    board = leaderboard()
    total = len(board)
    return [dict(t, total=total) for t in board if only is None or t["id"] == only]


@app.route("/certificate")
@team_required
def certificate():
    if get_setting("certificates") != "1":
        abort(404)
    return render_template("certificate.html", rows=certificate_rows(current_team()["id"]), today=datetime.now(TZ).strftime("%d %B %Y"))


# Certificate during the event: any team asks for it, it shows what the team had completed at that moment, an organiser approves it.
def pending_certs():
    return get_db().execute("SELECT COUNT(*) FROM cert_requests WHERE status = 'pending'").fetchone()[0]


def team_progress(team_id):
    """[[round, done, total], ...] for the rounds teams can see. A flag task counts when solved, a written task when marked (same as the Challenges page)."""
    return [[r["name"].split("·")[0].split("(")[0].strip(), r["done"], r["total"]] for r in get_db().execute(
        "SELECT r.name, COUNT(*) AS total, SUM(CASE WHEN c.kind = 'flag' THEN EXISTS (SELECT 1 FROM solves s WHERE s.challenge_id = c.id AND s.team_id = :t)"
        " ELSE EXISTS (SELECT 1 FROM reviews v WHERE v.challenge_id = c.id AND v.team_id = :t AND v.kind = 'finding' AND v.status = 'graded') END) AS done"
        " FROM rounds r JOIN challenges c ON c.round_id = r.id WHERE c.visible = 1 AND r.state != 'hidden' GROUP BY r.id ORDER BY r.position, r.id", {"t": team_id})]


def count_up(rounds):
    return {"rounds": rounds, "done": sum(r[1] for r in rounds), "total": sum(r[2] for r in rounds), "full": any(r[1] == r[2] for r in rounds)}


def cert_status(team_id):
    """The team's count right now, its request (if any), and whether it may ask (again)."""
    req = get_db().execute("SELECT * FROM cert_requests WHERE team_id = ?", (team_id,)).fetchone()
    then = count_up(json.loads(req["detail"])) if req and req["detail"] else None
    cur = count_up(team_progress(team_id))
    may = not req or req["status"] == "declined" or (req["status"] == "approved" and (not then or cur["done"] > then["done"]))
    return {"req": req, "then": then, "now": cur, "may_ask": may}


def clean_names(s):
    return " ".join((s or "").split())[:300]


def cert_day(ts):
    return datetime.fromtimestamp(ts, TZ).strftime("%d %B %Y")


def progress_certificate(rows):
    r1 = get_db().execute("SELECT name FROM rounds ORDER BY position, id LIMIT 1").fetchone()
    return render_template("certificate.html", ctf1=r1["name"].split("(")[0].strip() if r1 else "CTF 1", rows=[
        {"name": r["team"], "members": r["names"], "date": cert_day(r["decided_at"] or now()), "asof": cert_day(r["at"]),
         "count": count_up(json.loads(r["detail"])) if r["detail"] else None} for r in rows])


CERT_SQL = "SELECT q.*, t.name AS team FROM cert_requests q JOIN teams t ON t.id = q.team_id"


@app.route("/certificate/ctf1", methods=["GET", "POST"])
@team_required
def ctf1_cert():
    db = get_db()
    team = current_team()
    if request.method == "GET":
        rows = db.execute(CERT_SQL + " WHERE q.team_id = ? AND q.status = 'approved'", (team["id"],)).fetchall()
        return progress_certificate(rows) if rows else redirect(url_for("team_page"))
    st = cert_status(team["id"])
    n = 0
    if st["may_ask"]:
        # A second click while a request is waiting changes nothing.
        n = db.execute("INSERT INTO cert_requests (team_id, names, at, detail) VALUES (?,?,?,?) ON CONFLICT(team_id) DO UPDATE SET names = excluded.names,"
                       " at = excluded.at, detail = excluded.detail, status = 'pending', note = '', decided_at = NULL WHERE status != 'pending'",
                       (team["id"], clean_names(request.form.get("names")), now(), json.dumps(st["now"]["rounds"]))).rowcount
        db.commit()
    if n > 0:
        flash("Request sent. An organiser will check it, and the certificate will appear here.", "success")
    else:
        flash("Your request was already sent.", "info")
    return redirect(url_for("team_page"))


@app.route("/healthz")
def healthz():
    """Used by Docker's health check: proves a worker answers and the database is readable."""
    get_db().execute("SELECT COUNT(*) FROM settings").fetchone()
    return "ok", 200, {"Content-Type": "text/plain", "Cache-Control": "no-store"}


@app.route("/scoreboard")
def scoreboard():
    rounds = get_db().execute("SELECT * FROM rounds WHERE state != 'hidden' ORDER BY position, id").fetchall()
    return render_template("scoreboard.html", rounds=rounds, tv=request.args.get("tv") == "1")


@app.route("/api/scoreboard")
def api_scoreboard():
    rid = request.args.get("round", type=int)
    if rid and not cached(("round", rid), 5, lambda: get_db().execute("SELECT 1 FROM rounds WHERE id = ?", (rid,)).fetchone()):
        rid = None
    live = is_admin() and request.args.get("live") == "1"
    fz = None if live else freeze_at()

    def build():
        board = leaderboard(until=fz, round_id=rid)
        return json.dumps({
            "frozen": fz is not None, "freeze_at": fmt_time(fz) if fz else None,
            "teams": [{"rank": t["rank"], "id": t["id"], "name": t["name"], "score": t["score"], "solves": t["solves"],
                       "last": fmt_time(t["last"]) if t["last"] else "-",
                       "color": avatar_color(t["name"]), "initials": initials(t["name"]), "members": t["members"]} for t in board],
            "timeline": timeline(board, fz, rid),
            "activity": recent_activity(fz),
            "now": now(),
            "tz": str(TZ),
            "live": [r["name"] for r in get_db().execute("SELECT name FROM rounds WHERE state = 'open' ORDER BY position, id")],
            "max": max([t["score"] for t in board] + [1]),
        })
    shared = cached(("sb", rid, fz), 2, build)
    me = current_team()["id"] if current_team() else None
    return Response(shared[:-1] + ', "me": ' + json.dumps(me) + "}", mimetype="application/json")


@app.route("/api/pulse")
def api_pulse():
    """One small poll for everything a page keeps fresh: round timers, announcements, replies from organisers."""
    def build():
        db = get_db()
        return {
            "rounds": [{"id": r["id"], "name": r["name"].split("(")[0].strip(), "state": r["state"], "ends_at": r["ends_at"]} for r in visible_rounds()],
            "announcements": [{"id": r["id"], "message": r["message"], "at": fmt_time(r["at"]), "popup": r["popup"]}
                              for r in db.execute("SELECT id, message, at, popup FROM announcements ORDER BY id DESC LIMIT 3")],
        }
    out = dict(cached("pulse", 2, build), now=now(), signed_in=bool(current_team()))
    if is_admin():
        db = get_db()
        out["tickets"] = db.execute("SELECT COUNT(*) FROM tickets WHERE status = 'open'").fetchone()[0]
        out["reviews"] = db.execute("SELECT COUNT(*) FROM reviews WHERE status = 'pending'").fetchone()[0]
        out["certs"] = pending_certs()
    elif current_team():
        out["unread"] = unread_help(current_team()["id"])
        out["score"] = team_score(current_team()["id"])
    return jsonify(out)


@app.route("/api/palette")
def api_palette():
    """Entries for the Ctrl+K quick switcher."""
    items = []
    if is_admin():
        items = [("Dashboard", "admin_dashboard"), ("Live monitor", "admin_monitor"), ("Solve matrix", "admin_matrix"), ("Teams", "admin_teams"),
                 ("Rounds and challenges", "admin_challenges"), ("Reviews", "admin_reviews"), ("Help desk", "admin_help"),
                 ("Logins and devices", "admin_sessions"), ("Server health", "admin_health"), ("Settings", "admin_settings"), ("Leaderboard", "scoreboard")]
        out = [{"t": t, "k": "Page", "u": url_for(e)} for t, e in items]
        out += [{"t": r["name"], "k": "Team", "u": url_for("admin_team_edit", tid=r["id"])} for r in get_db().execute("SELECT id, name FROM teams ORDER BY name")]
        return jsonify(out)
    items = [("Leaderboard", "scoreboard")]
    if current_team():
        items = [("Challenges", "challenges"), ("Leaderboard", "scoreboard"), ("Guide", "guide"), ("Help desk", "help_desk"), ("My team", "team_page")]
    out = [{"t": t, "k": "Page", "u": url_for(e)} for t, e in items]
    if current_team():
        solved = {r["challenge_id"] for r in get_db().execute("SELECT challenge_id FROM solves WHERE team_id = ?", (current_team()["id"],))}
        out += [{"t": r["title"], "k": r["category"], "u": url_for("challenge", cid=r["id"]), "done": r["id"] in solved} for r in get_db().execute(
            "SELECT c.id, c.title, c.category FROM challenges c JOIN rounds r ON r.id = c.round_id WHERE r.state != 'hidden' AND c.visible = 1"
            " ORDER BY r.position, c.position, c.id")]
    return jsonify(out)


@app.route("/api/announcements")
def api_announcements():
    rows = get_db().execute("SELECT id, message, at FROM announcements ORDER BY id DESC LIMIT 5").fetchall()
    return jsonify([{"id": r["id"], "message": r["message"], "at": fmt_time(r["at"])} for r in rows])


# --------------------------------------------------------------------------- admin
@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        u, p = request.form.get("username", ""), request.form.get("password", "")
        fails = get_db().execute("SELECT COUNT(*) FROM logins WHERE at > ? AND success = 0 AND ip = ? AND name_tried LIKE '[admin]%'",
                                 (now() - 60, client_ip())).fetchone()[0]
        if fails >= 8:
            flash("Too many wrong passwords. Wait a minute, then try again.", "error")
            return render_template("admin/login.html"), 429
        ok = hmac.compare_digest(u.encode(), ADMIN_USERNAME.encode()) and hmac.compare_digest(p.encode(), ADMIN_PASSWORD.encode())
        db = get_db()
        db.execute("INSERT INTO logins (team_id, name_tried, success, ip, user_agent, at) VALUES (NULL,?,?,?,?,?)",
                   ("[admin] " + u[:60], 1 if ok else 0, client_ip(), request.headers.get("User-Agent", "")[:200], now()))
        db.commit()
        if ok:
            session.clear()
            session["admin"] = True
            return redirect(url_for("admin_dashboard"))
        time.sleep(0.2)
        flash("Wrong admin credentials.", "error")
    return render_template("admin/login.html")


@app.route("/admin/logout")
def admin_logout():
    session.clear()
    return redirect(url_for("admin_login"))


@app.route("/admin")
@admin_required
def admin_dashboard():
    db = get_db()
    stats = {
        "teams": db.execute("SELECT COUNT(*) FROM teams WHERE hidden = 0").fetchone()[0],
        "online": db.execute("SELECT COUNT(*) FROM teams WHERE last_seen > ?", (now() - ONLINE_WINDOW,)).fetchone()[0],
        "solves": db.execute("SELECT COUNT(*) FROM solves").fetchone()[0],
        "subs": db.execute("SELECT COUNT(*) FROM submissions").fetchone()[0],
        "pending": db.execute("SELECT COUNT(*) FROM reviews WHERE status = 'pending'").fetchone()[0],
    }
    rounds = db.execute("SELECT r.*, (SELECT COUNT(*) FROM challenges c WHERE c.round_id = r.id) AS n,"
                        " (SELECT COALESCE(SUM(points),0) FROM challenges c WHERE c.round_id = r.id) AS pts"
                        " FROM rounds r ORDER BY position, id").fetchall()
    hard = db.execute("SELECT c.id, c.title, r.name AS round, COUNT(DISTINCT CASE WHEN s.correct = 1 THEN s.team_id END) AS solved,"
                      " COUNT(DISTINCT s.team_id) AS tried, SUM(CASE WHEN s.correct = 0 THEN 1 ELSE 0 END) AS wrong"
                      " FROM submissions s JOIN challenges c ON c.id = s.challenge_id JOIN rounds r ON r.id = c.round_id JOIN teams t ON t.id = s.team_id"
                      " WHERE t.hidden = 0 GROUP BY c.id ORDER BY (tried - solved) DESC, wrong DESC LIMIT 6").fetchall()
    return render_template("admin/dashboard.html", stats=stats, rounds=rounds, frozen=freeze_at(), hard=hard)


@app.route("/admin/help", methods=["GET", "POST"])
@admin_required
def admin_help():
    db = get_db()
    if request.method == "POST":
        kid = request.form.get("ticket_id", type=int)
        act = request.form.get("action")
        if act == "reply" and request.form.get("reply", "").strip():
            db.execute("UPDATE tickets SET reply = ?, status = 'answered', seen = 0, replied_at = ? WHERE id = ?",
                       (request.form["reply"].strip()[:1000], now(), kid))
            flash("Reply sent.", "success")
        elif act == "close":
            db.execute("UPDATE tickets SET status = 'closed' WHERE id = ?", (kid,))
        db.commit()
        return redirect(url_for("admin_help"))
    rows = db.execute("SELECT k.*, t.name AS team, c.title AS chal FROM tickets k JOIN teams t ON t.id = k.team_id"
                      " LEFT JOIN challenges c ON c.id = k.challenge_id ORDER BY k.status != 'open', k.id DESC LIMIT 200").fetchall()
    return render_template("admin/help.html", rows=rows)


def read_proc(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def health_data():
    mem = {k: int(v) * 1024 for k, v in re.findall(r"^(\w+):\s+(\d+) kB", read_proc("/proc/meminfo"), re.M)}
    load = read_proc("/proc/loadavg").split()
    up = read_proc("/proc/uptime").split()
    disk = shutil.disk_usage(store.DATA_DIR)
    t0 = time.perf_counter()
    db = get_db()
    db.execute("SELECT COUNT(*) FROM submissions").fetchone()
    db_ms = (time.perf_counter() - t0) * 1000
    try:
        with open(os.path.join(store.DATA_DIR, "last_backup")) as f:
            last_backup = float(f.read().strip())
    except (OSError, ValueError):
        last_backup = None
    cpus = os.cpu_count() or 1
    return {
        "cpus": cpus, "load": float(load[0]) if load else 0.0, "cpu_pct": min(100, round(100 * float(load[0]) / cpus)) if load else 0,
        "mem_total": mem.get("MemTotal", 0), "mem_used": mem.get("MemTotal", 0) - mem.get("MemAvailable", 0),
        "disk_total": disk.total, "disk_used": disk.used, "uptime": float(up[0]) if up else 0,
        "db_ms": round(db_ms, 2), "db_size": os.path.getsize(store.DB_PATH), "last_backup": last_backup,
        "backup_age": now() - last_backup if last_backup else None,
        "online": db.execute("SELECT COUNT(*) FROM teams WHERE last_seen > ?", (now() - ONLINE_WINDOW,)).fetchone()[0],
        "subs_min": db.execute("SELECT COUNT(*) FROM submissions WHERE at > ?", (now() - 60,)).fetchone()[0],
    }


@app.route("/admin/health")
@admin_required
def admin_health():
    return render_template("admin/health.html", h=health_data(), size=human_size)


@app.route("/admin/api/health")
@admin_required
def admin_api_health():
    h = health_data()
    h.update(mem_text=f"{human_size(h['mem_used'])} of {human_size(h['mem_total'])}", disk_text=f"{human_size(h['disk_used'])} of {human_size(h['disk_total'])}",
             db_text=human_size(h["db_size"]))
    return jsonify(h)


@app.route("/admin/backup.db")
@admin_required
def admin_backup():
    """Download a consistent copy of the whole database (safe while teams are playing)."""
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        dst = sqlite3.connect(path)
        get_db().backup(dst)
        dst.close()
        with open(path, "rb") as f:
            data = f.read()
    finally:
        os.unlink(path)
    name = datetime.now(TZ).strftime("ctf-backup-%Y%m%d-%H%M.db")
    return Response(data, mimetype="application/octet-stream", headers={"Content-Disposition": f"attachment; filename={name}"})


@app.route("/admin/certificates")
@admin_required
def admin_certificates():
    return render_template("certificate.html", rows=certificate_rows(), today=datetime.now(TZ).strftime("%d %B %Y"))


@app.route("/admin/certificate-requests", methods=["GET", "POST"])
@admin_required
def admin_cert_requests():
    db = get_db()
    if request.method == "POST":
        tid = request.form.get("team_id", type=int)
        act = request.form.get("action")
        names = clean_names(request.form.get("names"))
        n = 0
        if act == "approve":        # also saves corrected names later; the date of the first approval stays
            n = db.execute("UPDATE cert_requests SET decided_at = CASE WHEN status = 'approved' THEN decided_at ELSE ? END,"
                           " status = 'approved', names = ?, note = '' WHERE team_id = ?", (now(), names, tid)).rowcount
        elif act == "decline":
            n = db.execute("UPDATE cert_requests SET status = 'declined', names = ?, note = ?, decided_at = ? WHERE team_id = ? AND status = 'pending'",
                           (names, clean_names(request.form.get("note")), now(), tid)).rowcount
        elif act == "reopen":
            n = db.execute("UPDATE cert_requests SET status = 'pending', decided_at = NULL WHERE team_id = ? AND status = 'approved'", (tid,)).rowcount
        db.commit()
        done = {"approve": "Approved. The team can print its certificate from My team.", "decline": "Declined. The team can ask again.",
                "reopen": "Approval taken back. The request is waiting again."}
        flash(done[act] if n else "Nothing changed. The request may have been handled already.", "success" if n else "info")
        return redirect(url_for("admin_cert_requests"))
    rows = []
    for r in db.execute(CERT_SQL + " ORDER BY q.status != 'pending', q.at DESC").fetchall():
        st = cert_status(r["team_id"])
        rows.append(dict(r, then=st["then"], cur=st["now"]))
    return render_template("admin/cert_requests.html", rows=rows)


@app.route("/admin/certificates/ctf1")
@admin_required
def admin_ctf1_certificates():
    """Every approved certificate of this kind, or a preview of one team's."""
    tid = request.args.get("team", type=int)
    where, args = (" WHERE q.team_id = ?", (tid,)) if tid else (" WHERE q.status = 'approved' ORDER BY t.name", ())
    return progress_certificate(get_db().execute(CERT_SQL + where, args).fetchall())


@app.route("/admin/api/feed")
@admin_required
def admin_feed():
    db = get_db()
    subs = db.execute("SELECT s.*, t.name AS team, c.title AS chal FROM submissions s LEFT JOIN teams t ON t.id = s.team_id"
                      " LEFT JOIN challenges c ON c.id = s.challenge_id ORDER BY s.id DESC LIMIT 60").fetchall()
    logins = db.execute("SELECT l.*, t.name AS team FROM logins l LEFT JOIN teams t ON t.id = l.team_id ORDER BY l.id DESC LIMIT 40").fetchall()
    hints = db.execute("SELECT u.at, t.name AS team, c.title AS chal, h.cost FROM hint_unlocks u JOIN teams t ON t.id = u.team_id"
                       " JOIN hints h ON h.id = u.hint_id JOIN challenges c ON c.id = h.challenge_id ORDER BY u.id DESC LIMIT 30").fetchall()
    teams = db.execute("SELECT id, name, lab_user, last_seen, last_ip, hidden, disabled FROM teams ORDER BY name COLLATE NOCASE").fetchall()
    board = {t["id"]: t for t in leaderboard(round_id=None, include_hidden=True)}
    t_now = now()
    return jsonify({
        "submissions": [{"at": fmt_time(s["at"]), "team": s["team"], "chal": s["chal"], "flag": s["submitted"],
                         "correct": bool(s["correct"]), "ip": s["ip"]} for s in subs],
        "logins": [{"at": fmt_time(l["at"]), "team": l["team"] or l["name_tried"], "success": bool(l["success"]), "ip": l["ip"],
                    "ua": (l["user_agent"] or "")[:60]} for l in logins],
        "hints": [{"at": fmt_time(h["at"]), "team": h["team"], "chal": h["chal"], "cost": h["cost"]} for h in hints],
        "teams": [{"id": t["id"], "name": t["name"], "lab": t["lab_user"], "color": avatar_color(t["name"]), "initials": initials(t["name"]), "ip": t["last_ip"], "seen": fmt_time(t["last_seen"]),
                   "online": bool(t["last_seen"] and t_now - t["last_seen"] < ONLINE_WINDOW),
                   "score": board.get(t["id"], {}).get("score", 0), "hidden": bool(t["hidden"]), "disabled": bool(t["disabled"])}
                  for t in teams],
        "pending": db.execute("SELECT COUNT(*) FROM reviews WHERE status = 'pending'").fetchone()[0],
    })


@app.route("/admin/sessions", methods=["GET", "POST"])
@admin_required
def admin_sessions():
    """Who is signed in where, and every sign-in so far."""
    db = get_db()
    if request.method == "POST":
        tid = request.form.get("team_id", type=int)
        if request.form.get("action") == "sign_out" and tid:
            end_sessions(tid, "organiser")
            db.commit()
            flash("Device signed out.", "success")
        return redirect(url_for("admin_sessions"))
    active = db.execute("SELECT s.*, t.name AS team FROM sessions s JOIN teams t ON t.id = s.team_id WHERE s.ended_at IS NULL ORDER BY s.last_seen DESC").fetchall()
    history = db.execute("SELECT s.*, t.name AS team FROM sessions s JOIN teams t ON t.id = s.team_id ORDER BY s.id DESC LIMIT 200").fetchall()
    switches = db.execute("SELECT t.id, t.name, COUNT(*) AS n, COUNT(DISTINCT s.ip) AS ips, MAX(s.ended_at) AS last FROM sessions s JOIN teams t ON t.id = s.team_id"
                          " WHERE s.end_reason = 'replaced' GROUP BY t.id ORDER BY n DESC, last DESC LIMIT 10").fetchall()
    failed = db.execute("SELECT * FROM logins WHERE success = 0 ORDER BY id DESC LIMIT 50").fetchall()
    return render_template("admin/sessions.html", active=active, history=history, switches=switches, failed=failed, t_now=now(), online=ONLINE_WINDOW)


@app.route("/admin/monitor")
@admin_required
def admin_monitor():
    return render_template("admin/monitor.html")


@app.route("/admin/matrix")
@admin_required
def admin_matrix():
    db = get_db()
    rounds = db.execute("SELECT * FROM rounds ORDER BY position, id").fetchall()
    chals = db.execute("SELECT c.* FROM challenges c JOIN rounds r ON r.id = c.round_id ORDER BY r.position, r.id, c.position, c.id").fetchall()
    teams = leaderboard(include_hidden=True)
    solves = {(r["team_id"], r["challenge_id"]): r["at"] for r in db.execute("SELECT * FROM solves")}
    revs = {(r["team_id"], r["challenge_id"]): r for r in db.execute("SELECT * FROM reviews")}
    fails = {(r["team_id"], r["challenge_id"]): r["n"] for r in db.execute(
        "SELECT team_id, challenge_id, COUNT(*) n FROM submissions WHERE correct = 0 GROUP BY team_id, challenge_id")}
    return render_template("admin/matrix.html", rounds=rounds, chals=chals, teams=teams, solves=solves, revs=revs, fails=fails)


# ---- teams
def next_lab_user(db):
    used = {r["lab_user"] for r in db.execute("SELECT lab_user FROM teams WHERE lab_user != ''")}
    for i in range(1, LAB_USERS + 1):
        u = f"lab{i:02d}"
        if u not in used:
            return u
    return ""


def create_team(db, name, members="", password=None, hidden=False):
    password = password or gen_password()
    lab = next_lab_user(db)
    db.execute("INSERT INTO teams (name, members, password_hash, password_plain, lab_user, hidden, created_at) VALUES (?,?,?,?,?,?,?)",
               (name, members, generate_password_hash(password), password, lab, 1 if hidden else 0, now()))
    return password, lab


@app.route("/admin/teams", methods=["GET", "POST"])
@admin_required
def admin_teams():
    db = get_db()
    if request.method == "POST":
        action = request.form.get("action")
        if action == "create":
            name = request.form.get("name", "").strip()
            if not name:
                flash("Team name is required.", "error")
            elif db.execute("SELECT 1 FROM teams WHERE name = ?", (name,)).fetchone():
                flash(f"A team called '{name}' already exists.", "error")
            else:
                pw, lab = create_team(db, name[:60], request.form.get("members", "").strip()[:200],
                                      request.form.get("password", "").strip() or None, request.form.get("hidden") == "1")
                db.commit()
                flash(f"Created team '{name}' with password {pw}" + (f" and lab account {lab}." if lab else " (no lab account left!)."), "success")
        elif action == "bulk":
            made, skipped = 0, []
            for line in request.form.get("bulk", "").splitlines():
                if not line.strip():
                    continue
                name, _, members = line.partition(",")
                name = name.strip()[:60]
                if db.execute("SELECT 1 FROM teams WHERE name = ?", (name,)).fetchone():
                    skipped.append(name)
                    continue
                create_team(db, name, members.strip()[:200])
                made += 1
            db.commit()
            flash(f"Created {made} teams." + (f" Skipped existing: {', '.join(skipped)}" if skipped else ""), "success")
        elif action == "auto":
            n = max(0, min(request.form.get("count", type=int) or 0, 200))
            prefix = request.form.get("prefix", "Team").strip() or "Team"
            made, i = 0, 1
            while made < n and i < 1000:
                name = f"{prefix} {i:02d}"
                if not db.execute("SELECT 1 FROM teams WHERE name = ?", (name,)).fetchone():
                    create_team(db, name)
                    made += 1
                i += 1
            db.commit()
            flash(f"Created {made} teams.", "success")
        elif action == "adjust":
            tid = request.form.get("team_id", type=int)
            pts = request.form.get("points", type=int)
            rid = request.form.get("round_id", type=int) or None
            if tid and pts:
                db.execute("INSERT INTO adjustments (team_id, round_id, points, reason, at) VALUES (?,?,?,?,?)",
                           (tid, rid, pts, request.form.get("reason", "").strip()[:200], now()))
                db.commit()
                flash(f"Adjusted points by {pts:+d}.", "success")
        return redirect(url_for("admin_teams"))
    teams = db.execute("SELECT * FROM teams ORDER BY name COLLATE NOCASE").fetchall()
    scores = {t["id"]: t["score"] for t in leaderboard(include_hidden=True)}
    rounds = db.execute("SELECT * FROM rounds ORDER BY position, id").fetchall()
    adjustments = db.execute("SELECT a.*, t.name AS team, r.name AS round FROM adjustments a JOIN teams t ON t.id = a.team_id"
                             " LEFT JOIN rounds r ON r.id = a.round_id ORDER BY a.id DESC LIMIT 50").fetchall()
    return render_template("admin/teams.html", teams=teams, scores=scores, rounds=rounds, adjustments=adjustments,
                           lab_pw=lab_password, t_now=now(), online=ONLINE_WINDOW, lab_users=LAB_USERS)


@app.route("/admin/teams/<int:tid>", methods=["GET", "POST"])
@admin_required
def admin_team_edit(tid):
    db = get_db()
    t = db.execute("SELECT * FROM teams WHERE id = ?", (tid,)).fetchone()
    if not t:
        abort(404)
    if request.method == "POST":
        action = request.form.get("action")
        if action == "save":
            name = request.form.get("name", "").strip()[:60]
            clash = db.execute("SELECT 1 FROM teams WHERE name = ? AND id != ?", (name, tid)).fetchone()
            if not name or clash:
                flash("Name is empty or already used.", "error")
            else:
                db.execute("UPDATE teams SET name = ?, members = ?, lab_user = ?, hidden = ?, disabled = ? WHERE id = ?",
                           (name, request.form.get("members", "").strip()[:200], request.form.get("lab_user", "").strip()[:20],
                            1 if request.form.get("hidden") else 0, 1 if request.form.get("disabled") else 0, tid))
                db.commit()
                flash("Saved.", "success")
        elif action == "reset_password":
            pw = request.form.get("password", "").strip() or gen_password()
            db.execute("UPDATE teams SET password_hash = ?, password_plain = ? WHERE id = ?", (generate_password_hash(pw), pw, tid))
            end_sessions(tid, "password")
            db.commit()
            flash(f"New password: {pw}", "success")
        elif action == "delete":
            db.execute("DELETE FROM teams WHERE id = ?", (tid,))
            db.commit()
            flash(f"Deleted team '{t['name']}'.", "success")
            return redirect(url_for("admin_teams"))
        elif action == "remove_solve":
            db.execute("DELETE FROM solves WHERE team_id = ? AND challenge_id = ?", (tid, request.form.get("challenge_id", type=int)))
            db.commit()
            flash("Solve removed.", "success")
        elif action == "delete_adjustment":
            db.execute("DELETE FROM adjustments WHERE id = ? AND team_id = ?", (request.form.get("adj_id", type=int), tid))
            db.commit()
            flash("Adjustment removed.", "success")
        return redirect(url_for("admin_team_edit", tid=tid))
    solves = db.execute("SELECT s.*, c.title, c.points FROM solves s JOIN challenges c ON c.id = s.challenge_id WHERE s.team_id = ? ORDER BY s.at",
                        (tid,)).fetchall()
    subs = db.execute("SELECT s.*, c.title FROM submissions s LEFT JOIN challenges c ON c.id = s.challenge_id WHERE s.team_id = ? ORDER BY s.id DESC LIMIT 100",
                      (tid,)).fetchall()
    logins = db.execute("SELECT * FROM logins WHERE team_id = ? ORDER BY id DESC LIMIT 30", (tid,)).fetchall()
    adjustments = db.execute("SELECT * FROM adjustments WHERE team_id = ? ORDER BY id DESC", (tid,)).fetchall()
    events = [e for e in score_events() if e[0] == tid]
    return render_template("admin/team_edit.html", t=t, solves=solves, subs=subs, logins=logins, adjustments=adjustments,
                           events=events, total=sum(e[2] for e in events), lab_pw=lab_password(t["lab_user"]))


@app.route("/admin/teams/print")
@admin_required
def admin_print():
    teams = get_db().execute("SELECT * FROM teams WHERE hidden = 0 ORDER BY name COLLATE NOCASE").fetchall()
    return render_template("admin/print.html", teams=teams, lab_pw=lab_password,
                           scoreboard_url=os.environ.get("SCOREBOARD_URL") or f"http://{LAB_HOST}:{SCOREBOARD_PORT}")


# ---- rounds & challenges
@app.route("/admin/challenges", methods=["GET", "POST"])
@admin_required
def admin_challenges():
    db = get_db()
    if request.method == "POST":
        action = request.form.get("action")
        rid = request.form.get("round_id", type=int)
        if action == "round_state" and request.form.get("state") in ("hidden", "open", "closed"):
            state = request.form["state"]
            mins = request.form.get("minutes", type=int)
            ends = now() + 60 * min(mins, 24 * 60) if state == "open" and mins and mins > 0 else None
            db.execute("UPDATE rounds SET state = ?, ends_at = ? WHERE id = ?", (state, ends, rid))
            db.commit()
            flash("Round updated." + (f" It closes by itself at {fmt_time(ends)}." if ends else ""), "success")
        elif action == "round_timer":
            r = db.execute("SELECT * FROM rounds WHERE id = ? AND state = 'open'", (rid,)).fetchone()
            mins = request.form.get("minutes", type=int)
            if r and mins is not None:
                ends = None if mins == 0 else max(now() + 5, (r["ends_at"] or now()) + 60 * max(-600, min(mins, 24 * 60)))
                db.execute("UPDATE rounds SET ends_at = ? WHERE id = ?", (ends, rid))
                db.commit()
                flash(f"Timer set: closes at {fmt_time(ends)}." if ends else "Timer removed. Close the round by hand.", "success")
        elif action == "round_save":
            db.execute("UPDATE rounds SET name = ?, description = ?, position = ? WHERE id = ?",
                       (request.form.get("name", "").strip()[:80], request.form.get("description", ""),
                        request.form.get("position", type=int) or 0, rid))
            db.commit()
            flash("Round saved.", "success")
        elif action == "round_create":
            pos = db.execute("SELECT COALESCE(MAX(position), 0) + 1 FROM rounds").fetchone()[0]
            db.execute("INSERT INTO rounds (name, description, position, state) VALUES (?,?,?, 'hidden')",
                       (request.form.get("name", "New round").strip()[:80] or "New round", "", pos))
            db.commit()
            flash("Round created (hidden).", "success")
        elif action == "round_delete":
            db.execute("DELETE FROM rounds WHERE id = ?", (rid,))
            db.commit()
            flash("Round and its challenges deleted.", "success")
        elif action == "toggle_visible":
            db.execute("UPDATE challenges SET visible = 1 - visible WHERE id = ?", (request.form.get("challenge_id", type=int),))
            db.commit()
        return redirect(url_for("admin_dashboard" if request.form.get("back") == "dashboard" else "admin_challenges"))
    rounds = db.execute("SELECT * FROM rounds ORDER BY position, id").fetchall()
    chals = {}
    for c in db.execute("SELECT c.*, (SELECT COUNT(*) FROM solves s WHERE s.challenge_id = c.id) AS nsolves,"
                        " (SELECT COUNT(*) FROM hints h WHERE h.challenge_id = c.id) AS nhints FROM challenges c ORDER BY position, id"):
        chals.setdefault(c["round_id"], []).append(c)
    return render_template("admin/challenges.html", rounds=rounds, chals=chals)


@app.route("/admin/challenges/new", methods=["GET", "POST"])
@app.route("/admin/challenges/<int:cid>", methods=["GET", "POST"])
@admin_required
def admin_challenge_edit(cid=None):
    db = get_db()
    c = db.execute("SELECT * FROM challenges WHERE id = ?", (cid,)).fetchone() if cid else None
    if cid and not c:
        abort(404)
    rounds = db.execute("SELECT * FROM rounds ORDER BY position, id").fetchall()
    if request.method == "POST":
        if request.form.get("action") == "delete" and c:
            db.execute("DELETE FROM challenges WHERE id = ?", (cid,))
            db.commit()
            flash("Challenge deleted.", "success")
            return redirect(url_for("admin_challenges"))
        f = request.form
        flags = [x.strip() for x in f.get("flags", "").splitlines() if x.strip()]
        files = json.loads(c["files"]) if c else []
        files = [x for x in files if x not in f.getlist("remove_file")]
        for up in request.files.getlist("upload"):
            if up and up.filename:
                name = secure_filename(up.filename)
                up.save(os.path.join(store.FILES_DIR, name))
                if name not in files:
                    files.append(name)
        for name in [x.strip() for x in f.get("attach_existing", "").split(",") if x.strip()]:
            if os.path.exists(os.path.join(store.FILES_DIR, secure_filename(name))) and name not in files:
                files.append(secure_filename(name))
        vals = (f.get("round_id", type=int), f.get("title", "").strip()[:120] or "Untitled", f.get("category", "").strip()[:40],
                f.get("description", ""), f.get("points", type=int) or 0, f.get("kind", "flag") if f.get("kind") in ("flag", "manual") else "flag",
                json.dumps(flags), 1 if f.get("case_insensitive") else 0, f.get("bonus_points", type=int) or 0,
                f.get("bonus_prompt", ""), json.dumps(files), f.get("position", type=int) or 0, 1 if f.get("visible") else 0)
        if c:
            db.execute("UPDATE challenges SET round_id=?, title=?, category=?, description=?, points=?, kind=?, flags=?, case_insensitive=?,"
                       " bonus_points=?, bonus_prompt=?, files=?, position=?, visible=? WHERE id = ?", vals + (cid,))
        else:
            cid = db.execute("INSERT INTO challenges (round_id, title, category, description, points, kind, flags, case_insensitive,"
                             " bonus_points, bonus_prompt, files, position, visible) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", vals).lastrowid
        # hints: parallel lists; empty content deletes
        ids, contents, costs = f.getlist("hint_id"), f.getlist("hint_content"), f.getlist("hint_cost")
        for pos, (hid, content, cost) in enumerate(zip(ids, contents, costs)):
            cost = int(cost) if cost.strip().lstrip("-").isdigit() else 5
            if hid:
                if content.strip():
                    db.execute("UPDATE hints SET content = ?, cost = ?, position = ? WHERE id = ? AND challenge_id = ?", (content.strip(), cost, pos, int(hid), cid))
                else:
                    db.execute("DELETE FROM hints WHERE id = ? AND challenge_id = ?", (int(hid), cid))
            elif content.strip():
                db.execute("INSERT INTO hints (challenge_id, content, cost, position) VALUES (?,?,?,?)", (cid, content.strip(), cost, pos))
        db.commit()
        flash("Challenge saved.", "success")
        return redirect(url_for("admin_challenge_edit", cid=cid))
    hints = db.execute("SELECT * FROM hints WHERE challenge_id = ? ORDER BY position, id", (cid,)).fetchall() if cid else []
    available = sorted(os.listdir(store.FILES_DIR))
    return render_template("admin/challenge_edit.html", c=c, rounds=rounds, hints=hints, available=available,
                           default_round=request.args.get("round", type=int))


# ---- reviews
@app.route("/admin/reviews", methods=["GET", "POST"])
@admin_required
def admin_reviews():
    db = get_db()
    if request.method == "POST":
        rv = db.execute("SELECT * FROM reviews WHERE id = ?", (request.form.get("review_id", type=int),)).fetchone()
        if rv:
            if request.form.get("action") == "reopen":
                db.execute("UPDATE reviews SET status = 'pending', awarded = 0, graded_at = NULL WHERE id = ?", (rv["id"],))
            else:
                pts = max(0, min(request.form.get("awarded", type=int) or 0, rv["max_points"]))
                db.execute("UPDATE reviews SET status = 'graded', awarded = ?, feedback = ?, graded_at = ? WHERE id = ?",
                           (pts, request.form.get("feedback", "").strip()[:500], now(), rv["id"]))
            db.commit()
            flash("Review updated.", "success")
        return redirect(url_for("admin_reviews", show=request.args.get("show", "pending")))
    show = request.args.get("show", "pending")
    where = "WHERE v.status = 'pending'" if show == "pending" else ""
    rows = db.execute(f"SELECT v.*, t.name AS team, c.title AS chal, c.bonus_prompt, r.name AS round FROM reviews v"
                      f" JOIN teams t ON t.id = v.team_id JOIN challenges c ON c.id = v.challenge_id JOIN rounds r ON r.id = c.round_id"
                      f" {where} ORDER BY v.status = 'graded', v.at").fetchall()
    return render_template("admin/reviews.html", rows=rows, show=show)


@app.route("/admin/uploads/<path:name>")
@admin_required
def admin_upload(name):
    return send_from_directory(store.UPLOADS_DIR, name, as_attachment=True)


# ---- settings, announcements, export
@app.route("/admin/settings", methods=["GET", "POST"])
@admin_required
def admin_settings():
    db = get_db()
    if request.method == "POST":
        a = request.form.get("action")
        if a == "title":
            set_setting("event_title", request.form.get("event_title", "").strip()[:120] or "CTF")
            flash("Title saved.", "success")
        elif a == "freeze":
            set_setting("freeze_at", str(now()))
            flash("Public scoreboard frozen. Teams keep playing; reveal at the end.", "success")
        elif a == "unfreeze":
            set_setting("freeze_at", "")
            flash("Scoreboard unfrozen. Live scores are visible again.", "success")
        elif a == "certificates":
            on = request.form.get("on") == "1"
            set_setting("certificates", "1" if on else "")
            flash("Teams can now print their certificate from My team." if on else "Certificates hidden from teams.", "success")
        elif a == "announce":
            msg = request.form.get("message", "").strip()[:500]
            if msg:
                popup = (request.form.get("button", "").strip()[:40] or "Open link") if request.form.get("popup") else ""
                db.execute("INSERT INTO announcements (message, at, popup) VALUES (?, ?, ?)", (msg, now(), popup))
                db.commit()
                flash("Announcement posted.", "success")
        elif a == "delete_announcement":
            db.execute("DELETE FROM announcements WHERE id = ?", (request.form.get("id", type=int),))
            db.commit()
        elif a == "reset_progress" and request.form.get("confirm") == "RESET":
            for tbl in ("solves", "submissions", "hint_unlocks", "reviews", "adjustments", "logins", "announcements", "tickets", "cert_requests"):
                db.execute(f"DELETE FROM {tbl}")
            db.execute("DELETE FROM sessions WHERE ended_at IS NOT NULL")
            db.execute("UPDATE teams SET last_seen = NULL, last_ip = ''")
            db.commit()
            set_setting("freeze_at", "")
            flash("All progress wiped. Teams and challenges kept.", "success")
        elif a == "delete_teams" and request.form.get("confirm") == "DELETE":
            db.execute("DELETE FROM teams")
            db.commit()
            flash("All teams deleted.", "success")
        elif a == "reseed" and request.form.get("confirm") == "RESEED":
            db.execute("DELETE FROM rounds")
            db.commit()
            store.load_seed(db)
            flash("Challenges re-loaded from seed/challenges.json.", "success")
        else:
            flash("Nothing done (type the confirmation word exactly).", "error")
        return redirect(url_for("admin_settings"))
    anns = db.execute("SELECT * FROM announcements ORDER BY id DESC").fetchall()
    return render_template("admin/settings.html", anns=anns, frozen=freeze_at(), certs=get_setting("certificates") == "1")


def csv_response(rows, header, name):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    w.writerows(rows)
    return Response(buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename={name}"})


@app.route("/admin/export/<what>.csv")
@admin_required
def admin_export(what):
    db = get_db()
    if what == "scoreboard":
        rounds = db.execute("SELECT * FROM rounds ORDER BY position, id").fetchall()
        per = {r["id"]: {t["id"]: t["score"] for t in leaderboard(round_id=r["id"], include_hidden=True)} for r in rounds}
        rows = [[t["rank"], t["name"], t["members"], *[per[r["id"]].get(t["id"], 0) for r in rounds], t["score"], t["solves"], fmt_time(t["last"])]
                for t in leaderboard(include_hidden=True)]
        return csv_response(rows, ["rank", "team", "members", *[r["name"] for r in rounds], "total", "solves", "last_score_time"], "scoreboard.csv")
    if what == "submissions":
        rows = [[fmt_time(r["at"], True), r["team"], r["chal"], r["submitted"], r["correct"], r["ip"]] for r in db.execute(
            "SELECT s.*, t.name AS team, c.title AS chal FROM submissions s LEFT JOIN teams t ON t.id = s.team_id"
            " LEFT JOIN challenges c ON c.id = s.challenge_id ORDER BY s.id")]
        return csv_response(rows, ["time", "team", "challenge", "submitted", "correct", "ip"], "submissions.csv")
    if what == "logins":
        rows = [[fmt_time(r["at"], True), r["team"], r["ip"], device_name(r["user_agent"]), fmt_time(r["last_seen"], True), fmt_time(r["ended_at"], True),
                 r["end_reason"] or "active", r["user_agent"]] for r in db.execute(
            "SELECT s.*, t.name AS team FROM sessions s JOIN teams t ON t.id = s.team_id ORDER BY s.id")]
        return csv_response(rows, ["signed_in", "team", "ip", "device", "last_seen", "signed_out", "reason", "user_agent"], "logins.csv")
    if what == "teams":
        rows = [[t["name"], t["members"], t["password_plain"], t["lab_user"], lab_password(t["lab_user"])]
                for t in db.execute("SELECT * FROM teams ORDER BY name COLLATE NOCASE")]
        return csv_response(rows, ["team", "members", "scoreboard_password", "lab_user", "lab_password"], "team_credentials.csv")
    abort(404)


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
def err(e):
    if wants_json():
        return jsonify({"error": e.name, "message": e.description}), e.code
    return render_template("error.html", e=e), e.code


@app.errorhandler(sqlite3.OperationalError)
@app.errorhandler(500)
def server_error(e):
    """Never show a bare error: log it, then tell the visitor what to do. The page retries by itself."""
    if isinstance(e, sqlite3.OperationalError):
        app.logger.exception("database error on %s", request.path)
    if wants_json():
        return jsonify({"error": "busy", "message": "The server is busy. Try again in a few seconds."}), 503
    return ("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'><title>One moment</title>"
            "<body style='background:#000;color:#f5f5f5;font:16px/1.6 system-ui;display:grid;place-items:center;min-height:100vh;margin:0;text-align:center'>"
            "<div><h1 style='margin:0 0 8px'>One moment</h1><p style='color:#a3a3a3'>The server is busy. Your score is safe.<br>"
            "Go back and try again in a few seconds.</p><p><a style='color:#fff' href='/'>Back to the CTF</a></p></div>"), 503


@app.errorhandler(413)
def too_big(e):
    return render_template("error.html", e=e, msg="File too large (max 10 MB)."), 413


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, debug=False)
