"""SQLite storage for the scoreboard."""
import json
import os
import shutil
import sqlite3
import time

from flask import g

DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "ctf.db")
FILES_DIR = os.path.join(DATA_DIR, "files")
UPLOADS_DIR = os.path.join(DATA_DIR, "uploads")
SEED_DIR = os.path.join(os.path.dirname(__file__), "seed")

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS rounds (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT DEFAULT '',
    position INTEGER DEFAULT 0, state TEXT DEFAULT 'hidden'   -- hidden | open | closed
);
CREATE TABLE IF NOT EXISTS challenges (
    id INTEGER PRIMARY KEY, round_id INTEGER NOT NULL REFERENCES rounds(id) ON DELETE CASCADE,
    title TEXT NOT NULL, category TEXT DEFAULT '', description TEXT DEFAULT '',
    points INTEGER NOT NULL DEFAULT 10, kind TEXT DEFAULT 'flag',          -- flag | manual
    flags TEXT DEFAULT '[]', case_insensitive INTEGER DEFAULT 1,
    bonus_points INTEGER DEFAULT 0, bonus_prompt TEXT DEFAULT '',
    files TEXT DEFAULT '[]', position INTEGER DEFAULT 0, visible INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS hints (
    id INTEGER PRIMARY KEY, challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
    content TEXT NOT NULL, cost INTEGER DEFAULT 5, position INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS teams (
    id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL COLLATE NOCASE, members TEXT DEFAULT '',
    password_hash TEXT NOT NULL, password_plain TEXT DEFAULT '', lab_user TEXT DEFAULT '',
    hidden INTEGER DEFAULT 0, disabled INTEGER DEFAULT 0,
    created_at REAL, last_seen REAL, last_ip TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS solves (
    id INTEGER PRIMARY KEY, team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
    at REAL NOT NULL, UNIQUE(team_id, challenge_id)
);
CREATE TABLE IF NOT EXISTS submissions (
    id INTEGER PRIMARY KEY, team_id INTEGER REFERENCES teams(id) ON DELETE CASCADE,
    challenge_id INTEGER REFERENCES challenges(id) ON DELETE CASCADE,
    submitted TEXT, correct INTEGER, at REAL, ip TEXT
);
CREATE INDEX IF NOT EXISTS idx_sub_team_at ON submissions(team_id, at);
CREATE TABLE IF NOT EXISTS hint_unlocks (
    id INTEGER PRIMARY KEY, team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    hint_id INTEGER NOT NULL REFERENCES hints(id) ON DELETE CASCADE,
    at REAL NOT NULL, UNIQUE(team_id, hint_id)
);
CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY, team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,                 -- remedy | finding
    text TEXT DEFAULT '', filename TEXT DEFAULT '', orig_filename TEXT DEFAULT '',
    status TEXT DEFAULT 'pending',      -- pending | graded
    awarded INTEGER DEFAULT 0, max_points INTEGER DEFAULT 0, feedback TEXT DEFAULT '',
    at REAL, graded_at REAL, UNIQUE(team_id, challenge_id, kind)
);
CREATE TABLE IF NOT EXISTS adjustments (
    id INTEGER PRIMARY KEY, team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    round_id INTEGER REFERENCES rounds(id) ON DELETE SET NULL,
    points INTEGER NOT NULL, reason TEXT DEFAULT '', at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS logins (
    id INTEGER PRIMARY KEY, team_id INTEGER REFERENCES teams(id) ON DELETE CASCADE,
    name_tried TEXT, success INTEGER, ip TEXT, user_agent TEXT, at REAL
);
CREATE TABLE IF NOT EXISTS announcements (id INTEGER PRIMARY KEY, message TEXT, at REAL);
CREATE TABLE IF NOT EXISTS tickets (
    id INTEGER PRIMARY KEY, team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    challenge_id INTEGER REFERENCES challenges(id) ON DELETE SET NULL,
    message TEXT NOT NULL, reply TEXT DEFAULT '',
    status TEXT DEFAULT 'open',         -- open | answered | closed
    seen INTEGER DEFAULT 1,             -- 0 = the team has a reply it has not read yet
    at REAL NOT NULL, replied_at REAL
);
CREATE TABLE IF NOT EXISTS sessions (      -- one row per device that signed in; a team has at most one active row
    id INTEGER PRIMARY KEY, team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    sid TEXT NOT NULL, ip TEXT DEFAULT '', user_agent TEXT DEFAULT '',
    at REAL NOT NULL, last_seen REAL, ended_at REAL, end_reason TEXT DEFAULT ''   -- replaced | logout | organiser | password
);
CREATE TABLE IF NOT EXISTS cert_requests (      -- certificate during the event: the team asks, an organiser approves
    team_id INTEGER PRIMARY KEY REFERENCES teams(id) ON DELETE CASCADE,
    names TEXT DEFAULT '', status TEXT DEFAULT 'pending',      -- pending | approved | declined
    note TEXT DEFAULT '', at REAL NOT NULL, decided_at REAL
);
CREATE INDEX IF NOT EXISTS idx_sessions_team ON sessions(team_id, ended_at);
CREATE INDEX IF NOT EXISTS idx_solves_chal ON solves(challenge_id, at);
CREATE INDEX IF NOT EXISTS idx_sub_team_chal ON submissions(team_id, challenge_id);
CREATE INDEX IF NOT EXISTS idx_logins_at ON logins(at);
CREATE INDEX IF NOT EXISTS idx_adj_team ON adjustments(team_id);
CREATE INDEX IF NOT EXISTS idx_tickets ON tickets(team_id, status);
"""


def migrate(con):
    """Add columns that older databases do not have yet. Never drops or rewrites data."""
    cols = {r[1] for r in con.execute("PRAGMA table_info(rounds)")}
    if "ends_at" not in cols:
        con.execute("ALTER TABLE rounds ADD COLUMN ends_at REAL")
    if "active_sid" not in {r[1] for r in con.execute("PRAGMA table_info(teams)")}:
        con.execute("ALTER TABLE teams ADD COLUMN active_sid TEXT DEFAULT ''")
    if "detail" not in {r[1] for r in con.execute("PRAGMA table_info(cert_requests)")}:
        # [[round, done, total], ...] counted when the team asked; '' = asked while it was a CTF 1 certificate
        con.execute("ALTER TABLE cert_requests ADD COLUMN detail TEXT DEFAULT ''")
    if "popup" not in {r[1] for r in con.execute("PRAGMA table_info(announcements)")}:
        con.execute("ALTER TABLE announcements ADD COLUMN popup TEXT DEFAULT ''")      # text of the pop-up's button, '' = no pop-up


def connect():
    con = sqlite3.connect(DB_PATH, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA busy_timeout = 15000")
    con.execute("PRAGMA synchronous = NORMAL")      # safe with WAL, far fewer fsyncs
    con.execute("PRAGMA cache_size = -16000")       # 16 MB page cache per connection
    return con


def get_db():
    if "db" not in g:
        g.db = connect()
    return g.db


def close_db(_=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def get_setting(key, default=""):
    row = get_db().execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(key, value):
    db = get_db()
    db.execute("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, str(value)))
    db.commit()


def init_db():
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(FILES_DIR, exist_ok=True)
    os.makedirs(UPLOADS_DIR, exist_ok=True)
    con = connect()
    con.execute("PRAGMA journal_mode = WAL")
    con.executescript(SCHEMA)
    migrate(con)
    con.commit()
    if con.execute("SELECT COUNT(*) FROM rounds").fetchone()[0] == 0:
        load_seed(con)
    con.close()


def load_seed(con):
    """Loads seed/challenges.json (rounds, challenges, hints) and copies attachments."""
    with open(os.path.join(SEED_DIR, "challenges.json"), encoding="utf-8") as f:
        seed = json.load(f)
    src_files = os.path.join(SEED_DIR, "files")
    if os.path.isdir(src_files):
        for name in os.listdir(src_files):
            shutil.copy2(os.path.join(src_files, name), os.path.join(FILES_DIR, name))
    for rpos, r in enumerate(seed["rounds"]):
        cur = con.execute("INSERT INTO rounds (name, description, position, state) VALUES (?,?,?,?)",
                          (r["name"], r.get("description", ""), rpos, r.get("state", "hidden")))
        rid = cur.lastrowid
        for cpos, c in enumerate(r["challenges"]):
            cur = con.execute(
                "INSERT INTO challenges (round_id, title, category, description, points, kind, flags, case_insensitive,"
                " bonus_points, bonus_prompt, files, position, visible) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1)",
                (rid, c["title"], c.get("category", ""), c.get("description", ""), c["points"], c.get("kind", "flag"),
                 json.dumps(c.get("flags", [])), 1 if c.get("case_insensitive", True) else 0,
                 c.get("bonus_points", 0), c.get("bonus_prompt", ""), json.dumps(c.get("files", [])), cpos))
            cid = cur.lastrowid
            for hpos, h in enumerate(c.get("hints", [])):
                con.execute("INSERT INTO hints (challenge_id, content, cost, position) VALUES (?,?,?,?)",
                            (cid, h["content"], h.get("cost", 5), hpos))
    con.commit()


def now():
    return time.time()
