#!/usr/bin/env python3
"""
CTF 2 practice website: "ByteBazaar", a deliberately vulnerable shop.

INTENTIONALLY VULNERABLE. Run only inside the isolated workshop lab.

  1. Server version   Server header advertises an outdated Apache (Nikto / curl -I)
  2. Unlinked page    /backup/ is not linked anywhere (Gobuster / dirb)
  3. Request value    /buy trusts the price sent by the browser (Burp Suite)
  4. Login bypass     /login builds SQL with string concatenation (sqlmap / manual)
  5. Password hash    users table stores unsalted MD5 (John the Ripper)
"""
import hashlib
import os
import secrets
import sqlite3
import time

from flask import Flask, abort, make_response, redirect, render_template, request, session, url_for
from waitress import serve

FLAG_BACKUP = "FLAG{h1dd3n_d1r3ct0r13s_4r3_n0t_s3cur1ty}"
FLAG_PRICE = "FLAG{n3v3r_trust_th3_cl13nt_pr1c3}"
FLAG_SQLI = "FLAG{sql_1nj3ct10n_byp4ss3s_l0g1n}"

app = Flask(__name__)
app.secret_key = os.environ.get("WEBAPP_SECRET", secrets.token_hex(16))
DB = "/tmp/bytebazaar.db"

PRODUCTS = [
    {"id": 1, "name": "Hacker Sticker Pack", "price": 20, "icon": "&#127991;", "desc": "Ten stickers for your laptop lid."},
    {"id": 2, "name": "Kali Dragon T-Shirt", "price": 80, "icon": "&#128085;", "desc": "Black cotton, glow-in-the-dark dragon."},
    {"id": 3, "name": "USB Rubber Duck (replica)", "price": 450, "icon": "&#129414;", "desc": "Display model, does not type."},
    {"id": 4, "name": "The Golden Flag", "price": 5000, "icon": "&#127942;", "desc": "Legendary item. Only the richest shoppers can afford it."},
]
WALLET = 100


def init_db():
    if os.path.exists(DB):
        os.remove(DB)
    con = sqlite3.connect(DB)
    con.executescript("""
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT, email TEXT);
        CREATE TABLE orders (id INTEGER PRIMARY KEY, username TEXT, item TEXT, total INTEGER);
    """)
    users = [
        ("admin", hashlib.md5(secrets.token_hex(24).encode()).hexdigest(), "admin", "admin@bytebazaar.lab"),
        ("student", hashlib.md5(b"butterfly").hexdigest(), "customer", "student@bytebazaar.lab"),
        ("priya", hashlib.md5(secrets.token_hex(24).encode()).hexdigest(), "customer", "priya@bytebazaar.lab"),
        ("arun", hashlib.md5(secrets.token_hex(24).encode()).hexdigest(), "customer", "arun@bytebazaar.lab"),
    ]
    con.executemany("INSERT INTO users (username, password, role, email) VALUES (?,?,?,?)", users)
    con.executemany("INSERT INTO orders (username, item, total) VALUES (?,?,?)",
                    [("priya", "Hacker Sticker Pack", 20), ("arun", "Kali Dragon T-Shirt", 80)])
    con.commit()
    con.close()
    os.chmod(DB, 0o444)


def ro_db():
    # Read-only connection: injected SQL can read but never modify the database.
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    # Stay up while everybody runs sqlmap: no single query may eat the memory or run for ever.
    con.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 64_000_000)
    stop = time.monotonic() + 8
    con.set_progress_handler(lambda: 1 if time.monotonic() > stop else 0, 20000)
    return con


@app.after_request
def headers(resp):
    resp.headers["X-Powered-By"] = "PHP/5.4.16"
    return resp


@app.errorhandler(404)
def not_found(_):
    body = ("<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head><title>404 Not Found</title></head><body>\n"
            "<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n<hr>\n"
            "<address>Apache/2.4.29 (Ubuntu) Server at bytebazaar.lab Port 80</address>\n</body></html>\n")
    return make_response(body, 404)


@app.route("/")
def index():
    return render_template("index.html", products=PRODUCTS, user=session.get("user"))


@app.route("/about")
def about():
    return render_template("about.html", user=session.get("user"))


@app.route("/robots.txt")
def robots():
    r = make_response("User-agent: *\nDisallow: /cgi-bin/\nDisallow: /tmp/\n")
    r.mimetype = "text/plain"
    return r


# ---- 2. Unlinked page ------------------------------------------------------
@app.route("/backup")
def backup_redirect():
    return redirect("/backup/", code=301)


@app.route("/backup/")
def backup_index():
    return render_template("dirlist.html")


@app.route("/backup/notes.txt")
def backup_notes():
    r = make_response(
        "Internal notes - DO NOT PUBLISH\n"
        "===============================\n"
        "- Move this folder off the web root before go-live (nobody will guess the URL anyway, right?)\n"
        "- DB user passwords are stored as MD5. Ask dev team about salting.\n"
        f"- Staff flag: {FLAG_BACKUP}\n")
    r.mimetype = "text/plain"
    return r


@app.route("/backup/site_old.zip")
def backup_zip():
    abort(403)


# ---- 3. Request value tampering ------------------------------------------
@app.route("/shop")
def shop():
    return render_template("shop.html", products=PRODUCTS, wallet=WALLET, user=session.get("user"))


@app.route("/buy", methods=["POST"])
def buy():
    try:
        item_id = int(request.form.get("item_id", 0))
        price = int(request.form.get("price", 0))  # VULNERABLE: price comes from the browser
    except ValueError:
        return render_template("result.html", ok=False, msg="Invalid request.", user=session.get("user")), 400
    item = next((p for p in PRODUCTS if p["id"] == item_id), None)
    if not item:
        return render_template("result.html", ok=False, msg="No such item.", user=session.get("user")), 400
    if price > WALLET:
        return render_template("result.html", ok=False, user=session.get("user"),
                               msg=f"Not enough coins: {item['name']} costs {price} coins and your wallet has {WALLET}.")
    if price < 0:
        return render_template("result.html", ok=False, msg="Nice try, but negative prices are blocked.", user=session.get("user"))
    msg = f"Purchase complete! You bought {item['name']} for {price} coins."
    prize = FLAG_PRICE if item_id == 4 else None
    return render_template("result.html", ok=True, msg=msg, prize=prize, user=session.get("user"))


# ---- 4. SQL injection login ----------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    username = request.values.get("username")
    password = request.values.get("password")
    if username is not None and password is not None:
        pw_hash = hashlib.md5(password.encode()).hexdigest()
        query = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password = '{pw_hash}'"  # VULNERABLE
        try:
            con = ro_db()
            row = con.execute(query).fetchone()
            con.close()
        except sqlite3.Error as e:
            return render_template("login.html", error=f"Database error: {e}", query=query, user=None), 500
        if row:
            session["user"] = row[1]
            session["role"] = row[2]
            return redirect(url_for("dashboard"))
        error = "Invalid username or password."
    return render_template("login.html", error=error, user=session.get("user"))


@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("login"))
    flag = FLAG_SQLI if session.get("role") == "admin" else None
    return render_template("dashboard.html", user=session["user"], role=session.get("role"), flag=flag)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


if __name__ == "__main__":
    init_db()
    print("ByteBazaar practice website listening on :80", flush=True)
    serve(app, host="0.0.0.0", port=80, ident="Apache/2.4.29 (Ubuntu)", threads=48, connection_limit=1000, backlog=2048, channel_timeout=60)
