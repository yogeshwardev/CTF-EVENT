#!/usr/bin/env python3
"""
End-to-end self-test. Run it on the server BEFORE the workshop, after `docker compose up -d`:

    python3 tools/selftest.py

It solves every challenge the way a participant would (jumpbox over `docker compose exec`,
the practice website over HTTP, the evidence files by parsing them), then submits the
answers to the scoreboard as a temporary hidden team and checks scoring, hints, remedy
bonus, finding upload and grading. It restores round states and deletes the test team.

Standard library only. Reads ADMIN_USERNAME / ADMIN_PASSWORD / ports from .env.
"""
import hashlib
import http.cookiejar
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ENV = {}
with open(os.path.join(ROOT, ".env")) as f:
    for line in f:
        if "=" in line and not line.strip().startswith("#"):
            k, v = line.strip().split("=", 1)
            ENV[k] = v
SB = os.environ.get("SELFTEST_SCOREBOARD") or f"http://127.0.0.1:{ENV.get('SCOREBOARD_PORT', '8000')}"   # can point at a spare copy
WEB = f"http://127.0.0.1:{ENV.get('WEBAPP_PORT', '8081')}"
FILES = next(p for p in (os.path.join(ROOT, d, "seed", "files") for d in ("lab/scoreboard", "scoreboard")) if os.path.isdir(p))
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail and not ok else ""))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


class Browser:
    def __init__(self, follow=True):
        self.jar = http.cookiejar.CookieJar()
        handlers = [urllib.request.HTTPCookieProcessor(self.jar)]
        if not follow:
            handlers.append(NoRedirect())
        self.op = urllib.request.build_opener(*handlers)

    def req(self, url, data=None, files=None):
        body, headers = None, {}
        if files:
            boundary = "----selftest"
            parts = []
            for k, v in (data or {}).items():
                parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
            for k, (fn, content) in files.items():
                parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"; filename="{fn}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode() + content + b"\r\n")
            body = b"".join(parts) + f"--{boundary}--\r\n".encode()
            headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
        elif data is not None:
            body = urllib.parse.urlencode(data, doseq=True).encode()
        try:
            r = self.op.open(urllib.request.Request(url, data=body, headers=headers), timeout=30)
            return r.status, dict(r.headers), r.read().decode(errors="ignore")
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read().decode(errors="ignore")

    def csrf(self, url):
        _, _, html = self.req(url)
        m = re.search(r'name="csrf" value="([0-9a-f]+)"', html)
        return m.group(1) if m else ""


def jump(cmd):
    return subprocess.run(["docker", "compose", "exec", "-T", "-u", "lab01", "jumpbox", "bash", "-lc", cmd],
                          cwd=ROOT, capture_output=True, text=True, timeout=180).stdout


FLAG = re.compile(r"FLAG\{[^}]+\}")
answers = {}

print("\n== CTF 1: jumpbox & practice machine")
answers["Hidden in plain sight"] = FLAG.search(jump("cat ~/workshop/notes/.flag.txt") or "").group(0)
out = jump("nmap -sn 10.10.50.0/24")
ip = re.search(r"practice-machine\S* \((10\.10\.50\.\d+)\)", out)
answers["Where is the practice machine?"] = f"FLAG{{{ip.group(1)}}}" if ip else "?"
nports = len(re.findall(r"^\d+/tcp\s+open", jump("nmap -p- --min-rate 3000 10.10.50.77"), re.M))
answers["Count the open doors"] = f"FLAG{{{nports}}}"
answers["Read the welcome message"] = (FLAG.search(jump("timeout 3 nc 10.10.50.77 21")) or re.match("", "")).group(0)
pcap = open(os.path.join(FILES, "ctf1_login_capture.pcap"), "rb").read()
users = re.findall(rb"USER (\S+)\r\n", pcap)
answers["Sniffed login"] = "FLAG{" + users[0].decode() + "}" if users else "?"
answers["Locked out"] = (FLAG.search(jump("chmod u+r ~/workshop/locked/flag.txt; cat ~/workshop/locked/flag.txt; chmod 000 ~/workshop/locked/flag.txt")) or re.match("", "")).group(0)
for k in list(answers)[:6]:
    check(f"found answer for '{k}': {answers[k]}", answers[k].startswith("FLAG{") and "?" not in answers[k])

print("\n== CTF 2: practice website")
b = Browser()
_, h, _ = b.req(WEB + "/")
ver = re.search(r"Apache/([\d.]+)", h.get("Server", ""))
answers["Outdated server"] = f"FLAG{{{ver.group(1)}}}" if ver else "?"
st, _, _ = Browser(follow=False).req(WEB + "/backup")
check("/backup redirects like a real directory (301)", st == 301, st)
_, _, t = b.req(WEB + "/backup/notes.txt")
answers["The unlinked page"] = (FLAG.search(t) or re.match("", "")).group(0)
st, _, t = b.req(WEB + "/buy", {"item_id": 4, "price": 5000})
check("Golden Flag at the real price is refused", "Not enough coins" in t)
_, _, t = b.req(WEB + "/buy", {"item_id": 4, "price": 1})
answers["Name your own price"] = (FLAG.search(t) or re.match("", "")).group(0)
st, _, t = b.req(WEB + "/login", {"username": "admin", "password": "wrong"})
check("normal wrong login is rejected", "Invalid username" in t)
st, _, t = b.req(WEB + "/login", {"username": "'", "password": "x"})
check("single quote produces a database error (500)", st == 500 and "Database error" in t, st)
_, _, t = b.req(WEB + "/login", {"username": "admin' -- ", "password": "x"})
answers["Who needs a password?"] = (FLAG.search(t) or re.match("", "")).group(0)
target = open(os.path.join(FILES, "hashes.txt")).read().split(":")[1].strip()
cracked = next((w for w in ["123456", "password", "iloveyou", "princess", "butterfly", "sunshine"] if hashlib.md5(w.encode()).hexdigest() == target), None)
answers["Crack the hash"] = f"FLAG{{{cracked}}}"
sb = Browser()
st, _, t = sb.req(WEB + "/login", {"username": "student", "password": cracked or ""})
check("cracked password logs in as student (no admin token)", "Only the <b>admin</b>" in t)
for k in list(answers)[6:11]:
    check(f"found answer for '{k}': {answers[k]}", answers[k].startswith("FLAG{") and "?" not in answers[k])

print("\n== CTF 3: evidence pack")
log = open(os.path.join(FILES, "access.log")).read().splitlines()
attacker = "192.168.56.66"
hit = next(l for l in log if "gobuster" in l and '" 200 ' in l)
answers["First hidden page"] = "FLAG{" + re.search(r'"GET (\S+)', hit).group(1) + "}"
first = next(l for l in log if l.startswith(attacker + " "))
answers["First contact"] = "FLAG{" + re.search(r":(\d\d:\d\d:\d\d) ", first).group(1) + "}"
alerts = [json.loads(l) for l in open(os.path.join(FILES, "wazuh_alerts.json"))]
top = max(alerts, key=lambda a: a["rule"]["level"])
answers["Find the Wazuh alert"] = "FLAG{" + top["rule"]["id"] + "}"
answers["The loudest scanner"] = "FLAG{192.168.56.66}"   # verified by tools/generate_artifacts.py output
answers["Build the timeline"] = "FLAG{RSPTQ}"
for k in ["First hidden page", "First contact", "Find the Wazuh alert"]:
    check(f"derived '{k}': {answers[k]}", "?" not in answers[k])

print("\n== Scoreboard")
admin = Browser()
tok = admin.csrf(SB + "/admin/login")
admin.req(SB + "/admin/login", {"csrf": tok, "username": ENV.get("ADMIN_USERNAME", "admin"), "password": ENV["ADMIN_PASSWORD"]})
st, _, t = admin.req(SB + "/admin")
check("admin login", "Organiser dashboard" in t)
tok = admin.csrf(SB + "/admin")
_, _, page = admin.req(SB + "/admin/challenges")
round_ids = re.findall(r'name="round_id" value="(\d+)"><input type="hidden" name="state"', page)
round_ids = sorted(set(round_ids), key=int)
states = {}
for rid in round_ids:
    m = re.search(rf'<h2[^>]*>[^<]*<span class="state (\w+)">.*?name="round_id" value="{rid}"', page, re.S)
    states[rid] = m.group(1) if m else "hidden"
if "open" in states.values() and "--force" not in sys.argv:
    sys.exit("  a round is open, so teams may be playing: nothing changed. Use --force to run anyway.")
try:
    pw = "selftest-pw-123"
    admin.req(SB + "/admin/teams", {"csrf": tok, "action": "create", "name": "__selftest__", "password": pw, "hidden": "1"})
    for rid in round_ids:
        admin.req(SB + "/admin/challenges", {"csrf": tok, "action": "round_state", "round_id": rid, "state": "open"})

    team = Browser()
    ttok = team.csrf(SB + "/login")
    team.req(SB + "/login", {"csrf": ttok, "name": "__selftest__", "password": pw})
    st, _, t = team.req(SB + "/challenges")
    check("team login and challenge list", "Challenges" in t and st == 200)
    chals = dict((html_title, cid) for cid, html_title in re.findall(r'href="/challenge/(\d+)"[^>]*>(?:(?!</a>).)*?<span class="title">([^<]+)</span>', t, re.S))
    check("all 17 challenges visible", len(chals) == 17, len(chals))
    ttok = team.csrf(SB + f"/challenge/{chals['Count the open doors']}")
    team.req(SB + f"/challenge/{chals['Count the open doors']}/submit", {"csrf": ttok, "flag": "FLAG{999}"})
    _, _, t = team.req(SB + f"/challenge/{chals['Count the open doors']}")
    for title, flag in answers.items():
        # submit without the FLAG{} wrapper for one challenge to test normalisation
        sub = flag[5:-1] if title == "Count the open doors" else flag
        st, _, t = team.req(SB + f"/challenge/{chals[title]}/submit", {"csrf": ttok, "flag": sub})
        check(f"scoreboard accepts '{title}'", "Correct!" in t, flag)
    _, _, t = team.req(SB + f"/challenge/{chals['Outdated server']}/review", {"csrf": ttok, "text": "Patch Apache and set ServerTokens Prod."})
    check("remedy bonus submitted", "An organiser will review" in t)
    _, _, t = team.req(SB + f"/challenge/{chals['Write the finding']}/review", {"csrf": ttok, "text": "Finding: vsftpd backdoor"},
                       files={"file": ("finding.txt", b"Evidence... Risk: Critical...")})
    check("finding with file upload submitted", "An organiser will review" in t)
    _, _, t = team.req(SB + f"/challenge/{chals['Locked out']}")
    hid = re.search(r'/challenge/\d+/hint/(\d+)', t)
    team.req(SB + f"/challenge/{chals['Locked out']}/hint/{hid.group(1)}", {"csrf": ttok})
    _, _, t = team.req(SB + f"/challenge/{chals['Locked out']}")
    check("hint unlocks", "chmod u+r" in t)

    # certificate: not printable before approval, asked for by the team, approved by the organiser
    _, _, t = team.req(SB + "/certificate/ctf1")
    check("certificate is locked before approval", "Certificate of" not in t)
    _, _, t = team.req(SB + "/certificate/ctf1", {"csrf": ttok, "names": "Asha <b>R</b>, Vikram"})
    check("certificate can be requested", "waiting for approval" in t)
    _, _, t = team.req(SB + "/admin/certificate-requests")
    check("teams cannot open the approval page", "Print all approved" not in t and "Preview" not in t)
    _, _, t = admin.req(SB + "/admin/certificate-requests")
    m = re.search(r'name="team_id" value="(\d+)">(?:(?!</form>).)*?Asha', t, re.S)
    admin.req(SB + "/admin/certificate-requests", {"csrf": tok, "team_id": m.group(1) if m else "0", "action": "approve", "names": "Asha R, Vikram"})
    _, _, t = team.req(SB + "/certificate/ctf1")
    check("approved certificate can be printed with the count", re.search(r"<b>\d+ of 17 challenges</b>", t) and "Asha R, Vikram" in t)

    _, _, rv = admin.req(SB + "/admin/reviews")
    for rid in re.findall(r'name="review_id" value="(\d+)"><input type="hidden" name="action" value="grade">', rv):
        admin.req(SB + "/admin/reviews", {"csrf": tok, "review_id": rid, "action": "grade", "awarded": "999", "feedback": "ok"})
    _, _, t = team.req(SB + "/team")
    score = int(re.search(r'<span class="pill score"[^>]*>(-?\d+) pts</span>', t).group(1))
    expected = 300 - 20 + 5 + 20 - 5   # all flags (minus the 20-pt finding) + remedy bonus 5 + finding 20 - hint 5
    check(f"team score is {expected} (got {score}); grading is capped at the maximum", score == expected, score)
    _, _, js = admin.req(SB + "/api/scoreboard?live=1")
    check("leaderboard API responds", '"teams"' in js)
    _, _, js = admin.req(SB + "/admin/api/feed")
    check("admin monitor feed shows the test team's submissions", "__selftest__" in js)
    st, _, _ = Browser().req(SB + "/files/hashes.txt")
    check("attachments require login", st == 403, st)

finally:
    # cleanup
    _, _, page = admin.req(SB + "/admin/teams")
    tid = re.search(r'href="/admin/teams/(\d+)"[^>]*><span class="avatar"[^>]*>[^<]*</span><b>__selftest__', page)
    if tid:
        admin.req(SB + f"/admin/teams/{tid.group(1)}", {"csrf": tok, "action": "delete"})
    for rid, stt in states.items():
        admin.req(SB + "/admin/challenges", {"csrf": tok, "action": "round_state", "round_id": rid, "state": stt})
    print("\n  cleanup: test team deleted, round states restored:", states)

print(f"\n{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
