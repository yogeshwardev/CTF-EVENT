#!/usr/bin/env python3
"""
Generates the downloadable evidence files used by the CTF rounds.

  CTF 1  ctf1_login_capture.pcap      cleartext FTP login (find the username)
  CTF 2  hashes.txt                   unsalted MD5 hashes (John the Ripper)
  CTF 3  defender_traffic.pcap        port scans + FTP backdoor shell
         access.log                   web server log (dir brute force, SQLi)
         auth.log                     system log (new user created)
         wazuh_alerts.json            Wazuh alerts (one JSON object per line)
         finding_template.md          one-page finding template

Output is deterministic (fixed random seed) so the answers in
docs/INSTRUCTOR_GUIDE.md always match.

Usage:  pip install scapy && python3 tools/generate_artifacts.py
"""
import hashlib
import json
import os
import random
from datetime import datetime, timedelta, timezone

from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR, DNSRR, Ether, ARP, Raw, wrpcap

random.seed(20261223)
OUT = os.path.join(os.path.dirname(__file__), "..", "scoreboard", "seed", "files")
os.makedirs(OUT, exist_ok=True)
IST = timezone(timedelta(hours=5, minutes=30))

MAC = {}


def mac(ip):
    if ip not in MAC:
        MAC[ip] = "08:00:27:%02x:%02x:%02x" % (random.randint(0, 255), random.randint(0, 255), random.randint(0, 255))
    return MAC[ip]


def eth(src, dst):
    return Ether(src=mac(src), dst=mac(dst))


class Capture:
    def __init__(self):
        self.pkts = []

    def add(self, pkt, t):
        pkt.time = t
        self.pkts.append(pkt)

    def save(self, name):
        self.pkts.sort(key=lambda p: float(p.time))
        wrpcap(os.path.join(OUT, name), self.pkts)
        print(f"  wrote {name} ({len(self.pkts)} packets)")


class TCPSession:
    """Builds a realistic TCP conversation (handshake, data, FIN)."""

    def __init__(self, cap, cli, srv, dport, t, sport=None):
        self.cap, self.cli, self.srv, self.dport = cap, cli, srv, dport
        self.sport = sport or random.randint(40000, 60000)
        self.cseq = random.randint(1, 2**31)
        self.sseq = random.randint(1, 2**31)
        self.t = t
        self._pkt("c", "S")
        self.cseq += 1
        self._pkt("s", "SA", ack=self.cseq)
        self.sseq += 1
        self._pkt("c", "A")

    def _tick(self, lo=0.0005, hi=0.003):
        self.t += random.uniform(lo, hi)
        return self.t

    def _pkt(self, who, flags, data=b"", ack=None):
        if who == "c":
            p = eth(self.cli, self.srv) / IP(src=self.cli, dst=self.srv) / TCP(
                sport=self.sport, dport=self.dport, flags=flags, seq=self.cseq,
                ack=0 if flags == "S" else (ack or self.sseq), window=64240)
        else:
            p = eth(self.srv, self.cli) / IP(src=self.srv, dst=self.cli) / TCP(
                sport=self.dport, dport=self.sport, flags=flags, seq=self.sseq,
                ack=ack or self.cseq, window=65160)
        if data:
            p = p / Raw(load=data)
        self.cap.add(p, self._tick())

    def client(self, data, delay=0.0):
        self.t += delay
        data = data.encode() if isinstance(data, str) else data
        self._pkt("c", "PA", data)
        self.cseq += len(data)
        self._pkt("s", "A")

    def server(self, data, delay=0.0):
        self.t += delay
        data = data.encode() if isinstance(data, str) else data
        self._pkt("s", "PA", data)
        self.sseq += len(data)
        self._pkt("c", "A")

    def close(self, delay=0.01):
        self.t += delay
        self._pkt("c", "FA")
        self.cseq += 1
        self._pkt("s", "FA")
        self.sseq += 1
        self._pkt("c", "A")
        return self.t


def ts(dt):
    return dt.timestamp()


def dns_lookup(cap, cli, dns_srv, name, answer, t):
    qid = random.randint(1, 65000)
    sport = random.randint(30000, 60000)
    cap.add(eth(cli, dns_srv) / IP(src=cli, dst=dns_srv) / UDP(sport=sport, dport=53) /
            DNS(id=qid, rd=1, qd=DNSQR(qname=name)), t)
    cap.add(eth(dns_srv, cli) / IP(src=dns_srv, dst=cli) / UDP(sport=53, dport=sport) /
            DNS(id=qid, qr=1, aa=1, rd=1, ra=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, rdata=answer)), t + 0.002)


def ping(cap, a, b, t, n=4):
    for i in range(n):
        cap.add(eth(a, b) / IP(src=a, dst=b) / ICMP(type=8, id=0x1d2c, seq=i + 1) / Raw(b"abcdefghijklmnopqrstuvwabcdefghi"), t + i)
        cap.add(eth(b, a) / IP(src=b, dst=a) / ICMP(type=0, id=0x1d2c, seq=i + 1) / Raw(b"abcdefghijklmnopqrstuvwabcdefghi"), t + i + 0.0004)


def http_get(cap, cli, srv, path, t, host, body="<html><body>OK</body></html>", ua="Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0", code="200 OK"):
    s = TCPSession(cap, cli, srv, 80, t)
    s.client(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\nAccept: */*\r\nConnection: close\r\n\r\n")
    s.server(f"HTTP/1.1 {code}\r\nServer: Apache/2.2.8 (Ubuntu) DAV/2\r\nContent-Type: text/html\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}", delay=0.004)
    return s.close()


# --------------------------------------------------------------------------
# CTF 1: cleartext FTP login capture
# --------------------------------------------------------------------------
def ctf1_capture():
    cap = Capture()
    base = datetime(2026, 12, 18, 15, 12, 3, tzinfo=IST)
    kali, practice, ws, gw = "192.168.56.20", "192.168.56.101", "192.168.56.30", "192.168.56.1"
    t = ts(base)

    cap.add(eth(kali, "ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=kali, pdst=practice), t)
    cap.pkts[-1][Ether].dst = "ff:ff:ff:ff:ff:ff"
    cap.add(eth(practice, kali) / ARP(op=2, psrc=practice, pdst=kali, hwsrc=mac(practice), hwdst=mac(kali)), t + 0.001)
    ping(cap, kali, practice, t + 0.2)
    dns_lookup(cap, ws, gw, "practice.lab.local", practice, t + 5.1)
    http_get(cap, ws, practice, "/", t + 5.3, "practice.lab.local", "<html><head><title>Metasploitable2 - Linux</title></head><body>Welcome</body></html>")
    http_get(cap, ws, practice, "/favicon.ico", t + 5.6, "practice.lab.local", "Not Found", code="404 Not Found")

    # The cleartext FTP login (answer: svc_backup)
    s = TCPSession(cap, kali, practice, 21, t + 9.42)
    s.server("220 (vsFTPd 2.3.4)\r\n", delay=0.02)
    s.client("USER svc_backup\r\n", delay=1.8)
    s.server("331 Please specify the password.\r\n", delay=0.01)
    s.client("PASS Backup@2026\r\n", delay=2.3)
    s.server("230 Login successful.\r\n", delay=0.05)
    s.client("SYST\r\n", delay=0.4)
    s.server("215 UNIX Type: L8\r\n", delay=0.01)
    s.client("PWD\r\n", delay=1.1)
    s.server('257 "/home/svc_backup"\r\n', delay=0.01)
    s.client("QUIT\r\n", delay=3.0)
    s.server("221 Goodbye.\r\n", delay=0.01)
    s.close()

    # Failed attempt by someone else, to make it a little less trivial
    s = TCPSession(cap, ws, practice, 21, t + 30.7)
    s.server("220 (vsFTPd 2.3.4)\r\n", delay=0.02)
    s.client("USER anonymous\r\n", delay=0.9)
    s.server("331 Please specify the password.\r\n", delay=0.01)
    s.client("PASS guest@\r\n", delay=0.8)
    s.server("530 Login incorrect.\r\n", delay=1.2)
    s.client("QUIT\r\n", delay=0.5)
    s.server("221 Goodbye.\r\n", delay=0.01)
    s.close()

    for i in range(6):
        dns_lookup(cap, ws, gw, random.choice(["intranet.lab.local", "printer.lab.local", "wpad.lab.local"]), "192.168.56.%d" % random.randint(2, 9), t + 40 + i * 3.3)
    ping(cap, ws, practice, t + 60, n=3)
    cap.save("ctf1_login_capture.pcap")


# --------------------------------------------------------------------------
# CTF 2: password hashes
# --------------------------------------------------------------------------
def ctf2_hashes():
    users = [("student", "butterfly")]
    with open(os.path.join(OUT, "hashes.txt"), "w") as f:
        for u, p in users:
            f.write(f"{u}:{hashlib.md5(p.encode()).hexdigest()}\n")
    print("  wrote hashes.txt")


# --------------------------------------------------------------------------
# CTF 3: the defender's evidence pack
# --------------------------------------------------------------------------
DAY = datetime(2026, 12, 19, tzinfo=IST)
VICTIM, ATTACKER, SCAN_A, SCAN_B, USER1, USER2 = (
    "192.168.56.101", "192.168.56.66", "192.168.56.23", "192.168.56.41", "192.168.56.15", "192.168.56.18")


def at(h, m, s, us=0):
    return DAY.replace(hour=h, minute=m, second=s, microsecond=us)


TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080]
OPEN_PORTS = {21, 22, 23, 25, 53, 80, 111, 139, 445, 512, 513, 514, 1099, 1524, 2049, 2121, 3306, 3632, 5432, 5900, 6000, 6667, 8009, 8180}


def syn_scan(cap, src, ports, t0, rate):
    sport = random.randint(40000, 60000)
    t = t0
    for p in ports:
        t += rate * random.uniform(0.6, 1.4)
        cap.add(eth(src, VICTIM) / IP(src=src, dst=VICTIM, ttl=64) / TCP(sport=sport, dport=p, flags="S", seq=random.randint(1, 2**31), window=1024), t)
        if p in OPEN_PORTS:
            cap.add(eth(VICTIM, src) / IP(src=VICTIM, dst=src) / TCP(sport=p, dport=sport, flags="SA", seq=random.randint(1, 2**31), window=5840), t + 0.0003)
            cap.add(eth(src, VICTIM) / IP(src=src, dst=VICTIM) / TCP(sport=sport, dport=p, flags="R"), t + 0.0005)
        else:
            cap.add(eth(VICTIM, src) / IP(src=VICTIM, dst=src) / TCP(sport=p, dport=sport, flags="RA", window=0), t + 0.0003)
    return t


def ctf3_pcap():
    cap = Capture()
    # Benign background
    for i in range(12):
        http_get(cap, random.choice([USER1, USER2]), VICTIM, random.choice(["/", "/products", "/about", "/static/style.css"]), ts(at(9, 2, 0) + timedelta(minutes=i * 3, seconds=random.randint(0, 59))), "192.168.56.101")
    ping(cap, USER1, VICTIM, ts(at(9, 35, 10)))

    # Scanner A: 20 common ports
    syn_scan(cap, SCAN_A, TOP_PORTS, ts(at(9, 41, 12)), 0.05)

    # Scanner B: 100 ports, three passes (more packets than the attacker but fewer distinct ports),
    # plus a large legitimate download so it "looks busy" in Statistics > Endpoints.
    b_ports = sorted(random.sample(range(1, 1024), 100))
    t = ts(at(9, 52, 3))
    for _ in range(3):
        t = syn_scan(cap, SCAN_B, b_ports, t + 1, 0.01)
    s = TCPSession(cap, SCAN_B, VICTIM, 80, ts(at(9, 55, 40)))
    s.client("GET /downloads/manual.pdf HTTP/1.1\r\nHost: 192.168.56.101\r\nUser-Agent: Wget/1.21.4\r\n\r\n")
    s.server("HTTP/1.1 200 OK\r\nServer: Apache/2.2.8 (Ubuntu) DAV/2\r\nContent-Type: application/pdf\r\nContent-Length: 1440000\r\n\r\n")
    for _ in range(1000):
        s.server(bytes(random.getrandbits(8) for _ in range(1440)))
    s.close()

    # ATTACKER: 1000 distinct ports (nmap default top-1000 style)
    a_ports = sorted(set(TOP_PORTS) | set(OPEN_PORTS) | set(random.sample(range(1, 10000), 1100)))[:1000]
    random.shuffle(a_ports)
    syn_scan(cap, ATTACKER, a_ports, ts(at(10, 4, 7)), 0.011)

    # Attacker browses the site (first access 10:06:45)
    http_get(cap, ATTACKER, VICTIM, "/", ts(at(10, 6, 45)), "192.168.56.101")
    http_get(cap, ATTACKER, VICTIM, "/login", ts(at(10, 6, 58)), "192.168.56.101")

    # Metasploit: vsftpd 2.3.4 backdoor (exploit/unix/ftp/vsftpd_234_backdoor)
    s = TCPSession(cap, ATTACKER, VICTIM, 21, ts(at(10, 21, 37)))
    s.server("220 (vsFTPd 2.3.4)\r\n", delay=0.01)
    s.client("USER nmCrv:)\r\n", delay=0.3)
    s.server("331 Please specify the password.\r\n", delay=0.01)
    s.client("PASS kZ9f2\r\n", delay=0.2)
    s.close(delay=1.0)
    sh = TCPSession(cap, ATTACKER, VICTIM, 6200, ts(at(10, 21, 40)))
    for cmd, out, d in [
        ("id\n", "uid=0(root) gid=0(root)\n", 2.1),
        ("uname -a\n", "Linux metasploitable 2.6.24-16-server #1 SMP Thu Apr 10 13:58:00 UTC 2008 i686 GNU/Linux\n", 6.3),
        ("cat /etc/shadow | head -3\n", "root:$1$/avpfBJ1$x0z8w5UF9Iv./DR9E9Lid.:14747:0:99999:7:::\ndaemon:*:14684:0:99999:7:::\nbin:*:14684:0:99999:7:::\n", 21.0),
        ("useradd -m -s /bin/bash support2\n", "", 61.0),
        ("echo 'support2:Welcome1' | chpasswd\n", "", 14.0),
        ("exit\n", "", 30.0),
    ]:
        sh.client(cmd, delay=d)
        if out:
            sh.server(out, delay=0.05)
    sh.close()

    # Later benign traffic
    for i in range(6):
        http_get(cap, USER2, VICTIM, random.choice(["/", "/products"]), ts(at(10, 40, 0) + timedelta(minutes=i * 3, seconds=random.randint(0, 59))), "192.168.56.101")
    cap.save("defender_traffic.pcap")


def apache_line(ip, dt, method, path, code, size, ua, ref="-"):
    return f'{ip} - - [{dt.strftime("%d/%b/%Y:%H:%M:%S %z")}] "{method} {path} HTTP/1.1" {code} {size} "{ref}" "{ua}"'


FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
GOBUSTER_WORDS = [
    ".bash_history", ".git/HEAD", ".htaccess", ".htpasswd", "_admin", "_backup", "admin", "admin.php", "administrator",
    "api", "archive", "assets", "backup", "backups", "bin", "blog", "cache", "cgi-bin", "config", "console", "css",
    "dashboard", "data", "db", "debug", "dev", "docs", "download", "downloads", "files", "images", "img", "include",
    "index.php", "js", "lib", "log", "login", "logs", "old", "panel", "phpinfo.php", "phpmyadmin", "private", "server-status",
    "setup", "sql", "static", "temp", "test", "tmp", "upload", "uploads", "user", "wp-admin", "wp-login.php",
]
HIT = {"backups": (200, 1532), "dashboard": (302, 0), "downloads": (301, 322), "index.php": (200, 4211), "login": (200, 2890),
       "phpinfo.php": (200, 48211), "server-status": (403, 294), "static": (301, 319)}


def ctf3_logs():
    lines = []

    def add(dt, line):
        lines.append((dt, line))

    # Benign users across the morning
    t = at(9, 2, 11)
    while t < at(11, 30, 0):
        ip = random.choice([USER1, USER2, "192.168.56.31"])
        ua = random.choice([FIREFOX, CHROME])
        for p, sz in random.sample([("/", 4211), ("/products", 6120), ("/about", 2033), ("/static/style.css", 3311), ("/static/logo.png", 12044), ("/login", 2890)], 3):
            add(t, apache_line(ip, t, "GET", p, 200, sz, ua, "http://192.168.56.101/"))
            t += timedelta(seconds=random.randint(1, 9))
        t += timedelta(seconds=random.randint(60, 420))

    # Scanner B fetched the manual
    add(at(9, 55, 40), apache_line(SCAN_B, at(9, 55, 40), "GET", "/downloads/manual.pdf", 200, 1440000, "Wget/1.21.4"))

    # Attacker: first access 10:06:45
    add(at(10, 6, 45), apache_line(ATTACKER, at(10, 6, 45), "GET", "/", 200, 4211, FIREFOX))
    add(at(10, 6, 46), apache_line(ATTACKER, at(10, 6, 46), "GET", "/static/style.css", 200, 3311, FIREFOX, "http://192.168.56.101/"))
    add(at(10, 6, 58), apache_line(ATTACKER, at(10, 6, 58), "GET", "/login", 200, 2890, FIREFOX, "http://192.168.56.101/"))
    add(at(10, 7, 20), apache_line(ATTACKER, at(10, 7, 20), "GET", "/products", 200, 6120, FIREFOX, "http://192.168.56.101/"))

    # Gobuster from 10:09:30 (alphabetical wordlist; /backups is the first hidden hit at 10:09:41)
    t = at(10, 9, 30)
    for i, w in enumerate(GOBUSTER_WORDS):
        if w == "backups":
            t = at(10, 9, 41)
        code, size = HIT.get(w, (404, 274))
        add(t, apache_line(ATTACKER, t, "GET", "/" + w, code, size, "gobuster/3.6"))
        if i % 3 == 2:
            t += timedelta(seconds=1)
    # Attacker looks at what was found
    add(at(10, 11, 2), apache_line(ATTACKER, at(10, 11, 2), "GET", "/backups/", 200, 1532, FIREFOX))
    add(at(10, 11, 9), apache_line(ATTACKER, at(10, 11, 9), "GET", "/backups/site_2026-11.tar.gz", 200, 884120, FIREFOX, "http://192.168.56.101/backups/"))
    add(at(10, 11, 40), apache_line(ATTACKER, at(10, 11, 40), "GET", "/phpinfo.php", 200, 48211, FIREFOX))

    # SQL injection attempts; success at 10:14:52
    for (h, m, s), q, code, size in [
        ((10, 13, 5), "username=admin&password=admin", 200, 2950),
        ((10, 13, 31), "username=admin%27&password=x", 500, 612),
        ((10, 14, 10), "username=admin%27+--&password=x", 200, 2950),
        ((10, 14, 52), "username=admin%27+OR+%271%27%3D%271%27+--+&password=x", 302, 0),
    ]:
        add(at(h, m, s), apache_line(ATTACKER, at(h, m, s), "GET", "/login?" + q, code, size, FIREFOX, "http://192.168.56.101/login"))
    add(at(10, 14, 53), apache_line(ATTACKER, at(10, 14, 53), "GET", "/dashboard", 200, 3877, FIREFOX, "http://192.168.56.101/login"))
    add(at(10, 15, 30), apache_line(ATTACKER, at(10, 15, 30), "GET", "/dashboard?view=users", 200, 5122, FIREFOX, "http://192.168.56.101/dashboard"))

    lines.sort(key=lambda x: x[0])
    with open(os.path.join(OUT, "access.log"), "w") as f:
        f.write("\n".join(l for _, l in lines) + "\n")
    print(f"  wrote access.log ({len(lines)} lines)")

    # ---- auth.log
    a = []

    def syslog(dt, prog, msg):
        a.append((dt, f'{dt.strftime("%b %d %H:%M:%S")} metasploitable {prog}: {msg}'))

    for hh in range(9, 12):
        for mm in (0, 17, 34, 51):
            pid = random.randint(3000, 5000)
            syslog(at(hh, mm, 1), f"CRON[{pid}]", "pam_unix(cron:session): session opened for user root by (uid=0)")
            syslog(at(hh, mm, 1), f"CRON[{pid}]", "pam_unix(cron:session): session closed for user root")
    syslog(at(9, 20, 14), "sshd[3121]", f"Accepted password for msfadmin from {USER1} port 51122 ssh2")
    syslog(at(9, 20, 14), "sshd[3121]", "pam_unix(sshd:session): session opened for user msfadmin by (uid=0)")
    syslog(at(9, 21, 2), "sudo", "msfadmin : TTY=pts/0 ; PWD=/home/msfadmin ; USER=root ; COMMAND=/usr/bin/apt-get update")
    syslog(at(9, 48, 40), "sshd[3188]", "pam_unix(sshd:session): session closed for user msfadmin")
    for i, u in enumerate(["root", "admin", "test"]):
        syslog(at(9, 43, 2 + i), f"sshd[{3201 + i}]", f"Failed password for invalid user {u} from {SCAN_A} port {40211 + i} ssh2")
    syslog(at(10, 4, 9), "sshd[3302]", f"Did not receive identification string from {ATTACKER}")
    syslog(at(10, 21, 39), "vsftpd[3355]", f"pam_unix(vsftpd:auth): authentication failure; logname= uid=0 euid=0 tty=ftp ruser=nmCrv:) rhost={ATTACKER}")
    syslog(at(10, 23, 5), "useradd[3401]", "new group: name=support2, GID=1003")
    syslog(at(10, 23, 5), "useradd[3401]", "new user: name=support2, UID=1003, GID=1003, home=/home/support2, shell=/bin/bash")
    syslog(at(10, 23, 19), "chpasswd[3407]", "pam_unix(chpasswd:chauthtok): password changed for support2")
    syslog(at(10, 31, 44), "sshd[3460]", f"Accepted password for support2 from {ATTACKER} port 43870 ssh2")
    syslog(at(10, 31, 44), "sshd[3460]", "pam_unix(sshd:session): session opened for user support2 by (uid=0)")
    syslog(at(10, 36, 2), "sshd[3460]", "pam_unix(sshd:session): session closed for user support2")
    a.sort(key=lambda x: x[0])
    with open(os.path.join(OUT, "auth.log"), "w") as f:
        f.write("\n".join(l for _, l in a) + "\n")
    print(f"  wrote auth.log ({len(a)} lines)")

    # ---- Wazuh alerts (alerts.json style, one object per line)
    alerts = []
    n = [1766118000]

    def alert(dt, rid, level, desc, groups, full_log, location, extra=None):
        n[0] += random.randint(1, 900)
        o = {"timestamp": dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0530",
             "rule": {"level": level, "description": desc, "id": str(rid), "firedtimes": 1, "groups": groups},
             "agent": {"id": "001", "name": "metasploitable", "ip": VICTIM},
             "manager": {"name": "wazuh-manager"},
             "id": f"{n[0]}.{random.randint(100000, 999999)}",
             "full_log": full_log, "decoder": {"name": groups[0]}, "location": location}
        if extra:
            o["data"] = extra
        alerts.append((dt, o))

    for dt, line in a:
        if "session opened for user root" in line:
            alert(dt, 5501, 3, "PAM: Login session opened.", ["pam", "syslog", "authentication_success"], line, "/var/log/auth.log")
        elif "Accepted password" in line:
            alert(dt, 5715, 3, "sshd: authentication success.", ["sshd", "syslog", "authentication_success"], line, "/var/log/auth.log")
        elif "Failed password" in line:
            alert(dt, 5710, 5, "sshd: Attempt to login using a non-existent user", ["sshd", "syslog", "authentication_failed", "invalid_login"], line, "/var/log/auth.log")
        elif "sudo" in line:
            alert(dt, 5402, 3, "Successful sudo to ROOT executed.", ["sudo", "syslog"], line, "/var/log/auth.log")
    alert(at(9, 41, 13), 86601, 3, "Suricata: Alert - ET SCAN Possible Nmap User-Agent Observed", ["suricata", "ids"], f"ET SCAN from {SCAN_A}", "/var/log/suricata/eve.json", {"srcip": SCAN_A})
    alert(at(10, 4, 8), 86601, 3, "Suricata: Alert - ET SCAN Possible Nmap User-Agent Observed", ["suricata", "ids"], f"ET SCAN from {ATTACKER}", "/var/log/suricata/eve.json", {"srcip": ATTACKER})
    alert(at(10, 4, 9), 5706, 6, "sshd: insecure connection attempt (scan).", ["sshd", "syslog", "recon"], f"Did not receive identification string from {ATTACKER}", "/var/log/auth.log", {"srcip": ATTACKER})
    alert(at(10, 9, 58), 31151, 10, "Multiple web server 400 error codes from same source ip.", ["web", "accesslog", "web_scan", "recon"], apache_line(ATTACKER, at(10, 9, 58), "GET", "/upload", 404, 274, "gobuster/3.6"), "/var/log/apache2/access.log", {"srcip": ATTACKER})
    alert(at(10, 13, 31), 31120, 5, "Web server 500 error code (Internal Error).", ["web", "accesslog", "errors"], apache_line(ATTACKER, at(10, 13, 31), "GET", "/login?username=admin%27&password=x", 500, 612, FIREFOX), "/var/log/apache2/access.log", {"srcip": ATTACKER})
    alert(at(10, 14, 52), 31103, 7, "SQL injection attempt.", ["web", "accesslog", "attack", "sql_injection"], apache_line(ATTACKER, at(10, 14, 52), "GET", "/login?username=admin%27+OR+%271%27%3D%271%27+--+&password=x", 302, 0, FIREFOX), "/var/log/apache2/access.log", {"srcip": ATTACKER, "url": "/login"})
    alert(at(10, 21, 39), 100200, 10, "vsftpd: USER name ending in ':)' - vsftpd 2.3.4 backdoor trigger.", ["vsftpd", "syslog", "attack"], f"ruser=nmCrv:) rhost={ATTACKER}", "/var/log/auth.log", {"srcip": ATTACKER})
    alert(at(10, 21, 41), 100201, 15, "Backdoor shell: root shell opened on TCP port 6200 (vsftpd 2.3.4 backdoor).", ["vsftpd", "backdoor", "attack", "pci_dss_11.4"], f"New inbound connection {ATTACKER} -> {VICTIM}:6200 uid=0", "netstat listening ports", {"srcip": ATTACKER, "dstport": "6200"})
    alert(at(10, 23, 5), 5902, 8, "New user added to the system.", ["adduser", "syslog"], "useradd[3401]: new user: name=support2, UID=1003, GID=1003, home=/home/support2, shell=/bin/bash", "/var/log/auth.log", {"dstuser": "support2"})
    alert(at(10, 23, 19), 5555, 3, "PAM: User changed password.", ["pam", "syslog"], "chpasswd[3407]: pam_unix(chpasswd:chauthtok): password changed for support2", "/var/log/auth.log")
    alerts.sort(key=lambda x: x[0])
    with open(os.path.join(OUT, "wazuh_alerts.json"), "w") as f:
        for _, o in alerts:
            f.write(json.dumps(o) + "\n")
    print(f"  wrote wazuh_alerts.json ({len(alerts)} alerts)")


FINDING_TEMPLATE = """# Security Finding (one page)

**Team name:**
**Date:**

## 1. Title
_One line, e.g. "Unauthenticated root shell via vsftpd 2.3.4 backdoor on 192.168.56.101"_

## 2. Summary
_Two or three sentences a manager can understand._

## 3. Evidence
| Time (IST) | Source | What we saw |
|------------|--------|-------------|
|            | pcap / access.log / auth.log / Wazuh |  |

## 4. Risk rating
_Critical / High / Medium / Low, and why._

## 5. Impact
_What could an attacker do? What data or systems are affected?_

## 6. Remedy
_Specific steps: patch/upgrade, disable service, input validation, parameterised queries, MFA, remove rogue account..._

## 7. Response (prepare, detect, contain, recover, learn)
_What should the security team do now and next time?_
"""


if __name__ == "__main__":
    print("Generating CTF artifacts into", os.path.abspath(OUT))
    ctf1_capture()
    ctf2_hashes()
    ctf3_pcap()
    ctf3_logs()
    with open(os.path.join(OUT, "finding_template.md"), "w") as f:
        f.write(FINDING_TEMPLATE)
    print("  wrote finding_template.md")
