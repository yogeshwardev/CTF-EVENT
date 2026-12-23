#!/bin/bash
# (Re)creates one lab account with a fresh copy of the CTF 1 files.
# Usage: setup-lab-user lab07        (run as root inside the jumpbox)
set -e
u="$1"
[ -z "$u" ] && { echo "usage: $0 labNN"; exit 1; }
pw=$(printf '%s' "$u" | openssl dgst -sha256 -hmac "${LAB_SECRET:?LAB_SECRET not set}" | awk '{print $NF}' | cut -c1-10)
if ! id "$u" >/dev/null 2>&1; then
  useradd -m -s /bin/bash -G labusers "$u"
fi
echo "$u:$pw" | chpasswd
h="/home/$u"
rm -rf "$h/workshop"
mkdir -p "$h/workshop/notes" "$h/workshop/locked" "$h/workshop/tools"
cat > "$h/README.txt" <<TXT
Welcome, $u!

CTF 1 tasks (submit every answer on the scoreboard as FLAG{...}):

  1. Hidden file     - a flag is hidden somewhere under ~/workshop/notes
  2. Address         - what is the IP address of the practice machine?
  3. Open ports      - how many TCP ports are open on the practice machine?
  4. Service message - one of those services greets you with a flag
  5. Capture         - (on Kali) open ctf1_login_capture.pcap in Wireshark
  6. Permissions     - ~/workshop/locked/flag.txt cannot be read... fix it

Useful commands: ls -la, cd, cat, find, chmod, ip a, ping, nmap, nc
TXT
echo "Meeting at 3pm. Bring the lab report." > "$h/workshop/notes/todo.txt"
echo "Remember: files starting with a dot are not shown by plain 'ls'." > "$h/workshop/notes/tip.txt"
echo "Nothing to see here. Keep looking!" > "$h/workshop/notes/flag.txt"
echo "FLAG{h1dd3n_f1l3s_st4rt_w1th_4_d0t}" > "$h/workshop/notes/.flag.txt"
echo "FLAG{chm0d_f1x3s_p3rm1ss10ns}" > "$h/workshop/locked/flag.txt"
echo "nmap cheat sheet:  nmap -sn <net>/24   |   nmap -p- <ip>   |   nmap -sV <ip>" > "$h/workshop/tools/nmap.txt"
chown -R "$u:$u" "$h"
chmod 700 "$h"
chmod 000 "$h/workshop/locked/flag.txt"
