#!/bin/bash
# Runs every minute on the server (ctf-watchdog.timer): restarts anything that stopped answering and backs up the scoreboard.
cd "$(dirname "$0")/../.." || exit 1
C="docker compose"
# 1. containers that stopped or were removed come back (does nothing when all of them run)
$C up -d --no-build --no-recreate 2>&1 | grep -E "Started|Created|rror"
# 2. running but not answering: restart just that one
for id in $(docker ps -q --filter health=unhealthy --filter "label=com.docker.compose.project=$(basename "$PWD")"); do
  echo "unhealthy, restarting $(docker inspect -f '{{.Name}}' "$id")"; docker restart -t 10 "$id"
done
# 3. consistent backup every 5 minutes, newest 150 kept
if [ $((10#$(date +%M) % 5)) -eq 0 ]; then
  $C exec -T scoreboard python - <<'PY' || echo "backup failed"
import glob, os, sqlite3, time
os.makedirs("/data/backups", exist_ok=True)
p = time.strftime("/data/backups/ctf-%Y%m%d-%H%M.db")
s = sqlite3.connect("/data/ctf.db", timeout=20); d = sqlite3.connect(p + ".tmp"); s.backup(d); d.close(); s.close()
os.replace(p + ".tmp", p)
open("/data/last_backup", "w").write(str(time.time()))
for old in sorted(glob.glob("/data/backups/ctf-*.db"))[:-150]: os.remove(old)
PY
fi
