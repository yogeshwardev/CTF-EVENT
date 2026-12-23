#!/bin/bash
set -e
: "${LAB_SECRET:?LAB_SECRET must be set}"
: "${LAB_USERS:=40}"
getent group labusers >/dev/null || groupadd labusers
for i in $(seq 1 "$LAB_USERS"); do
  u=$(printf 'lab%02d' "$i")
  if [ ! -d "/home/$u/workshop" ] || ! id "$u" >/dev/null 2>&1; then
    /usr/local/sbin/setup-lab-user "$u" >/dev/null
  else
    pw=$(printf '%s' "$u" | openssl dgst -sha256 -hmac "$LAB_SECRET" | awk '{print $NF}' | cut -c1-10)
    echo "$u:$pw" | chpasswd
  fi
done
echo "jumpbox ready with $LAB_USERS lab accounts"
mkdir -p /etc/ssh/keys && chmod 700 /etc/ssh/keys
for t in rsa ecdsa ed25519; do
  [ -s "/etc/ssh/keys/ssh_host_${t}_key" ] || ssh-keygen -q -N "" -t "$t" -f "/etc/ssh/keys/ssh_host_${t}_key"
done
exec /usr/sbin/sshd -D -e
