#!/usr/bin/env python3
"""
CTF 1 practice machine. Listens on five TCP ports with realistic banners.
Only reachable from the jumpbox over the internal lab network.

  21  FTP     banner carries the "service message" flag
  22  SSH     banner only
  23  Telnet  login prompt (always rejects)
  80  HTTP    small web page
  3306 MySQL  greeting packet
"""
import asyncio

FTP_FLAG = "FLAG{b4nn3r_gr4bb1ng_r3v34ls_s3cr3ts}"


async def ftp(reader, writer):
    writer.write(("220-Welcome to the Glosys practice machine FTP service.\r\n"
                  "220-Authorised workshop use only. All activity is logged.\r\n"
                  f"220-Message of the day: {FTP_FLAG}\r\n"
                  "220 (vsFTPd 2.3.4)\r\n").encode())
    await writer.drain()
    try:
        while True:
            line = await asyncio.wait_for(reader.readline(), 60)
            if not line:
                break
            cmd = line.decode(errors="ignore").strip().upper()
            if cmd.startswith("USER"):
                writer.write(b"331 Please specify the password.\r\n")
            elif cmd.startswith("PASS"):
                writer.write(b"530 Login incorrect.\r\n")
            elif cmd.startswith("QUIT"):
                writer.write(b"221 Goodbye.\r\n")
                await writer.drain()
                break
            else:
                writer.write(b"530 Please login with USER and PASS.\r\n")
            await writer.drain()
    except Exception:
        pass
    writer.close()


async def ssh(reader, writer):
    writer.write(b"SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1\r\n")
    await writer.drain()
    try:
        await asyncio.wait_for(reader.read(256), 10)
    except Exception:
        pass
    writer.close()


async def telnet(reader, writer):
    writer.write(b"\r\nUbuntu 8.04\r\npractice login: ")
    await writer.drain()
    try:
        await asyncio.wait_for(reader.readline(), 30)
        writer.write(b"Password: ")
        await writer.drain()
        await asyncio.wait_for(reader.readline(), 30)
        writer.write(b"\r\nLogin incorrect\r\n")
        await writer.drain()
    except Exception:
        pass
    writer.close()


PAGE = b"""<html><head><title>Practice Machine</title></head><body>
<h1>Practice Machine</h1>
<p>This host is part of the Kali Linux Cybersecurity Workshop lab.</p>
<p>Services worth looking at: try connecting to each open port and read what it says.</p>
</body></html>"""


async def http(reader, writer):
    try:
        await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
        writer.write(b"HTTP/1.1 200 OK\r\nServer: Apache/2.2.8 (Ubuntu) DAV/2\r\nContent-Type: text/html\r\n"
                     b"Content-Length: " + str(len(PAGE)).encode() + b"\r\nConnection: close\r\n\r\n" + PAGE)
        await writer.drain()
    except Exception:
        pass
    writer.close()


async def mysql(reader, writer):
    payload = (b"\x0a" + b"5.0.51a-3ubuntu5\x00" + b"\x08\x00\x00\x00" + b"abcdefgh\x00" +
               b"\x2c\xa2" + b"\x08" + b"\x02\x00" + b"\x00" * 13 + b"ijklmnopqrst\x00")
    writer.write(len(payload).to_bytes(3, "little") + b"\x00" + payload)
    await writer.drain()
    try:
        await asyncio.wait_for(reader.read(512), 10)
    except Exception:
        pass
    writer.close()


async def main():
    servers = [await asyncio.start_server(h, "0.0.0.0", p)
               for h, p in [(ftp, 21), (ssh, 22), (telnet, 23), (http, 80), (mysql, 3306)]]
    print("practice machine services up on 21, 22, 23, 80, 3306", flush=True)
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(main())
