# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (c) 2026 Smersh

import socket, struct, os, time, sys, threading

MAGIC = 0x2112A442
STUN = [("162.159.207.1", 3478), ("162.159.207.0", 3478)]

def discover(sock):
    for server in STUN:
        tx = os.urandom(12)
        sock.sendto(struct.pack("!HHI12s", 1, 0, MAGIC, tx), server)
        end = time.time() + 5
        while time.time() < end:
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            if addr != server or len(data) < 20 or data[8:20] != tx:
                continue
            off = 20
            while off + 4 <= len(data):
                typ, length = struct.unpack_from("!HH", data, off)
                value = data[off+4:off+4+length]
                if typ == 0x0020 and length >= 8 and value[1] == 1:
                    port = struct.unpack_from("!H", value, 2)[0] ^ 0x2112
                    ipn = struct.unpack_from("!I", value, 4)[0] ^ MAGIC
                    return socket.inet_ntoa(struct.pack("!I", ipn)), port
                if typ == 0x0001 and length >= 8 and value[1] == 1:
                    return socket.inet_ntoa(value[4:8]), struct.unpack_from("!H", value, 2)[0]
                off += 4 + ((length + 3) // 4) * 4
    return None

if len(sys.argv) != 2 or ":" not in sys.argv[1]:
    raise SystemExit("Usage: py -3 punch_idle_pc.py PHONE_IP:PHONE_PORT")
h, p = sys.argv[1].rsplit(":", 1)
peer = (h, int(p))
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 0))
sock.settimeout(0.2)
mapped = discover(sock)
if not mapped:
    raise SystemExit("STUN failed")
print(f"PC ENDPOINT: {mapped[0]}:{mapped[1]}", flush=True)
print(f"PHONE: {peer[0]}:{peer[1]}", flush=True)
print("Commands: pause = stop all UDP sends; resume = resume; quit = exit.", flush=True)
paused = threading.Event()
stop = threading.Event()

def commands():
    while not stop.is_set():
        try:
            cmd = input().strip().lower()
        except EOFError:
            return
        if cmd == "pause":
            paused.set()
            print("PAUSED: socket remains open; no UDP sends.", flush=True)
        elif cmd == "resume":
            paused.clear()
            print("RESUMED: punching.", flush=True)
        elif cmd == "quit":
            stop.set()
            return

threading.Thread(target=commands, daemon=True).start()
last = 0.0
try:
    while not stop.is_set():
        now = time.time()
        if not paused.is_set() and now - last >= 0.5:
            sock.sendto(b"ADAPTX-PUNCH", peer)
            last = now
        try:
            data, addr = sock.recvfrom(2048)
            print(f"RX {addr}: {data!r}", flush=True)
            if data.startswith(b"ADAPTX-PUNCH"):
                sock.sendto(b"ADAPTX-PONG", addr)
        except socket.timeout:
            pass
finally:
    stop.set()
    sock.close()
    print("Socket closed.", flush=True)
