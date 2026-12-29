# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (c) 2026 Smersh

import socket, struct, os, time, threading, sys

if len(sys.argv) != 2 or ":" not in sys.argv[1]:
    raise SystemExit("Usage: py -3 punch_pc_idle.py PHONE_IP:PHONE_PORT")

STUN = ("162.159.207.1", 3478)
MAGIC = 0x2112A442
host, port_s = sys.argv[1].rsplit(":", 1)
peer_addr = (host, int(port_s))

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(0.2)
sock.bind(("0.0.0.0", 0))

tx = os.urandom(12)
sock.sendto(struct.pack("!HHI12s", 1, 0, MAGIC, tx), STUN)
deadline = time.time() + 10
mapped = None
while time.time() < deadline:
    try:
        data, addr = sock.recvfrom(2048)
    except socket.timeout:
        continue
    if addr == STUN and len(data) >= 20 and data[8:20] == tx:
        off = 20
        while off + 4 <= len(data):
            typ, length = struct.unpack_from("!HH", data, off)
            value = data[off+4:off+4+length]
            if typ == 0x0020 and length >= 8 and value[1] == 1:
                port = struct.unpack_from("!H", value, 2)[0] ^ 0x2112
                ipn = struct.unpack_from("!I", value, 4)[0] ^ MAGIC
                mapped = (socket.inet_ntoa(struct.pack("!I", ipn)), port)
                break
            off += 4 + ((length + 3) // 4) * 4
        break

if not mapped:
    print("STUN failed; no mapped endpoint", flush=True)
    sock.close()
    raise SystemExit(1)

print(f"PC ENDPOINT: {mapped[0]}:{mapped[1]}", flush=True)
print(f"Sending to PHONE: {peer_addr[0]}:{peer_addr[1]}", flush=True)

paused = threading.Event()
stop = threading.Event()

def commands():
    print("Commands: pause / resume / quit", flush=True)
    while not stop.is_set():
        try:
            cmd = input().strip().lower()
        except EOFError:
            return
        if cmd == "pause":
            paused.set()
            print("PAUSED: no outgoing UDP probes; socket remains open", flush=True)
        elif cmd == "resume":
            paused.clear()
            print("RESUMED", flush=True)
        elif cmd == "quit":
            stop.set()
            return

threading.Thread(target=commands, daemon=True).start()
last_send = 0.0
try:
    while not stop.is_set():
        now = time.time()
        if not paused.is_set() and now - last_send >= 0.5:
            sock.sendto(b"ADAPTX-PUNCH", peer_addr)
            last_send = now
        try:
            data, addr = sock.recvfrom(2048)
            print(f"RX {addr}: {data!r}", flush=True)
            if data.startswith(b"ADAPTX-PUNCH"):
                sock.sendto(b"ADAPTX-PONG", addr)
        except socket.timeout:
            pass
except KeyboardInterrupt:
    pass
finally:
    stop.set()
    sock.close()
    print("Stopped; socket closed.", flush=True)
