# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (c) 2026 Smersh

import socket, struct, os, time, sys

if len(sys.argv) != 2 or ":" not in sys.argv[1]:
    raise SystemExit("Usage: py -3 punch_pc.py PHONE_IP:PHONE_PORT")
STUN = ("162.159.207.1", 3478)
MAGIC = 0x2112A442
host, port_s = sys.argv[1].rsplit(":", 1)
peer_addr = (host, int(port_s))
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(0.25)
sock.bind(("0.0.0.0", 0))
tx = os.urandom(12)
sock.sendto(struct.pack("!HHI12s", 1, 0, MAGIC, tx), STUN)
deadline = time.time() + 8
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
    raise SystemExit("STUN failed; no mapped endpoint")
print(f"PC UDP ENDPOINT: {mapped[0]}:{mapped[1]}", flush=True)
print(f"Sending to PHONE: {peer_addr[0]}:{peer_addr[1]}", flush=True)
print("Punching; Ctrl+C to stop.", flush=True)
last_send = 0.0
try:
    while True:
        now = time.time()
        if now - last_send >= 0.5:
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
    print("Stopped.")
finally:
    sock.close()
