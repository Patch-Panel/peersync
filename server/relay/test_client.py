#!/usr/bin/env python3
"""
Fake PeerSync peer for testing the rendezvous server + relay by hand.

What it does, like a real peer would:
  1. registers with the rendezvous server
  2. asks the rendezvous server for a relay token (waits until the other peer is registered too)
  3. connects to the relay, sends the token, waits to be paired
  4. sends a file / receives a file / chats

Run it twice (two terminals), each side naming itself and the other:
  python3 test_client.py --name ravi  --target priya --recv out.bin
  python3 test_client.py --name priya --target ravi  --send test.bin
No --send/--recv = chat mode.
"""
import argparse, hashlib, json, socket, struct, sys, threading, time
import urllib.error, urllib.request

HDR = struct.Struct("!II")
RELAY_HELLO, RELAY_PAIRED = 0x0100, 0x0101


def http_post(url, body):
    req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        try: return e.code, json.load(e)
        except Exception: return e.code, {}


def get_token(rendezvous, me, target, listen_port, wait=30):
    """Register, then ask the rendezvous server for a relay token (hex -> 56 raw bytes)."""
    try:
        print(f"[{me}] registering with rendezvous ...")
        status, _ = http_post(f"{rendezvous}/register", {"peer_id": me, "port": listen_port})
        if status != 200:
            sys.exit(f"register failed ({status})")
        deadline = time.time() + wait
        while True:
            status, body = http_post(f"{rendezvous}/relay-token", {"peer_id": me, "target_id": target})
            if status == 200:
                print(f"[{me}] got relay token from rendezvous")
                return bytes.fromhex(body["token"])
            if status == 404 and time.time() < deadline:      # other peer not registered yet
                print(f"[{me}] waiting for '{target}' to register ...")
                time.sleep(1)
                continue
            sys.exit(f"rendezvous refused ({status}): {body.get('error')}")
    except urllib.error.URLError as e:
        sys.exit(f"cannot reach rendezvous at {rendezvous}: {e.reason}")


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c: raise ConnectionError("connection closed")
        buf += c
    return buf


def connect_to_relay(host, port, token):
    s = socket.create_connection((host, port), timeout=10)
    s.sendall(HDR.pack(RELAY_HELLO, len(token)) + token)
    print("connected to relay, waiting for the other peer ...")
    s.settimeout(60)
    typ, n = HDR.unpack(recv_exact(s, 8))
    payload = recv_exact(s, n)
    if typ != RELAY_PAIRED:
        sys.exit("relay refused: " + payload.decode(errors="replace"))
    s.settimeout(None)
    print("paired!")
    return s


def chat(s):
    def reader():
        while True:
            d = s.recv(4096)
            if not d: print("\n[peer disconnected]"); break
            print("\r< " + d.decode(errors="replace").rstrip())
    threading.Thread(target=reader, daemon=True).start()
    for line in sys.stdin:
        s.sendall(line.encode())


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", help="this peer's ID, e.g. priya")
    ap.add_argument("--target", help="the other peer's ID, e.g. ravi")
    ap.add_argument("--token", help="hex token you got yourself (e.g. with curl); skips asking the rendezvous server")
    ap.add_argument("--rendezvous", default="http://127.0.0.1:8000")
    ap.add_argument("--relay", default="127.0.0.1")
    ap.add_argument("--relay-port", type=int, default=9000)
    ap.add_argument("--listen-port", type=int, default=5000, help="port to register (not used in this test)")
    ap.add_argument("--send"); ap.add_argument("--recv")
    a = ap.parse_args()

    if a.token:
        token = bytes.fromhex(a.token)
    elif a.name and a.target:
        token = get_token(a.rendezvous, a.name, a.target, a.listen_port)
    else:
        ap.error("give --token, or both --name and --target")
    s = connect_to_relay(a.relay, a.relay_port, token)
    if a.send:
        data = open(a.send, "rb").read()
        s.sendall(struct.pack("!Q", len(data)) + data)
        print(f"sent {len(data)} bytes sha256={hashlib.sha256(data).hexdigest()}")
    elif a.recv:
        (n,) = struct.unpack("!Q", recv_exact(s, 8)); data = recv_exact(s, n)
        open(a.recv, "wb").write(data)
        print(f"received {n} bytes -> {a.recv} sha256={hashlib.sha256(data).hexdigest()}")
    else:
        chat(s)
    s.close()