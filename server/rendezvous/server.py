import argparse
import os
import socket
import threading
import time

from flask import Flask, jsonify, request

from relay_token import make_token   # NEW: same file as in server/relay/ (copy it here)

app = Flask(__name__)

# peer_id -> {"ip": str, "port": int, "last_seen": float}
_peers: dict[str, dict] = {}
_lock = threading.Lock()

TTL_SECONDS = 60
CLEANUP_INTERVAL_SECONDS = 15

# --- NEW: relay tokens ------------------------------------------------------
# Same secret as the relay's RELAY_TOKEN_SECRET (set it in the environment).
RELAY_TOKEN_SECRET = os.environ.get("RELAY_TOKEN_SECRET", "")
PAIR_TTL_SECONDS = 60      # how long the 2nd peer has to ask after the 1st
TOKEN_TTL_SECONDS = 120    # how long a token itself stays valid at the relay
# sorted (peer_a, peer_b) -> {"first": peer_id, "token": bytes, "created": float}
_pairs: dict[tuple, dict] = {}


@app.post("/register")
def register():
    body = request.get_json(silent=True) or {}
    peer_id = body.get("peer_id")
    port = body.get("port")

    if not peer_id or not isinstance(port, int):
        return jsonify(error="peer_id (str) and port (int) are required"), 400

    ip = request.remote_addr  # trust the transport, not the payload

    with _lock:
        _peers[peer_id] = {"ip": ip, "port": port, "last_seen": time.time()}

    return jsonify(status="registered", peer_id=peer_id, ip=ip, port=port), 200


@app.get("/peer/<peer_id>")
def get_peer(peer_id):
    with _lock:
        entry = _peers.get(peer_id)

    if entry is None:
        return jsonify(error="unknown or expired peer_id"), 404

    return jsonify(peer_id=peer_id, **entry), 200


@app.get("/peers")
def list_peers():
    with _lock:
        snapshot = {pid: dict(v) for pid, v in _peers.items()}
    return jsonify(snapshot), 200


@app.post("/relay-token")
def relay_token():
    """
    A peer asks for a relay ticket to talk to another peer.
    Body: {"peer_id": "<me>", "target_id": "<them>"}
    Both peers of a pair get the SAME token (same session id): the first to ask
    creates it, the second to ask receives the same one, then the pair is forgotten
    so a later reconnect gets a brand-new token.
    """
    if not RELAY_TOKEN_SECRET:
        return jsonify(error="relay tokens are not configured on this server"), 503

    body = request.get_json(silent=True) or {}
    me, target = body.get("peer_id"), body.get("target_id")
    if not isinstance(me, str) or not isinstance(target, str) or not me or not target or me == target:
        return jsonify(error="peer_id and target_id (two different strings) are required"), 400

    now = time.time()
    key = tuple(sorted((me, target)))
    with _lock:
        if me not in _peers or target not in _peers:      # only registered peers get tickets
            return jsonify(error="both peers must be registered (and online)"), 404

        entry = _pairs.get(key)
        if entry and now - entry["created"] < PAIR_TTL_SECONDS and entry["first"] != me:
            token = entry["token"]                         # 2nd peer: same ticket as the 1st
            del _pairs[key]
        else:                                              # 1st peer (or a retry): fresh ticket
            token = make_token(RELAY_TOKEN_SECRET.encode(), ttl=TOKEN_TTL_SECONDS)
            _pairs[key] = {"first": me, "token": token, "created": now}

    return jsonify(token=token.hex(), expires_in=TOKEN_TTL_SECONDS), 200


def _cleanup_loop():
    """Background thread: evict entries older than TTL_SECONDS."""
    while True:
        time.sleep(CLEANUP_INTERVAL_SECONDS)
        cutoff = time.time() - TTL_SECONDS
        with _lock:
            expired = [pid for pid, v in _peers.items() if v["last_seen"] < cutoff]
            for pid in expired:
                del _peers[pid]
            stale = [k for k, v in _pairs.items() if v["created"] < cutoff]   # NEW
            for k in stale:
                del _pairs[k]


def _stun_reflector_loop(host: str, port: int):
    
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    print(f" * STUN reflector listening on udp://{host}:{port}")

    while True:
        data, addr = sock.recvfrom(1024)
        ip, port_ = addr
        reply = f"{ip}:{port_}".encode()
        sock.sendto(reply, addr)


def main():
    parser = argparse.ArgumentParser(description="PeerSync rendezvous server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8000, help="HTTP port for register/lookup")
    parser.add_argument("--stun-port", type=int, default=8001, help="UDP port for address reflection")
    args = parser.parse_args()

    threading.Thread(target=_cleanup_loop, daemon=True).start()
    threading.Thread(
        target=_stun_reflector_loop, args=(args.host, args.stun_port), daemon=True
    ).start()
    app.run(host=args.host, port=args.port)


if __name__ == "__main__":
    main()