"""
PeerSync Rendezvous Server (simplified peer registry)
-----------------------------------------------------
A minimal, IPv6-only HTTP "phone book" for the PeerSync MVP.

It is deliberately a simple registry and nothing more. It does NOT handle:
  * file transfers or file contents
  * peer-to-peer encryption / key exchange
  * manifest synchronisation
  * NAT traversal (no STUN, no hole punching, no relay tokens)

Responsibilities:
  1. Accept a peer registration: group_id, username, IPv6 address, port.
  2. Store/update the latest endpoint for that peer.
  3. Let a peer query the other peers in its group.
  4. Return their usernames, IPv6 addresses and ports.
  5. Expire stale registrations after a TTL.

A peer is identified by a "username" that is also its Ed25519 public key
hex (this is what the PeerSync clients use as their peer id). Registrations
carry an Ed25519 signature over "register:<group_id>:<username>:<ip>:<port>"
so the server can reject requests from keys it does not know, and groups
cannot be populated by arbitrary identities.

Run:
    pip install flask pynacl
    python3 rendezvous.py --host ::1 --port 8000
"""

import argparse
import threading
import time
from flask import Flask, jsonify, request

app = Flask(__name__)

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
REGISTER_TTL_SECONDS = 60        # stale endpoints expire after this many seconds
CLEANUP_INTERVAL_SECONDS = 15
MAX_MEMBERS_PER_GROUP = 2        # PeerSync is a two-computer tool
RATE_LIMIT_MAX = 100             # per-second cap per source address
RATE_LIMIT_WINDOW_SECONDS = 1


# --------------------------------------------------------------------------
# In-memory state.
#   _GROUPS      group_id -> {"members": {username, ...}, "created": ts}
#   _ENDPOINTS   (group_id, username) -> {"ip","port","last_seen"}
# --------------------------------------------------------------------------
_GROUPS = {}
_ENDPOINTS = {}
_LOCK = threading.Lock()
_RATE = {}


def _username_from(body):
    """The registry key. Accept 'username' (preferred) or legacy 'peer_id'."""
    return body.get("username") or body.get("peer_id")


def _verify(username_hex, text, signature_hex):
    """Verify an Ed25519 signature over `text` using `username_hex` as the key."""
    try:
        from nacl.signing import VerifyKey
        import nacl.encoding
        key = VerifyKey(bytes.fromhex(username_hex), encoder=nacl.encoding.RawEncoder)
        return bool(key.verify(bytes(text, "utf-8"), bytes.fromhex(signature_hex)))
    except Exception:
        return False


def _rate_limited(ip):
    now = time.time()
    with _LOCK:
        hits = _RATE.setdefault(ip, [])
        hits[:] = [t for t in hits if t > now - RATE_LIMIT_WINDOW_SECONDS]
        if len(hits) >= RATE_LIMIT_MAX:
            return True
        hits.append(now)
        return False


def _group(group_id):
    return _GROUPS.get(group_id)


# --------------------------------------------------------------------------
# Group membership (kept tiny: two peers, both known to each other)
# --------------------------------------------------------------------------
@app.post("/groups")
def create_group():
    if _rate_limited(request.remote_addr or "unknown"):
        return jsonify(error="rate limited"), 429
    body = request.get_json(silent=True) or {}
    username, sig = _username_from(body), body.get("signature")
    if not username or not sig:
        return jsonify(error="username and signature required"), 400
    if len(username) != 64:
        return jsonify(error="malformed username"), 400
    if not _verify(username, f"group-create:{username}", sig):
        return jsonify(error="invalid signature"), 403
    import secrets
    group_id = secrets.token_hex(16)
    with _LOCK:
        _GROUPS[group_id] = {"members": {username}, "created": time.time()}
    return jsonify(group_id=group_id, member=username), 200


@app.post("/groups/<group_id>/join")
def join_group(group_id):
    if _rate_limited(request.remote_addr or "unknown"):
        return jsonify(error="rate limited"), 429
    body = request.get_json(silent=True) or {}
    username, sig = _username_from(body), body.get("signature")
    if not username or not sig:
        return jsonify(error="username and signature required"), 400
    if len(username) != 64:
        return jsonify(error="malformed username"), 400
    with _LOCK:
        group = _group(group_id)
        if group is None:
            return jsonify(error="group not found"), 404
        if len(group["members"]) >= MAX_MEMBERS_PER_GROUP and username not in group["members"]:
            return jsonify(error="group full"), 409
        if username in group["members"]:
            return jsonify(already=True), 200
        if not _verify(username, f"group-join:{group_id}:{username}", sig):
            return jsonify(error="invalid signature"), 403
        group["members"].add(username)
    return jsonify(joined=True, group_id=group_id), 200


# --------------------------------------------------------------------------
# Registration: store/update a peer's endpoint.
# --------------------------------------------------------------------------
@app.post("/register")
def register():
    if _rate_limited(request.remote_addr or "unknown"):
        return jsonify(error="rate limited"), 429
    body = request.get_json(silent=True) or {}
    group_id = body.get("group_id")
    username = _username_from(body)
    reg_ip = body.get("ip")
    reg_port = body.get("port")
    sig = body.get("signature")
    if not group_id or not username or not reg_ip or not reg_port or not sig:
        return jsonify(error="missing fields"), 400
    with _LOCK:
        group = _group(group_id)
        if group is None or username not in group["members"]:
            return jsonify(error="peer not in group"), 404
        text = f"register:{group_id}:{username}:{reg_ip}:{reg_port}"
        if not _verify(username, text, sig):
            return jsonify(error="invalid signature"), 403
        _ENDPOINTS[(group_id, username)] = {
            "ip": reg_ip, "port": str(reg_port), "last_seen": time.time(),
        }
    return jsonify(status="registered", username=username, ip=reg_ip, port=reg_port), 200


# --------------------------------------------------------------------------
# Discovery: list the other peers in a group with their endpoints.
# --------------------------------------------------------------------------
@app.get("/group/<group_id>/peers")
def list_peers(group_id):
    if _rate_limited(request.remote_addr or "unknown"):
        return jsonify(error="rate limited"), 429
    with _LOCK:
        group = _group(group_id)
        if group is None:
            return jsonify(error="group not found"), 404
        peers = []
        for username in group["members"]:
            rec = _ENDPOINTS.get((group_id, username))
            peers.append({
                "username": username,
                "online": rec is not None,
                "ip": rec["ip"] if rec else None,
                "port": rec["port"] if rec else None,
            })
    return jsonify(group_id=group_id, peers=peers), 200


# --------------------------------------------------------------------------
# Single-peer lookup (used by a peer that already knows which peer it wants).
# --------------------------------------------------------------------------
@app.get("/group/<group_id>/peer/<username>")
def lookup_peer(group_id, username):
    if _rate_limited(request.remote_addr or "unknown"):
        return jsonify(error="rate limited"), 429
    with _LOCK:
        group = _group(group_id)
        if group is None or username not in group["members"]:
            return jsonify(error="peer not in group"), 404
        rec = _ENDPOINTS.get((group_id, username))
        if rec is None:
            return jsonify(error="peer offline"), 404
        return jsonify(username=username, ip=rec["ip"], port=rec["port"]), 200


# --------------------------------------------------------------------------
# Expire stale registrations.
# --------------------------------------------------------------------------
def _cleanup_loop():
    while True:
        time.sleep(CLEANUP_INTERVAL_SECONDS)
        cutoff = time.time() - REGISTER_TTL_SECONDS
        with _LOCK:
            for key in list(_ENDPOINTS.keys()):
                if _ENDPOINTS[key]["last_seen"] < cutoff:
                    del _ENDPOINTS[key]


def main():
    parser = argparse.ArgumentParser(description="PeerSync rendezvous server")
    parser.add_argument("--host", default="::1", help="IPv6 HTTP bind address")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    threading.Thread(target=_cleanup_loop, daemon=True).start()
    app.run(host=args.host, port=args.port)


if __name__ == "__main__":
    main()