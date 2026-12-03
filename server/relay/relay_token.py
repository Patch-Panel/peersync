import hashlib
import hmac
import os
import struct
import time

SID_LEN, TOKEN_LEN = 16, 56


def make_token(secret: bytes, session_id: bytes = None, ttl: int = 120) -> bytes:
    sid = session_id or os.urandom(SID_LEN)
    assert len(sid) == SID_LEN
    body = sid + struct.pack("!Q", int(time.time()) + ttl)
    return body + hmac.new(secret, body, hashlib.sha256).digest()


def verify_token(secret: bytes, token: bytes, now: float = None):
    """Return (session_id, expiry) or raise ValueError('bad token'|'bad signature'|'token expired')."""
    if len(token) != TOKEN_LEN:
        raise ValueError("bad token")
    body, mac = token[:24], token[24:]
    if not hmac.compare_digest(mac, hmac.new(secret, body, hashlib.sha256).digest()):
        raise ValueError("bad signature")
    expiry = struct.unpack("!Q", body[SID_LEN:])[0]
    if expiry < (now if now is not None else time.time()):
        raise ValueError("token expired")
    return body[:SID_LEN], expiry


if __name__ == "__main__":      # python3 relay_token.py <secret>  -> prints a fresh token as hex
    import sys
    print(make_token(sys.argv[1].encode()).hex())