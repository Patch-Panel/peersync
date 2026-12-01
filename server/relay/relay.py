"""
PeerSync Relay Server
---------------------
IPv6-only backup transport. A middle box that pairs two TCP connections that
share the same short-lived session token and forwards bytes blindly between
them. It never decrypts, inspects or interprets the traffic.

Design:
  * A peer connects out, and sends its session token as the first line
    (base64url + newline). Tokens are HMAC-signed by the rendezvous server
    and expire within a couple of minutes.
  * The relay holds the first connection for up to PAIR_TIMEOUT_SECONDS
    waiting for the other peer to present the same token.
  * Once paired, bytes are relayed bidirectionally until either side closes or
    the pair idles for IDLE_TIMEOUT_SECONDS.
  * Token validation and a session cap protect the relay from abuse.

Run:
    python3 relay.py --host ::1 --port 9000

Token secret is shared with the rendezvous server via PEERSYNC_SERVER_SECRET.
"""

import argparse
import asyncio
import base64
import hashlib
import hmac
import os
import time

SERVER_SECRET = os.environ.get("PEERSYNC_SERVER_SECRET", "peersync-dev-secret")
PAIR_TIMEOUT_SECONDS = 15
IDLE_TIMEOUT_SECONDS = 60
MAX_SESSIONS = 64
MAX_TOKEN_LINE = 512

# token -> (reader, writer, paired_event)
_pending = {}
_pending_lock = asyncio.Lock()


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _validate_token(token: str) -> bool:
    try:
        payload_b64, mac_b64 = token.split(".")
        payload = base64.urlsafe_b64decode(payload_b64 + "==").decode("ascii")
        mac = base64.urlsafe_b64decode(mac_b64 + "==")
        expected = hmac.new(SERVER_SECRET.encode(), payload.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected):
            return False
        expiry = int(payload.split(":")[-1])
        return expiry >= int(time.time())
    except Exception:
        return False


async def _pipe(src_reader, src_writer, dst_writer, stop):
    maybe = dst_writer
    try:
        while not stop.is_set():
            try:
                data = await asyncio.wait_for(src_reader.read(65536), IDLE_TIMEOUT_SECONDS)
            except asyncio.TimeoutError:
                stop.set()
                return
            except Exception:
                stop.set()
                return
            if not data:
                stop.set()
                return
            try:
                maybe.write(data)
                await asyncio.wait_for(maybe.drain(), 10)
            except Exception:
                stop.set()
                return
    finally:
        pass


async def _pair(reader, writer):
    peer = writer.get_extra_info("peername")
    label = f"[{peer[0]}]:{peer[1]}" if peer else "?"

    try:
        token_line = await asyncio.wait_for(reader.readline(), 5)
    except Exception:
        writer.close()
        return
    token = token_line.decode("utf-8", "replace").strip()
    if not token or len(token) > MAX_TOKEN_LINE or not _validate_token(token):
        print(f"relay: rejected bad token from {label}")
        try:
            writer.write(b"ERROR bad token\n")
            await asyncio.wait_for(writer.drain(), 2)
        finally:
            writer.close()
        return

    async with _pending_lock:
        if token in _pending:
            # We are the second peer: pair immediately.
            other_reader, other_writer, other_event = _pending.pop(token)
            try:
                other_event.set()
            except Exception:
                pass
            print(f"relay: paired {label} <-> other")

            stop = asyncio.Event()
            t1 = asyncio.create_task(_pipe(reader, writer, other_writer, stop))
            t2 = asyncio.create_task(_pipe(other_reader, other_writer, writer, stop))
            await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
            for t in (t1, t2):
                t.cancel()
            for w in (writer, other_writer):
                try:
                    w.close()
                except Exception:
                    pass
            return

        if len(_pending) >= MAX_SESSIONS:
            print(f"relay: session limit reached, rejecting {label}")
            try:
                writer.write(b"ERROR busy\n")
                await writer.drain()
            finally:
                writer.close()
            return

        # First peer for this token: wait for the other side to appear.
        paired_event = asyncio.Event()
        _pending[token] = (reader, writer, paired_event)
        print(f"relay: holding token-first connection from {label}")

    try:
        await asyncio.wait_for(paired_event.wait(), PAIR_TIMEOUT_SECONDS)
        # Paired: the other side took over our reader/writer.
    except asyncio.TimeoutError:
        async with _pending_lock:
            _pending.pop(token, None)
        print(f"relay: pairing timed out for {label}")
        try:
            writer.close()
        except Exception:
            pass
    except Exception:
        async with _pending_lock:
            _pending.pop(token, None)


async def main(host, port):
    server = await asyncio.start_server(_pair, host, port)
    print(f" * PeerSync relay listening on tcp://[{host}]:{port}")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PeerSync relay server")
    parser.add_argument("--host", default="::1")
    parser.add_argument("--port", type=int, default=9000)
    args = parser.parse_args()
    try:
        asyncio.run(main(args.host, args.port))
    except KeyboardInterrupt:
        pass