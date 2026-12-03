import argparse
import asyncio
import logging
import os
import socket
import struct
import time
from collections import Counter

from relay_token import TOKEN_LEN, verify_token

HDR = struct.Struct("!II")
RELAY_HELLO, RELAY_PAIRED, RELAY_ERROR = 0x0100, 0x0101, 0x01FF
HELLO_TIMEOUT = 10   # seconds for a peer to send its token

log = logging.getLogger("relay")


def frame(msg_type: int, payload: bytes = b"") -> bytes:
    return HDR.pack(msg_type, len(payload)) + payload


class Waiter:
    """A peer parked at the relay, waiting for its counterpart."""
    def __init__(self, reader, writer, ip):
        self.reader, self.writer, self.ip = reader, writer, ip
        loop = asyncio.get_running_loop()
        self.paired = loop.create_future()     # set when the 2nd peer arrives
        self.finished = loop.create_future()   # set when the session ends


class Relay:
    def __init__(self, secret, pair_timeout, idle_timeout, max_sessions, max_waiting, max_per_ip):
        self.secret = secret.encode()
        self.pair_timeout, self.idle_timeout = pair_timeout, idle_timeout
        self.max_sessions, self.max_waiting, self.max_per_ip = max_sessions, max_waiting, max_per_ip
        self.waiting = {}          # session_id -> Waiter
        self.used = {}             # session_id -> token expiry (a token pairs only once)
        self.per_ip = Counter()
        self.sessions = 0

    async def handle(self, reader, writer):
        sock = writer.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        ip = (writer.get_extra_info("peername") or ("?",))[0]
        try:
            await self._serve(reader, writer, ip)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        except Exception:
            log.exception("unexpected error from %s", ip)
        finally:
            writer.close()

    async def _serve(self, reader, writer, ip):
        typ, n = HDR.unpack(await asyncio.wait_for(reader.readexactly(HDR.size), HELLO_TIMEOUT))
        if typ != RELAY_HELLO or n != TOKEN_LEN:
            return await self._reject(writer, "bad hello")
        token = await asyncio.wait_for(reader.readexactly(n), HELLO_TIMEOUT)
        try:
            sid, expiry = verify_token(self.secret, token)
        except ValueError as e:
            log.warning("rejected token from %s: %s", ip, e)
            return await self._reject(writer, str(e))
        if self.used.get(sid, 0) > time.time():
            return await self._reject(writer, "token already used")
        if self.sessions >= self.max_sessions:
            return await self._reject(writer, "busy")

        # Second peer with this session -> join the two.
        other = self.waiting.pop(sid, None)
        if other is not None and not other.paired.done():
            return await self._bridge(other, Waiter(reader, writer, ip), sid, expiry)

        # First peer: wait for the other (time limit).
        if len(self.waiting) >= self.max_waiting or self.per_ip[ip] >= self.max_per_ip:
            return await self._reject(writer, "busy")
        me = Waiter(reader, writer, ip)
        self.waiting[sid] = me
        self.per_ip[ip] += 1
        try:
            await asyncio.wait_for(me.paired, self.pair_timeout)
            ok = True
        except asyncio.TimeoutError:
            ok = False
        finally:
            if self.waiting.get(sid) is me:
                del self.waiting[sid]
            self.per_ip[ip] -= 1
            if not self.per_ip[ip]:
                del self.per_ip[ip]
        if not ok:
            return await self._reject(writer, "peer did not arrive")
        await me.finished      # keep this handler (and its socket) alive during the session

    async def _bridge(self, a, b, sid, expiry):
        self.used[sid] = expiry
        now = time.time()
        for k in [k for k, v in self.used.items() if v < now]:   # forget expired tokens
            del self.used[k]
        a.writer.write(frame(RELAY_PAIRED))
        b.writer.write(frame(RELAY_PAIRED))
        a.paired.set_result(True)
        self.sessions += 1
        t0, moved = time.monotonic(), [0, 0]

        async def pump(src, dst, i):
            while True:
                data = await asyncio.wait_for(src.read(65536), self.idle_timeout)
                if not data:
                    return
                dst.write(data)
                await dst.drain()          # backpressure
                moved[i] += len(data)

        tasks = [asyncio.create_task(pump(a.reader, b.writer, 0)),
                 asyncio.create_task(pump(b.reader, a.writer, 1))]
        tag = sid[:4].hex()
        log.info("session %s paired (%s <-> %s)", tag, a.ip, b.ip)
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)   # either side closes -> end
        finally:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            self.sessions -= 1
            if not a.finished.done():
                a.finished.set_result(None)
            log.info("session %s closed  %.1fs  first->second=%dB second->first=%dB",
                     tag, time.monotonic() - t0, moved[0], moved[1])   # metadata only, never content

    @staticmethod
    async def _reject(writer, reason):
        try:
            writer.write(frame(RELAY_ERROR, reason.encode()))
            await writer.drain()
        except OSError:
            pass


async def main():
    ap = argparse.ArgumentParser(description="PeerSync relay server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--secret", default=os.environ.get("RELAY_TOKEN_SECRET"),
                    help="secret shared with the rendezvous server (or env RELAY_TOKEN_SECRET)")
    ap.add_argument("--pair-timeout", type=float, default=30, help="seconds to wait for the 2nd peer")
    ap.add_argument("--idle-timeout", type=float, default=300, help="close a session after this much silence")
    ap.add_argument("--max-sessions", type=int, default=200)
    ap.add_argument("--max-waiting", type=int, default=200)
    ap.add_argument("--max-per-ip", type=int, default=16)
    args = ap.parse_args()
    if not args.secret:
        ap.error("a token secret is required (--secret or RELAY_TOKEN_SECRET)")

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    relay = Relay(args.secret, args.pair_timeout, args.idle_timeout,
                  args.max_sessions, args.max_waiting, args.max_per_ip)
    server = await asyncio.start_server(relay.handle, args.host, args.port, limit=2 ** 18)
    log.info("relay listening on %s:%d", args.host, args.port)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass