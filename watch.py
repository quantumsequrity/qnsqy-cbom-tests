#!/usr/bin/env python3
"""Stands between an LDAP client and the servers and reads the TLS handshake.

    watch.py servers.json watch.jsonl

servers.json: {"name": {"ldap": [listen port, server port], "ldaps": [listen port, server port]}, ...}
All ports are on 127.0.0.1. For each connection one line goes into watch.jsonl:
what the client offered, and what the server chose, both read from the bytes on
the wire, not from what a program says about itself.

The ClientHello is passed on in pieces of 1,400 bytes with a short pause, the
way it arrives over Ethernet. On the loopback device it would come in one piece.
"""
import asyncio
import hashlib
import itertools
import json
import sys

PIECE, PAUSE = 1400, 0.03
RETRY = hashlib.sha256(b"HelloRetryRequest").digest()
GROUPS = {0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001d: "x25519", 0x001e: "x448",
          0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
          0x11eb: "SecP256r1MLKEM768", 0x11ec: "X25519MLKEM768", 0x11ed: "SecP384r1MLKEM1024"}
VERSIONS = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
numbers = itertools.count(1)


def u16(b, i):
    return b[i] << 8 | b[i + 1]


def group(n):
    return GROUPS.get(n, f"0x{n:04x}")


class Stream:
    """One direction: skips the LDAP messages before StartTLS, then collects the handshake messages."""

    def __init__(self):
        self.raw, self.hand, self.tls, self.done = b"", b"", False, False

    def feed(self, data):
        if self.done:
            return
        self.raw += data
        while not self.tls and self.raw:
            if self.raw[0] in (0x16, 0x15):
                self.tls = True
                break
            if self.raw[0] != 0x30:
                self.done = True
                return
            if len(self.raw) < 2:
                return
            n, head = self.raw[1], 2
            if n & 0x80:
                k = n & 0x7f
                if len(self.raw) < 2 + k:
                    return
                n, head = int.from_bytes(self.raw[2:2 + k], "big"), 2 + k
            if len(self.raw) < head + n:
                return
            self.raw = self.raw[head + n:]
        while self.tls and len(self.raw) >= 5:
            size = u16(self.raw, 3)
            if len(self.raw) < 5 + size:
                return
            kind, body, self.raw = self.raw[0], self.raw[5:5 + size], self.raw[5 + size:]
            if kind == 0x16:
                self.hand += body
            elif kind == 0x15 and size == 2:
                yield "alert", body
            else:
                self.done = kind != 0x14
            while len(self.hand) >= 4:
                n = int.from_bytes(self.hand[1:4], "big")
                if len(self.hand) < 4 + n:
                    break
                message, self.hand = self.hand[:4 + n], self.hand[4 + n:]
                yield "message", message
            if self.done:
                return


def extensions(m, i):
    end = i + 2 + u16(m, i)
    i += 2
    while i + 4 <= end:
        yield u16(m, i), m[i + 4:i + 4 + u16(m, i + 2)]
        i += 4 + u16(m, i + 2)


def client_hello(m):
    i = 4 + 2 + 32
    i += 1 + m[i]
    suites = [u16(m, k) for k in range(i + 2, i + 2 + u16(m, i), 2)]
    i += 2 + u16(m, i)
    i += 1 + m[i]
    out = {"client_hello": len(m), "groups": [], "key_shares": [], "suites": len(suites)}
    for kind, body in extensions(m, i):
        if kind == 10:
            out["groups"] = [group(u16(body, k)) for k in range(2, len(body), 2)]
        elif kind == 51:
            k = 2
            while k + 4 <= len(body):
                out["key_shares"].append(group(u16(body, k)))
                k += 4 + u16(body, k + 2)
    return out


def server_hello(m):
    version, random = u16(m, 4), m[6:38]
    i = 38
    i += 1 + m[i]
    out = {"suite": f"0x{u16(m, i):04x}"}
    i += 3
    if i + 2 <= len(m):
        for kind, body in extensions(m, i):
            if kind == 43:
                version = u16(body, 0)
            elif kind == 51:
                out["group"] = group(u16(body, 0))
    out["version"] = VERSIONS.get(version, hex(version))
    return random == RETRY, out


async def handle(name, mode, port, reader, writer, log):
    row = {"id": next(numbers), "server": name, "mode": mode, "retry": 0}
    try:
        up_reader, up_writer = await asyncio.open_connection("127.0.0.1", port)
    except OSError as e:
        row["error"] = type(e).__name__
        log(row)
        writer.close()
        return

    async def client():
        s = Stream()
        while data := await reader.read(65536):
            hello = False
            for what, m in s.feed(data):
                if what == "message" and m[0] == 1 and "client_hello" not in row:
                    row.update(client_hello(m))
                    hello = True
                elif what == "alert":
                    row["client_alert"] = m[1]
            if hello or (s.tls and "client_hello" not in row):
                for k in range(0, len(data), PIECE):
                    up_writer.write(data[k:k + PIECE])
                    await up_writer.drain()
                    row["pieces"] = row.get("pieces", 0) + 1
                    await asyncio.sleep(PAUSE)
            else:
                up_writer.write(data)
                await up_writer.drain()
        up_writer.write_eof()

    async def server():
        s = Stream()
        while data := await up_reader.read(65536):
            for what, m in s.feed(data):
                if what == "alert":
                    row["server_alert"] = m[1]
                elif m[0] == 2:
                    retry, out = server_hello(m)
                    if retry:
                        row["retry"] += 1
                    else:
                        row.update(out)
                elif m[0] == 12:  # ServerKeyExchange, TLS 1.2
                    if m[4] == 3:
                        row["group"] = group(u16(m, 5))
                    else:
                        row["group"] = f"DHE {8 * u16(m, 4)} bits"
            writer.write(data)
            await writer.drain()
        writer.write_eof()

    tasks = [asyncio.create_task(client()), asyncio.create_task(server())]
    _, waiting = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    if waiting:
        await asyncio.wait(waiting, timeout=2)
    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    if "client_hello" in row:
        log(row)
    for w in (writer, up_writer):
        w.close()


async def main():
    servers = json.load(open(sys.argv[1], encoding="utf-8"))
    out = open(sys.argv[2], "a", encoding="utf-8", buffering=1)

    def log(row):
        out.write(json.dumps(row) + "\n")

    for name, modes in servers.items():
        for mode in ("ldap", "ldaps"):
            listen, port = modes[mode]
            await asyncio.start_server(lambda r, w, n=name, m=mode, p=port: handle(n, m, p, r, w, log), "127.0.0.1", listen)
    print("watching", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
