"""What a TLS connection says in the clear, read in two ways that do not know of each other:

wire()   from the bytes that passed between client and server
trace()  from the words that "openssl s_server -trace" and "openssl s_client -trace" print

Both return the same fields:
  offered   groups of the first ClientHello, in its order (without the random GREASE values)
  shares    groups of its key shares
  hello     size of its first ClientHello in bytes (the message, without record headers)
  retry     the group that a HelloRetryRequest asks for, or None
  again     key shares of the second ClientHello
  group     the group of the connection, None without one
  tls       "1.3", "1.2", ... or None when the server never answered with a ServerHello
"""
import re

NAMES = {23: "P-256", 24: "P-384", 25: "P-521", 29: "X25519", 30: "X448", 26: "brainpoolP256r1", 27: "brainpoolP384r1",
         28: "brainpoolP512r1", 31: "brainpoolP256r1tls13", 32: "brainpoolP384r1tls13", 33: "brainpoolP512r1tls13", 41: "curveSM2",
         256: "ffdhe2048", 257: "ffdhe3072", 258: "ffdhe4096", 259: "ffdhe6144", 260: "ffdhe8192", 512: "MLKEM512", 513: "MLKEM768",
         514: "MLKEM1024", 4587: "SecP256r1MLKEM768", 4588: "X25519MLKEM768", 4589: "SecP384r1MLKEM1024", 4590: "curveSM2MLKEM768",
         25497: "X25519Kyber768Draft00"}
VERSIONS = {0x0300: "SSL 3.0", 0x0301: "1.0", 0x0302: "1.1", 0x0303: "1.2", 0x0304: "1.3"}
# RFC 8446, 4.1.3: a ServerHello with this random value is a HelloRetryRequest
RETRY = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


def name(group):
    return NAMES.get(group, "group %d" % group) if group is not None else None


def grease(value):
    return value & 0x0F0F == 0x0A0A


def empty():
    return {"offered": [], "shares": [], "hello": None, "retry": None, "again": [], "group": None, "tls": None}


def u16(data, at=0):
    return data[at] << 8 | data[at + 1]


def extensions(data):
    out = {}
    while len(data) >= 4:
        size = u16(data, 2)
        out[u16(data)] = data[4:4 + size]
        data = data[4 + size:]
    return out


def client_hello(body):
    at = 34
    at += 1 + body[at]                       # session id
    at += 2 + u16(body, at)                  # cipher suites
    at += 1 + body[at]                       # compression methods
    ext = extensions(body[at + 2:]) if at + 2 <= len(body) else {}
    offered = [u16(ext[10], i) for i in range(2, len(ext[10]), 2)] if 10 in ext else []
    shares, data = [], ext.get(51, b"")[2:]
    while len(data) >= 4:
        shares.append(u16(data))
        data = data[4 + u16(data, 2):]
    return [g for g in offered if not grease(g)], [g for g in shares if not grease(g)]


def server_hello(body):
    at = 35 + body[34]
    suite, ext = u16(body, at), extensions(body[at + 5:])
    version = u16(ext[43]) if 43 in ext else u16(body)
    share = u16(ext[51]) if 51 in ext else None
    return body[2:34] == RETRY, suite, version, share


def wire(chunks):
    """chunks: (from_client, bytes) in the order in which they passed. Two more fields come from here only:
    first  size of the first ClientHello on the wire, with the headers of its records
    trips  round trips before the client could send the first byte of its request, None when it never came to that"""
    out = empty()
    out.update(first=None, trips=None)
    rest, messages = {True: b"", False: b""}, {True: b"", False: b""}
    clear = {True: True, False: True}        # this side still speaks in the clear
    trips, last, hellos, size, suite = 0, True, 0, 0, None
    for from_client, data in chunks:
        if last and not from_client:
            trips += 1
        last = from_client
        rest[from_client] += data
        while len(rest[from_client]) >= 5:
            kind, length = rest[from_client][0], u16(rest[from_client], 3)
            if len(rest[from_client]) < 5 + length:
                break
            body, rest[from_client] = rest[from_client][5:5 + length], rest[from_client][5 + length:]
            if kind == 23 and from_client and out["trips"] is None:
                out["trips"] = trips
            if kind != 22 or not clear[from_client]:
                continue
            messages[from_client] += body
            if from_client and hellos == 0:
                size += 5 + length
            while clear[from_client] and len(messages[from_client]) >= 4:
                m = messages[from_client]
                need = 4 + int.from_bytes(m[1:4], "big")
                if len(m) < need:
                    break
                code, body, messages[from_client] = m[0], m[4:need], m[need:]
                if from_client and code == 1:
                    hellos += 1
                    if hellos == 1:
                        out["offered"], out["shares"] = client_hello(body)
                        out["hello"], out["first"] = need, size
                    else:
                        out["again"] = client_hello(body)[1]
                elif from_client:            # a ClientKeyExchange: all that follows is encrypted
                    clear[True] = False
                elif code == 2:
                    retry, suite, version, share = server_hello(body)
                    if retry:
                        out["retry"] = share
                    else:
                        out["tls"], out["group"] = VERSIONS.get(version, hex(version)), share
                        clear[False] = version < 0x0304
                elif code == 12 and (suite >> 8 == 0xC0 or suite in (0xCCA8, 0xCCA9)) and body[0] == 3:
                    out["group"] = u16(body, 1)
                elif code == 14:             # ServerHelloDone, the last message in the clear
                    clear[False] = False
    return out


MESSAGE = re.compile(r"^ {4}(\w+), Length=(\d+)")
EXTENSION = re.compile(r"^\s+extension_type=.*\((\d+)\), length=(\d+)")
NUMBER = re.compile(r"\((\d+)\)\s*$")


def trace(text):
    """Two more fields come from here only:
    done   True when both Finished messages are in the trace: the handshake is complete
    alert  the first fatal alert, with its side, or None"""
    out = empty()
    out.update(done=False, alert=None)
    hellos, message, ext, length, finished, side, hello = 0, None, None, 0, set(), None, {}
    for line in text.splitlines():
        if line.startswith(("Sent", "Received")):
            side = line.split()[0]
            message = ext = None
        found = MESSAGE.match(line)
        if found:
            message, ext, hello = found.group(1), None, {}
            if message == "ClientHello":
                hellos += 1
                if hellos == 1:
                    out["hello"] = int(found.group(2)) + 4
            elif message == "Finished":
                finished.add(side)
            continue
        if "Level=fatal" in line and out["alert"] is None:
            out["alert"] = "%s: %s" % (side.lower(), line.split("description=")[-1].strip())
        if message == "ServerKeyExchange" and "named_curve:" in line:
            out["group"] = int(NUMBER.search(line).group(1))
        if message == "ServerHello" and "server_version=" in line:
            out["tls"] = VERSIONS.get(int(line.split("=")[1].split()[0], 16))
        found = EXTENSION.match(line)
        if found:
            ext, length = int(found.group(1)), int(found.group(2))
            continue
        found = NUMBER.search(line)
        if not found or ext not in (10, 43, 51):
            continue
        value = int(found.group(1))
        if message == "ClientHello" and not grease(value):
            if ext == 10 and hellos == 1:
                out["offered"].append(value)
            elif ext == 51 and "NamedGroup" in line:
                out["shares" if hellos == 1 else "again"].append(value)
        elif message == "ServerHello":
            if ext == 43:
                out["tls"] = VERSIONS.get(value)
            elif ext == 51 and "NamedGroup" in line:
                out["retry" if length == 2 else "group"] = value
    if out["retry"] is not None and out["group"] is None:
        out["tls"] = None                    # only a HelloRetryRequest, no answer after it
    out["done"] = finished == {"Sent", "Received"}
    return out


FIELDS = tuple(empty())


def differences(a, b):
    return ["%s: %s / %s" % (f, a[f], b[f]) for f in FIELDS if a[f] != b[f]]
