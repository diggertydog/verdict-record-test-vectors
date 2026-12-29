"""Minimal deterministic CBOR (RFC 8949) encode/decode, standard library only. Enough for COSE_Sign1 and SCITT."""
import struct

class Tag:
    def __init__(self, tag, value): self.tag, self.value = tag, value
    def __repr__(self): return "Tag(%d, %r)" % (self.tag, self.value)
    def __eq__(self, o): return isinstance(o, Tag) and o.tag == self.tag and o.value == self.value

def _head(major, n):
    if n < 24: return bytes([major << 5 | n])
    if n < 256: return bytes([major << 5 | 24, n])
    if n < 65536: return bytes([major << 5 | 25]) + struct.pack(">H", n)
    if n < 2**32: return bytes([major << 5 | 26]) + struct.pack(">I", n)
    return bytes([major << 5 | 27]) + struct.pack(">Q", n)

def dumps(v):
    if v is None: return b"\xf6"
    if v is True: return b"\xf5"
    if v is False: return b"\xf4"
    if isinstance(v, Tag): return _head(6, v.tag) + dumps(v.value)
    if isinstance(v, int): return _head(0, v) if v >= 0 else _head(1, -1 - v)
    if isinstance(v, (bytes, bytearray)): return _head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        b = v.encode("utf-8"); return _head(3, len(b)) + b
    if isinstance(v, (list, tuple)): return _head(4, len(v)) + b"".join(dumps(x) for x in v)
    if isinstance(v, dict):
        items = sorted(((dumps(k), dumps(x)) for k, x in v.items()), key=lambda kv: kv[0])  # RFC 8949 4.2.1 bytewise
        return _head(5, len(items)) + b"".join(k + x for k, x in items)
    if isinstance(v, float): return b"\xfb" + struct.pack(">d", v)
    raise TypeError(type(v))

def loads(b):
    v, i = _load(b, 0)
    if i != len(b): raise ValueError("trailing bytes: %d" % (len(b) - i))
    return v

def _arg(b, i, ai):
    if ai < 24: return ai, i
    if ai == 24: return b[i], i + 1
    if ai == 25: return struct.unpack(">H", b[i:i+2])[0], i + 2
    if ai == 26: return struct.unpack(">I", b[i:i+4])[0], i + 4
    if ai == 27: return struct.unpack(">Q", b[i:i+8])[0], i + 8
    raise ValueError("indefinite length not supported")

def _load(b, i):
    ib = b[i]; i += 1; major, ai = ib >> 5, ib & 31
    if major == 7:
        if ai == 20: return False, i
        if ai == 21: return True, i
        if ai == 22: return None, i
        if ai == 25: return ("half", b[i:i+2]), i + 2
        if ai == 26: return struct.unpack(">f", b[i:i+4])[0], i + 4
        if ai == 27: return struct.unpack(">d", b[i:i+8])[0], i + 8
        raise ValueError("simple %d" % ai)
    n, i = _arg(b, i, ai)
    if major == 0: return n, i
    if major == 1: return -1 - n, i
    if major == 2: return bytes(b[i:i+n]), i + n
    if major == 3: return b[i:i+n].decode("utf-8"), i + n
    if major == 4:
        out = []
        for _ in range(n):
            x, i = _load(b, i); out.append(x)
        return out, i
    if major == 5:
        out = {}
        for _ in range(n):
            k, i = _load(b, i); x, i = _load(b, i)
            out[k if not isinstance(k, list) else tuple(k)] = x
        return out, i
    if major == 6:
        x, i = _load(b, i); return Tag(n, x), i
    raise ValueError(major)
