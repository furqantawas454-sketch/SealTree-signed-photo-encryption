# The scheme: quadtree keys, tile encryption, hash tree, one signature, release, erase, unlock, check.
import hashlib, hmac, os, struct
import numpy as np
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.exceptions import InvalidSignature

sha = lambda b: hashlib.sha256(b).digest()
child = lambda k, i: sha(bytes([0x10+i])+k)          # key of quarter i (0 TL, 1 TR, 2 BL, 3 BR)
enckey = lambda k: sha(b"\x20"+k)                    # stream key of a leaf
commit = lambda k: sha(b"\x30"+k)                    # commitment to a leaf key
leafhash = lambda y, x, c, ct: sha(b"\x40"+struct.pack(">II", y, x)+c+ct)
node = lambda a, b, c, d: sha(b"\x41"+a+b+c+d)
OUT = sha(b"\x42")                                   # every square that lies outside the photo

def stream(k, data):
    c = Cipher(algorithms.ChaCha20(enckey(k), b"\0"*16), None).encryptor(); return c.update(data)

def side(rows, cols):
    n = 1
    while n < max(rows, cols): n *= 2
    return n

def photo_key(device_secret, pid, content):
    """Root key of one photo. It depends on the photo itself, so it cannot repeat for two different photos."""
    return hmac.new(device_secret, pid+sha(content), hashlib.sha256).digest()

def expand(k, y, x, s, rows, cols, out):
    """All leaf keys below one node (tiles outside the photo are skipped)."""
    L = [(y, x, k)]
    while s > 1:
        s //= 2
        L = [(a+(i >> 1)*s, b+(i & 1)*s, child(v, i)) for a, b, v in L for i in range(4)
             if a+(i >> 1)*s < rows and b+(i & 1)*s < cols]
    for a, b, v in L: out[a, b] = v
    return out

def pyramid(hidden):
    """hit[s][y,x] is True when the square of side s at (y,x) touches a hidden tile."""
    n = side(*hidden.shape); a = np.zeros((n, n), bool); a[:hidden.shape[0], :hidden.shape[1]] = hidden
    hit = {1: a}; s = 1
    while s < n:
        a = a.reshape(a.shape[0]//2, 2, -1, 2).any(axis=(1, 3)); s *= 2; hit[s] = a
    return hit

def cover_nodes(hidden):
    """The largest squares without a hidden tile, as (y, x, side); squares outside the photo are left out."""
    rows, cols = hidden.shape; hit = pyramid(hidden); n = max(hit); out = []
    if not hit[n][0, 0]: return [(0, 0, n)]
    s = n
    while s > 1:
        t = s//2; m = ~hit[t] & np.repeat(np.repeat(hit[s], 2, 0), 2, 1)
        out += [(int(y)*t, int(x)*t, t) for y, x in np.argwhere(m) if y*t < rows and x*t < cols]; s = t
    return out

def node_keys(root, n, nodes):
    """Keys of the listed nodes; shared steps on the way down are done once."""
    memo = {(0, 0, n): root}
    def get(y, x, s):
        if (y, x, s) not in memo:
            p = 2*s; py, px = y//p*p, x//p*p
            memo[y, x, s] = child(get(py, px, p), 2*((y-py)//s)+(x-px)//s)
        return memo[y, x, s]
    return [(y, x, s, get(y, x, s)) for y, x, s in nodes]

def tree_root(leaf, rows, cols, erased=()):
    """Root of the hash tree from leaf hashes and from the hashes of erased squares."""
    n = side(rows, cols); er = {}
    for y, x, s, h in erased: er.setdefault(s, {})[y, x] = h
    cur = dict(leaf); cur.update(er.get(1, {})); s = 1
    while s < n:
        t = 2*s; up = {}
        for y in range(0, rows, t):
            for x in range(0, cols, t):
                q = [cur.get((a, b)) if a < rows and b < cols else OUT for a in (y, y+s) for b in (x, x+s)]
                if None not in q: up[y, x] = node(*q)
        up.update(er.get(t, {})); cur = up; s = t
    return cur.get((0, 0))

def header(p, root): return sha(b"\x43"+struct.pack(">III", p["rows"], p["cols"], p["tile"])+p["pid"]+sha(p["meta"])+root)

# ---------------------------------------------------------------- the five operations
def seal(tiles, rows, cols, tile, device_secret, signer, meta=b"", pid=None):
    """Camera: encrypt every tile, build the hash tree, sign once. tiles[(y,x)] are bytes."""
    pid = pid or os.urandom(16)
    k = photo_key(device_secret, pid, b"".join(struct.pack(">I", len(tiles[p]))+tiles[p] for p in sorted(tiles)))
    keys = expand(k, 0, 0, side(rows, cols), rows, cols, {})
    ct = {p: stream(keys[p], tiles[p]) for p in tiles}
    leaf = {p: leafhash(*p, commit(keys[p]), ct[p]) for p in tiles}
    P = dict(rows=rows, cols=cols, tile=tile, pid=pid, meta=meta, ct=ct)
    P["sig"] = signer.sign(header(P, tree_root(leaf, rows, cols)))
    return P, k

def release(P, k, hidden, erase=None):
    """Owner: hide the tiles marked in `hidden`; those also marked in `erase` lose their encrypted data too."""
    rows, cols = P["rows"], P["cols"]; n = side(rows, cols)
    erase = np.zeros_like(hidden) if erase is None else erase & hidden
    R = {a: P[a] for a in ("rows", "cols", "tile", "pid", "meta", "sig")}
    R["keys"] = node_keys(k, n, cover_nodes(hidden))
    hk = {}
    if hidden.any():
        for y, x, s, v in node_keys(k, n, cover_nodes(~hidden)): expand(v, y, x, s, rows, cols, hk)
    hk = {p: v for p, v in hk.items() if hidden[p]}
    R["com"] = {p: commit(v) for p, v in hk.items() if not erase[p]}
    R["ct"] = {p: c for p, c in P["ct"].items() if not erase[p]}
    R["erased"] = []
    if erase.any():
        lv = {p: leafhash(*p, commit(v), P["ct"][p]) for p, v in hk.items() if erase[p]}
        for y, x, s in cover_nodes(~erase):
            sub = {(a-y, b-x): h for (a, b), h in lv.items() if y <= a < y+s and x <= b < x+s}
            R["erased"].append((y, x, s, _square(sub, s, rows-y, cols-x)))
    return R

def _square(leaf, s, rows, cols):
    cur = {(a, b): leaf.get((a, b), OUT) for a in range(s) for b in range(s)}; t = 1
    while t < s:
        cur = {(a, b): (OUT if a >= rows or b >= cols else node(cur[a, b], cur[a, b+t], cur[a+t, b], cur[a+t, b+t]))
               for a in range(0, s, 2*t) for b in range(0, s, 2*t)}; t *= 2
    return cur[0, 0]

def unlock(P, k, region):
    """Owner: the keys of one hidden region (tiles marked in `region`)."""
    return node_keys(k, side(P["rows"], P["cols"]), cover_nodes(~region))

def _complete(R):
    """Every tile place must be filled exactly once: by an encrypted tile or by one erased square."""
    rows, cols = R["rows"], R["cols"]; n = side(rows, cols); seen = np.zeros((n, n), np.int64)
    if rows < 1 or cols < 1: return False
    for y, x in R["ct"]:
        if not (0 <= y < rows and 0 <= x < cols): return False
        seen[y, x] += 1
    for y, x, s, h in R["erased"]:
        if s < 1 or s & (s-1) or y % s or x % s or not (0 <= y < rows and 0 <= x < cols) or s > n: return False
        seen[y:y+s, x:x+s] += 1
    return bool((seen[:rows, :cols] == 1).all())

def check(R, public, extra=()):
    """Anyone: returns (tiles opened, None) or (None, reason). `extra` are keys from unlock()."""
    rows, cols = R["rows"], R["cols"]; keys = {}
    if not _complete(R): return None, "tiles and erased squares do not fit together"
    try:
        for y, x, s, v in list(R["keys"])+list(extra): expand(v, y, x, s, rows, cols, keys)
        com = dict(R["com"])
        for p, v in keys.items():
            c = commit(v)
            if com.setdefault(p, c) != c: return None, "key does not fit"
        leaf = {p: leafhash(*p, com[p], c) for p, c in R["ct"].items()}
        root = tree_root(leaf, rows, cols, R["erased"])
        if root is None: return None, "tile missing"
        public.verify(R["sig"], header(R, root))
    except (KeyError, InvalidSignature): return None, "signature does not fit"
    return {p: stream(v, R["ct"][p]) for p, v in keys.items() if p in R["ct"]}, None

# ---------------------------------------------------------------- sending unlock keys to one person
RAW = (Encoding.Raw, PublicFormat.Raw)
def wrap(keys, receiver_public, pid):
    e = X25519PrivateKey.generate(); ep = e.public_key().public_bytes(*RAW)
    z = sha(b"\x50"+e.exchange(receiver_public)+ep+receiver_public.public_bytes(*RAW)+pid)
    return ep+ChaCha20Poly1305(z).encrypt(b"\0"*12, b"".join(struct.pack(">III", y, x, s)+v for y, x, s, v in keys), pid)

def unwrap(blob, receiver_private, pid):
    ep = blob[:32]; rp = receiver_private.public_key().public_bytes(*RAW)
    z = sha(b"\x50"+receiver_private.exchange(X25519PublicKey.from_public_bytes(ep))+ep+rp+pid)
    b = ChaCha20Poly1305(z).decrypt(b"\0"*12, blob[32:], pid)
    return [struct.unpack(">III", b[i:i+12])+(b[i+12:i+44],) for i in range(0, len(b), 44)]

# ---------------------------------------------------------------- pixels <-> tiles, masks
def cut(img, T):
    r, c = -(-img.shape[0]//T), -(-img.shape[1]//T)
    return {(y, x): img[y*T:y*T+T, x*T:x*T+T].tobytes() for y in range(r) for x in range(c)}, r, c

def paste(tiles, shape, T, fill=0):
    out = np.full(shape, fill, np.uint8)
    for (y, x), b in tiles.items():
        v = out[y*T:y*T+T, x*T:x*T+T]; v[:] = np.frombuffer(b, np.uint8).reshape(v.shape)
    return out

def mask(rows, cols, T, boxes):
    """Tiles touched by pixel boxes (x, y, w, h)."""
    m = np.zeros((rows, cols), bool)
    for x, y, w, h in boxes: m[max(0, y)//T:-(-(y+h)//T), max(0, x)//T:-(-(x+w)//T)] = True
    return m

def release_bytes(R):
    """Extra bytes of a release besides the encrypted tiles (each key or hash: 32 bytes and 7 bytes for its place)."""
    return 39*len(R["keys"])+32*len(R["com"])+39*len(R["erased"])+64+28
