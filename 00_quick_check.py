# Quick check of all operations on random photos, sizes, tile sizes and regions. A few seconds.
from common import *; from lockphoto import *
r = np.random.default_rng(0); sk = Ed25519PrivateKey.generate(); pk = sk.public_key()
for t in range(60):
    H, W = r.integers(20, 300, 2); T = int(r.choice([8, 16, 32])); img = r.integers(0, 256, (H, W, 3), dtype=np.uint8)
    ti, a, b = cut(img, T); P, k = seal(ti, a, b, T, DEV, sk, b"info")
    hid = r.random((a, b)) < r.choice([0, .05, .3, .9, 1]); er = hid & (r.random((a, b)) < r.choice([0, .5, 1])); R = release(P, k, hid, er)
    o, e = check(R, pk); assert e is None and set(o) == {p for p in ti if not hid[p]} and all(o[p] == ti[p] for p in o)
    if hid.any():
        o, e = check(R, pk, unlock(P, k, hid)); assert e is None and set(o) == {p for p in ti if not er[p]} and all(o[p] == ti[p] for p in o)
        rx = X25519PrivateKey.generate(); u = unlock(P, k, hid); assert unwrap(wrap(u, rx.public_key(), P["pid"]), rx, P["pid"]) == u
print("60 random photos: hide, erase, unlock and send keys all correct")
