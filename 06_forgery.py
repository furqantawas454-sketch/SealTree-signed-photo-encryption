# Attempts to cheat: every changed release must be refused; honest actions must be accepted.
import os, copy
from common import *; from lockphoto import *; from scenes import *
rng = np.random.default_rng(7); T = 16; names = list(SCENES); sk = Ed25519PrivateKey.generate(); pk = sk.public_key(); S = {}
for n in names:
    a = load(n); ti, r, c = cut(a, T); P, k = seal(ti, r, c, T, DEV, sk, b"camera 7, 2026-12-30"); hid = mask(r, c, T, SCENES[n]); S[n] = (P, k, hid, release(P, k, hid), release(P, k, hid, hid), ti)
pick = lambda L: L[int(rng.integers(len(L)))]
def fl(b, i=None):
    b = bytearray(b); b[int(rng.integers(len(b))) if i is None else i] ^= 1 << int(rng.integers(8)); return bytes(b)
def cp(R): return {k: (dict(v) if isinstance(v, dict) else list(v) if isinstance(v, list) else v) for k, v in R.items()}
vis = lambda n: [p for p in S[n][5] if not S[n][2][p]]; hidt = lambda n: [p for p in S[n][5] if S[n][2][p]]
def t1(n, R): p = pick(vis(n)); R["ct"][p] = fl(R["ct"][p])
def t2(n, R): p = pick(hidt(n)); R["ct"][p] = fl(R["ct"][p])
def t3(n, R): p, q = rng.choice(len(vis(n)), 2, replace=False); v = vis(n); R["ct"][v[p]], R["ct"][v[q]] = R["ct"][v[q]], R["ct"][v[p]]
def t4(n, R): m = pick([x for x in names if x != n]); p = pick([q for q in vis(n) if q in S[m][5]]); R["ct"][p] = S[m][0]["ct"][p]
def t5(n, R): i = int(rng.integers(len(R["keys"]))); y, x, s, k = R["keys"][i]; R["keys"][i] = (y, x, s, fl(k))
def t6(n, R): p = pick(list(R["com"])); R["com"][p] = fl(R["com"][p])
def t7(n, R): p = pick(list(R["com"])); k = os.urandom(32); R["com"].pop(p); R["keys"].append((*p, 1, k)); R["ct"][p] = stream(k, S[n][5][p])   # own content under an own key
def t8(n, R): R["meta"] = b"camera 7, 2026-12-31"
def t9(n, R): p = pick(vis(n)); R["ct"].pop(p)
def t10(n, R): R["pid"] = fl(R["pid"])
def t11(n, R): R["sig"] = S[pick([x for x in names if x != n])][3]["sig"]
def t12(n, R): R["rows"], R["cols"] = R["rows"]-1, R["cols"]; R["ct"] = {p: v for p, v in R["ct"].items() if p[0] < R["rows"]}; R["com"] = {p: v for p, v in R["com"].items() if p[0] < R["rows"]}; R["keys"] = [q for q in R["keys"] if q[0] < R["rows"]]
bad = [("One bit of a visible tile", t1, 0), ("One bit of a hidden tile", t2, 0), ("Two visible tiles swapped", t3, 0), ("Tile from another signed photo", t4, 0), ("One bit of a released key", t5, 0), ("One bit of a commitment", t6, 0),
       ("Hidden tile replaced by own content and own key", t7, 0), ("Date in the photo information changed", t8, 0), ("Tile left out without its hash", t9, 0), ("Photo number changed", t10, 0), ("Signature of another photo", t11, 0), ("Last row of tiles cut off", t12, 0)]
rows = []; N = 25; tot = ref = 0
for l, f, _ in bad:
    k = 0
    for n in names:
        for _ in range(N): R = cp(S[n][3]); f(n, R); o, e = check(R, pk); k += e is not None
    rows.append([l, 4*N, k]); tot += 4*N; ref += k
k = 0
for n in names:
    for _ in range(N): R = cp(S[n][4]); i = int(rng.integers(len(R["erased"]))); y, x, s, h = R["erased"][i]; R["erased"][i] = (y, x, s, fl(h)); k += check(R, pk)[1] is not None
rows.append(["One bit of the hash of an erased square", 4*N, k]); tot += 4*N; ref += k
def u1(n, R):          # own tile placed on top of a correct hash of an erased square
    y, x, s, h = R["erased"][int(rng.integers(len(R["erased"])))]; k = os.urandom(32); R["keys"].append((y, x, 1, k)); R["ct"][y, x] = stream(k, S[n][5][y, x])
def u2(n, R):          # own tile outside the photo
    k = os.urandom(32); q = (R["rows"], int(rng.integers(R["cols"]))); R["keys"].append((*q, 1, k)); R["ct"][q] = stream(k, S[n][5][0, 0])
for l, f in (("Own tile laid over a correct hash of an erased square", u1), ("Own tile added outside the photo", u2)):
    k = 0
    for n in names:
        for _ in range(N): R = cp(S[n][4]); f(n, R); k += check(R, pk)[1] is not None
    rows.append([l, 4*N, k]); tot += 4*N; ref += k
k = 0
for n in names:
    P, kk, hid, R, _, ti = S[n]; U = unlock(P, kk, hid)
    for _ in range(N): V = list(U); i = int(rng.integers(len(V))); y, x, s, v = V[i]; V[i] = (y, x, s, fl(v)); k += check(R, pk, V)[1] is not None
rows.append(["Wrong unlock key given to a court", 4*N, k]); tot += 4*N; ref += k
rows.append("MID"); ok = 0; H = 0
for n in names:
    P, kk, hid, R, E, ti = S[n]
    for _ in range(N):
        m = np.zeros_like(hid)
        for _ in range(int(rng.integers(1, 6))): h, w = rng.integers(1, 12, 2); y, x = rng.integers(0, hid.shape[0]), rng.integers(0, hid.shape[1]); m[y:y+h, x:x+w] = 1
        e = m & (rng.random(m.shape) < rng.choice([0, .5, 1])); q = release(P, kk, m, e); o, er = check(q, pk, unlock(P, kk, m & ~e) if (m & ~e).any() and rng.random() < .5 else ()); H += 1; ok += er is None and all(o[p] == ti[p] for p in o) and not any(e[p] for p in o)
rows.append(["Honest: hide, erase and unlock random regions", H, H-ok])
write_table("t_forge", "Attempts to cheat and how many were refused.", "tab:forge", ["Action", "Trials", "Refused"], rows, note="Four photos with 25 trials each per row. In the last row every accepted tile was also compared with the original and was equal.")
setnum(ForgeTotal=tot, ForgeRefused=ref, HonestTotal=H, HonestOk=ok); print(tot, ref, H, ok)
