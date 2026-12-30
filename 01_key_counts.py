# Key counts: exact formula, worst-case bound and average for one rectangle; union bound; other trees; other shapes.
import numpy as np
from common import *; from lockphoto import cover_nodes, pyramid
rng = np.random.default_rng(1)
def met(x, w, s): return (x+w-1)//s-x//s+1
def exact(y, x, h, w, n):
    t, s = 0, n
    while s > 1: t += 4*met(y, h, s)*met(x, w, s)-met(y, h, s//2)*met(x, w, s//2); s //= 2
    return t
def morton(n):
    y, x = np.mgrid[:n, :n]; k = np.zeros((n, n), np.int64)
    for b in range(int(np.log2(n))): k |= ((x >> b) & 1) << (2*b) | ((y >> b) & 1) << (2*b+1)
    return np.argsort(k.ravel())
def hilbert(n):
    y, x = [a.copy() for a in np.mgrid[:n, :n]]; d = np.zeros((n, n), np.int64); s = n//2
    while s:
        rx = (x & s) > 0; ry = (y & s) > 0; d += s*s*((3*rx) ^ ry)
        f = ~ry & rx; x[f], y[f] = n-1-x[f], n-1-y[f]; g = ~ry; x[g], y[g] = y[g], x[g].copy(); s //= 2
    return np.argsort(d.ravel())
def binary(h, order):
    a = h.ravel()[order]; t = 0
    if not a.any(): return 1
    while a.size > 1:
        u = a.reshape(-1, 2).any(1); t += int((~a & np.repeat(u, 2)).sum()); a = u
    return t
def quad(h):
    p = pyramid(h); n = max(p); t = 0 if p[n][0, 0] else 1
    for s in p:
        if s > 1: t += int((~p[s//2] & np.repeat(np.repeat(p[s], 2, 0), 2, 1)).sum())
    return t
if __name__ == "__main__":
    # A. every rectangle of a 16 x 16 grid, random ones on larger grids
    bad = cnt = over = 0
    def one(n, y, x, h, w):
        global bad, cnt, over
        m = np.zeros((n, n), bool); m[y:y+h, x:x+w] = 1; k = len(cover_nodes(m)); L = int(np.log2(n))
        cnt += 1; bad += k != exact(y, x, h, w, n); over += (h > 1 and w > 1) and k > 4*(h+w-4)+12*L; return k
    for y in range(16):
        for x in range(16):
            for h in range(1, 17-y):
                for w in range(1, 17-x): one(16, y, x, h, w)
    for n in (32, 64, 128, 256):
        for _ in range(1000):
            h, w = rng.integers(1, n//2+1, 2); one(n, int(rng.integers(0, n-h+1)), int(rng.integers(0, n-w+1)), int(h), int(w))
    # B. average against the mean formula (n = 256)
    n = 256; L = 8; per, mean, lo, hi, th, bnd, binm, binth = [[] for _ in range(8)]; mo = morton(n)
    for a in (2, 4, 8, 12, 16, 24, 32, 48, 64, 80, 96):
        v = [exact(int(rng.integers(0, n-a+1)), int(rng.integers(0, n-a+1)), a, a, n) for _ in range(4000)]
        b = []
        for _ in range(60):
            m = np.zeros((n, n), bool); y, x = rng.integers(0, n-a+1, 2); m[y:y+a, x:x+a] = 1; b.append(binary(m, mo))
        per.append(2*a); mean.append(np.mean(v)); lo.append(min(v)); hi.append(max(v)); th.append(3*L+2*(2*a-2)*(1-1/n)); bnd.append(4*(2*a-4)+12*L)
        binm.append(np.mean(b)); binth.append(2*L+3*(a-1)*(1-1/n))
    # C. union bound and trees for several shapes (n = 128, about the same hidden area)
    n = 128; od = {"b": morton(n), "h": hilbert(n), "r": np.arange(n*n)}; Y, X = np.mgrid[:n, :n]; ub = 0; tot = 0
    for _ in range(300):
        ms = []
        for _ in range(int(rng.integers(2, 9))):
            m = np.zeros((n, n), bool); h, w = rng.integers(1, 40, 2); y, x = rng.integers(0, n-40, 2); m[y:y+h, x:x+w] = 1; ms.append(m)
        ub += quad(np.any(ms, 0)) > sum(map(quad, ms)); tot += 1
    def shape(name):
        cy, cx = rng.integers(30, 98, 2)
        if name == "Square": return (abs(Y-cy) <= 10) & (abs(X-cx) <= 10)
        if name == "Wide box": return (abs(Y-cy) <= 3) & (abs(X-cx) <= 28)
        if name == "Tall box": return (abs(Y-cy) <= 28) & (abs(X-cx) <= 3)
        if name == "Disc": return (Y-cy)**2+(X-cx)**2 <= 11.8**2
        if name == "Diagonal strip": return (abs((Y-cy)-(X-cx)) <= 5) & (abs(Y-cy) <= 20)
        if name == "Ten small boxes":
            m = np.zeros((n, n), bool)
            for _ in range(10): y, x = rng.integers(0, 121, 2); m[y:y+7, x:x+6] = 1
            return m
        return rng.random((n, n)) < 441/n/n
    rows = []; res = {}
    for nm in ("Square", "Wide box", "Tall box", "Disc", "Diagonal strip", "Ten small boxes", "Scattered single tiles"):
        q = [];
        for _ in range(100):
            m = shape(nm); q.append((m.sum(), quad(m), binary(m, od["b"]), binary(m, od["h"]), binary(m, od["r"]), (~m).sum()))
        q = np.mean(q, 0); res[nm] = q; rows.append([nm]+[f"{v:,.0f}" for v in q])
    write_table("t_trees", "Mean number of keys for the visible part of a $128\\times128$ grid with different hidden shapes and different key trees.", "tab:trees",
        ["Hidden shape", "Hidden tiles", "Quadtree", "Alternating", "Hilbert", "Row by row", "One key per tile"], rows,
        note="Mean of 100 random positions. Alternating: binary tree that halves the photo in turn along both directions. Hilbert: binary tree along a Hilbert curve. Row by row: binary tree over the tiles in reading order.")
    fig, ax = plt.subplots(1, 2, figsize=(W2, 2.7)); A = ax[0]
    A.fill_between(per, lo, hi, color=C1, alpha=.18, lw=0, label="Smallest to largest"); A.plot(per, mean, "o", color=C1, ms=4, label="Measured mean")
    A.plot(per, th, "-", color=C2, lw=1.2, label="Average (Theorem 6.2)"); A.plot(per, bnd, "--", color="0.3", lw=1.1, label="Upper bound (Theorem 6.1)")
    A.set_xlabel("Height + width of the hidden square (tiles)"); A.set_ylabel("Keys to hand out"); A.legend(frameon=False); A.set_title("(a) One hidden square"); A.set_ylim(0); A.set_xlim(0, 196)
    B = ax[1]; nm = list(res)[:6]; xx = np.arange(6)
    for i, (l, c) in enumerate((("Quadtree", C1), ("Alternating", C3), ("Hilbert", C5), ("Row by row", C2))): B.bar(xx+(i-1.5)*.2, [res[k][i+1] for k in nm], .2, color=c, label=l)
    B.set_xticks(xx, ["Square\n", "Wide\nbox", "Tall\nbox", "Disc\n", "Diagonal\nstrip", "Ten\nboxes"], fontsize=8); B.set_ylabel("Keys to hand out"); B.legend(frameon=False, ncol=2, fontsize=7.5); B.set_ylim(0, 580); B.set_title("(b) Other shapes and trees")
    fig.tight_layout(w_pad=2.2); savefig(fig, "fig_keys")
    setnum(RectTested=cnt, RectBad=bad, RectOver=over, UnionBad=ub, UnionTested=tot, MeanErrMax=max(abs(a/b-1)*100 for a, b in zip(mean, th)), BinErrMax=max(abs(a/b-1)*100 for a, b in zip(binm, binth)))
    print(cnt, bad, over, ub, list(zip(per, mean, th, hi, bnd, binm, binth))); print(res)
