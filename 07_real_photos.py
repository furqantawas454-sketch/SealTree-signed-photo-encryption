# All faces hidden in the photos of WIDER FACE: keys, extra data, tile sizes, and the JPEG mode.
import os
from PIL import Image
from common import *; from lockphoto import *; from wider import photos, grow
from importlib import import_module; quad = import_module("01_key_counts").quad; import jpegtiles as J
sk = Ed25519PrivateKey.generate(); pk = sk.public_key(); rows = []; A = {}; allp = []
for f, b in photos():
    W, H = Image.open(f).size; b = [grow(t, W, H) for t in b if min(t[2:]) >= 8]
    if b: allp.append((f, W, H, b))
for T in (8, 16, 32, 64):
    v = []
    for f, W, H, b in allp:
        r, c = -(-H//T), -(-W//T); m = mask(r, c, T, b); px = np.zeros((H, W), bool)
        for x, y, w, h in b: px[y:y+h, x:x+w] = 1
        hp = np.repeat(np.repeat(m, T, 0), T, 1)[:H, :W]; n = side(r, c); full = np.zeros((n, n), bool); full[:r, :c] = m; k = len(cover_nodes(m)); er = len(cover_nodes(~m)); v.append((k, m.sum(), er, r*c, 100*(hp.sum()-px.sum())/(W*H), (39*k+32*m.sum()+92)/1024, (39*k+39*er+92)/1024, 100*m.mean()))
    v = np.array(v, float); A[T] = v; q = v.mean(0); rows.append([f"${T}\\times{T}$", f"{q[3]:,.0f}", f"{q[1]:,.0f}", f"{q[0]:.0f}", f"{np.percentile(v[:, 0], 95):.0f}", f"{q[5]:.1f}", f"{q[6]:.1f}", f"{q[4]:.1f}"])
write_table("t_faces", f"Hiding all marked faces in {len(allp):,} photos of WIDER FACE (mean values).", "tab:faces", ["Tile", "Tiles", "Hidden tiles", "Keys", "Keys (95\\%)", "Lock (KB)", "Erase (KB)", "Too much hidden (\\%)"], rows,
  note="Lock, erase: extra data when the faces are locked or erased. Keys (95\\%): 95\\% of the photos need at most this many keys. Extra data: keys, commitments or hashes, signature and header, without the encrypted tiles. Too much hidden: part of the photo that is hidden only because whole tiles are used.")
# JPEG mode
rng = np.random.default_rng(8); S = [allp[i] for i in rng.choice(len(allp), 200, replace=False)]; J.split(S[0][0], 32); out = []; exact = 0; tot = 0
for T in (16, 32, 64):
    a = {p: [] for p in ("none", "ladder", "equal")}; cor = []; ent = []; er = []
    for f, W, H, b in S:
        fs = os.path.getsize(f); g = np.array(Image.open(f).convert("L"), float); 
        for p in a:
            ti, r, c, inf = J.split(f, T, p); a[p].append(100*(sum(map(len, ti.values()))/fs-1))
            if p == "ladder":
                L = np.array([len(ti[q]) for q in sorted(ti)]); u, n = np.unique(L, return_counts=True); n = n/n.sum(); ent.append(-(n*np.log2(n)).sum())
                sd = np.array([np.abs(np.diff(g[y*T:y*T+T, x*T:x*T+T], axis=1)).mean() for y, x in sorted(ti)]); rk = lambda z: np.argsort(np.argsort(z)); cor.append(np.corrcoef(rk(L), rk(sd))[0, 1])
                m = mask(r, c, T, b); P, k = seal(ti, r, c, T, DEV, sk); R = release(P, k, m, m); o, e = check(R, pk); o2, e2 = check(release(P, k, m), pk, unlock(P, k, m)); z = J.join(o2, inf); tot += 1
                exact += e is None and e2 is None and set(o) == {q for q in ti if not m[q]} and all((x == y).all() for x, y in zip(z, inf["coef"]))
                er.append(100*((sum(map(len, R["ct"].values()))+release_bytes(R))/fs-1))
    out.append([f"${T}\\times{T}$"]+[f"{np.mean(a[p]):+.1f}" for p in a]+[f"{np.mean(er):+.1f}", f"{np.mean(ent):.2f}", f"{np.mean(cor):.2f}"]); A["j%d" % T] = (np.mean(a["none"]), np.mean(a["ladder"]), np.mean(a["equal"]), np.mean(ent), np.mean(cor), np.mean(er))
out = [[c.replace('-0', '$-$0') for c in q] for q in out]
write_table("t_jpeg", "JPEG mode on 200 photos of WIDER FACE: change of the file size against the original JPEG file (\\%), and what tile sizes show.", "tab:jpeg", ["Tile", "No padding", "Size list", "Equal sizes", "Size list, faces erased", "Bits per tile", "Correlation"], out,
  note="Bits per tile: entropy of the padded tile sizes with the size list. Correlation: rank correlation between the padded size and the detail in the tile. With equal sizes both are zero.")
fig, ax = plt.subplots(1, 3, figsize=(W2, 2.4)); Ts = (8, 16, 32, 64); d = [A[T] for T in Ts]; xx = range(4)
ax[0].boxplot([v[:, 0] for v in d], positions=list(xx), showfliers=False, widths=.5, medianprops=dict(color=C2, lw=1.4), boxprops=dict(color=C1), whiskerprops=dict(color=C1), capprops=dict(color=C1)); ax[0].set_ylabel("Keys to hand out"); ax[0].set_title("(a) Keys per photo")
ax[1].plot(xx, [v[:, 5].mean() for v in d], "o-", color=C1, ms=4, label="Faces locked"); ax[1].plot(xx, [v[:, 6].mean() for v in d], "s-", color=C3, ms=4, label="Faces erased"); ax[1].set_ylabel("Extra data (KB)"); ax[1].legend(frameon=False); ax[1].set_title("(b) Extra data")
ax[2].bar(xx, [v[:, 4].mean() for v in d], .5, color=C2); ax[2].set_ylabel("Share of the photo (%)"); ax[2].set_title("(c) Hidden without need")
for x in ax: x.set_xticks(list(xx), Ts); x.set_xlim(-.6, 3.6); x.set_ylim(0); x.set_xlabel("Tile side (pixels)")
fig.tight_layout(w_pad=1.6); savefig(fig, "fig_faces")
setnum(FacePhotos=f"{len(allp):,}", JpegTested=tot, JpegExact=exact, Keys16=A[16][:, 0].mean(), Keys32=A[32][:, 0].mean(), JpegLad32=A["j32"][1], JpegEq32=A["j32"][2], JpegNone32=A["j32"][0], JCor32=f"{A['j32'][4]:.2f}", JBits32=f"{A['j32'][3]:.2f}")
for q in rows+out: print(q)
print(tot, exact)
