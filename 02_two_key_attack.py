# Combining rectangle keys (AuthCropper key rule) against our quadtree keys, on the face boxes of WIDER FACE.
import os
import numpy as np
from PIL import Image
from common import *; from lockphoto import *; from wider import photos, grow
import rectkeys as RK
rng = np.random.default_rng(2); T = 16; ph = []
for f, b in photos():
    W, H = Image.open(f).size; b = [grow(t, W, H) for t in b if min(t[2:]) >= 16]
    if len(b) >= 3: ph.append((f, W, H, b))
# A. geometry: q people each hold the key of their own face; what can they open together?
Q = range(2, 11); rows = []; fr = []; ar = []; anyf = []
for q in Q:
    face, area, hit, N = [], [], [], 0
    for f, W, H, b in ph:
        if len(b) < q+1: continue
        N += 1; r, c = -(-H//T), -(-W//T)
        for _ in range(5):
            p = rng.permutation(len(b)); mine = [b[i] for i in p[:q]]; oth = [b[i] for i in p[q:]]
            m = [mask(r, c, T, [t]) for t in mine]; own = np.any(m, 0); yy, xx = np.nonzero(own); box = np.zeros_like(own); box[yy.min():yy.max()+1, xx.min():xx.max()+1] = 1
            g = [box[mask(r, c, T, [t])].all() and not own[mask(r, c, T, [t])].all() for t in oth]
            face.append(np.mean(g)); hit.append(any(g)); area.append((box & ~own).sum()/(~own).sum())
    fr.append(100*np.mean(face)); ar.append(100*np.mean(area)); anyf.append(100*np.mean(hit))
    rows.append([q, f"{N:,}", f"{ar[-1]:.1f}", f"{fr[-1]:.1f}", f"{anyf[-1]:.1f}", "0", "0"])
write_table("t_collude", "What $q$ people can open together when each holds the key of only their own face (WIDER FACE, tiles of $16\\times16$).", "tab:collude",
    ["$q$", "Photos", "Rest of photo (\\%)", "Other faces (\\%)", "Groups with a face lost (\\%)", "Rest of photo (\\%)", "Other faces (\\%)"], rows, align="rrrrrrr",
    group="& & \\multicolumn{3}{c}{Rectangle keys} & \\multicolumn{2}{c}{Our keys} \\\\ \\cmidrule(lr){3-5}\\cmidrule(lr){6-7}",
    note="The rest of the photo means all tiles outside the $q$ faces. Other faces count when they are opened completely. Five random groups per photo.")
# B. bytes: really open the blocks
nb = ok = ours_try = ours_ok = 0; sk = Ed25519PrivateKey.generate(); pk = sk.public_key()
for i in rng.choice(len(ph), 60, replace=False):
    f, W, H, b = ph[i]; img = np.array(Image.open(f).convert("RGB")); ti, r, c = cut(img, T); p = rng.permutation(len(b))[:2]
    K = RK.RectKeys(os.urandom(32), r, c); ks = []; own = np.zeros((r, c), bool)
    for j in p:
        m = mask(r, c, T, [b[j]]); own |= m; y, x = np.nonzero(m); ks.append(K.key(y.min(), x.min(), y.max(), x.max()))
    for q, bk in RK.open_all(ks).items():
        if own[q]: continue
        nb += 1; ct = stream(K.block(*q), ti[q]); ok += stream(bk, ct) == ti[q]
    P, k = seal(ti, r, c, T, DEV, sk); got = {}
    for j in p:
        o, e = check(release(P, k, ~mask(r, c, T, [b[j]])), pk); assert e is None; got.update(o)
    ours_try += int((~own).sum()); ours_ok += sum(not own[q] for q in got); assert set(got) == {q for q in ti if own[q]}
# C. one viewer: one hidden face inside the photo, visible part handed out as rectangle keys
one = tot = 0
for f, W, H, b in ph:
    r, c = -(-H//T), -(-W//T)
    for t in b:
        y, x = np.nonzero(mask(r, c, T, [t])); tot += 1; e = sum((y.min() > 0, y.max() < r-1, x.min() > 0, x.max() < c-1)); one += e >= 3 or (y.min() > 0 and y.max() < r-1) or (x.min() > 0 and x.max() < c-1)
setnum(NPhotos=len(ph), NFaces=sum(len(p[3]) for p in ph), BlocksTried=nb, BlocksOpened=ok, OursTried=ours_try, OursOpened=ours_ok, FaceTwo=fr[0], AreaTwo=ar[0], AnyTwo=anyf[0], FaceTen=fr[-1], AreaTen=ar[-1], AnyTen=anyf[-1], SingleViewer=100*one/tot)
fig, ax = plt.subplots(figsize=(W1+.6, 2.6))
ax.plot(Q, anyf, "s-", color=C5, ms=4, label="Groups with at least one face lost"); ax.plot(Q, fr, "o-", color=C2, ms=4, label="Other faces opened"); ax.plot(Q, ar, "^-", color=C1, ms=4, label="Rest of the photo opened")
ax.plot(Q, [0]*len(Q), "D-", color=C3, ms=4, label="Our keys (all three)", clip_on=False); ax.set_xlabel("People who combine their keys"); ax.set_ylabel("Share (%)"); ax.set_ylim(0, 105); ax.legend(frameon=False, fontsize=7.5, loc="lower center", bbox_to_anchor=(.5, 1), ncol=2); savefig(fig, "fig_collude")
print(open("nums/02_two_key_attack.json").read(), rows)
