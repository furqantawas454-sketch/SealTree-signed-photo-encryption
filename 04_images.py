# Example photos, the two-key attack in pictures, histograms and pixel pairs.
import os
from common import *; from lockphoto import *; from scenes import *; import rectkeys as RK
from matplotlib.patches import Rectangle
sk = Ed25519PrivateKey.generate(); pk = sk.public_key(); T = 16
def cimg(P, shape): return paste(P["ct"], shape, P["tile"])
names = ["Kodim14", "Astronaut_512", "Kodim18"]; wr = [1.5, 1, 1.5*2/3*2/3]
fig, ax = plt.subplots(4, 3, figsize=(W2*.86, 8.1), gridspec_kw=dict(width_ratios=[1.5, 1, .667], wspace=.03, hspace=.04))
for j, n in enumerate(names):
    a = load(n); ti, r, c = cut(a, T); P, k = seal(ti, r, c, T, DEV, sk); hid = mask(r, c, T, SCENES[n]); R = release(P, k, hid)
    o, e = check(R, pk); assert e is None; reg = mask(r, c, T, SCENES[n][:1]); u, e = check(R, pk, unlock(P, k, reg)); assert e is None
    v = [a, cimg(P, a.shape), paste(o, a.shape, T, 215), paste(u, a.shape, T, 215)]
    for i in range(4): ax[i, j].imshow(v[i]); ax[i, j].set_xticks([]); ax[i, j].set_yticks([]); [s.set_visible(False) for s in ax[i, j].spines.values()]
for i, l in enumerate(("(a) Photo", "(b) Signed and encrypted", "(c) Faces hidden", "(d) One region unlocked")): ax[i, 0].set_ylabel(l, fontsize=9)
savefig(fig, "fig_scenes")
# ---- attack
a = load("Kodim14"); ti, r, c = cut(a, T); K = RK.RectKeys(os.urandom(32), r, c); ks = []; own = []
for b in (RAFT[0], RAFT[8]):
    m = mask(r, c, T, [b]); y, x = np.nonzero(m); ks.append(K.key(y.min(), x.min(), y.max(), x.max())); own.append(m)
ct = {p: stream(K.block(*p), ti[p]) for p in ti}
op = lambda q: {p: stream(v, ct[p]) for p, v in RK.open_all(q).items()}
P, k = seal(ti, r, c, T, DEV, sk); mine = {}
for m in own: o, e = check(release(P, k, ~m), pk); mine.update(o)
V = [paste(op(ks[:1]), a.shape, T, 215), paste(op(ks[1:]), a.shape, T, 215), paste(op(ks), a.shape, T, 215), paste(mine, a.shape, T, 215)]
fig, ax = plt.subplots(2, 2, figsize=(W2*.92, 3.75), gridspec_kw=dict(wspace=.04, hspace=.16))
for x, v, l in zip(ax.ravel(), V, ("(a) Person A, own key", "(b) Person B, own key", "(c) Rectangle keys of A and B combined", "(d) Our keys of A and B combined")):
    x.imshow(v[64:336, 40:664], extent=(40, 664, 336, 64)); x.set_title(l, fontsize=9, pad=4); x.set_xticks([]); x.set_yticks([])
    for s in x.spines.values(): s.set_color("0.5"); s.set_linewidth(.6)
    for m, nm, col in ((own[0], "A", C1), (own[1], "B", C2)):
        if (nm == "B" and l[1] == "a") or (nm == "A" and l[1] == "b"): continue
        q, w = np.nonzero(m); y0, y1, x0, x1 = q.min()*T, q.max()*T+T, w.min()*T, w.max()*T+T
        x.add_patch(Rectangle((x0, y0), x1-x0, y1-y0, fill=False, ec=col, lw=1.6)); x.text(x0-5 if nm == "A" else x1+5, (y0+y1)/2, nm, color=col, fontsize=11, weight="bold", ha="right" if nm == "A" else "left", va="center")
savefig(fig, "fig_attack")
# ---- histograms and pixel pairs
fig, ax = plt.subplots(2, 4, figsize=(W2, 3)); 
for j, n in enumerate(("Kodim14", "Kodim04", "Peppers_512", "Baboon_512")):
    a = load(n); ti, r, c = cut(a, 32); P, k = seal(ti, r, c, 32, DEV, sk); C = cimg(P, a.shape)
    for i, v in enumerate((a, C)):
        for ch in range(3): ax[i, j].plot(np.bincount(v[..., ch].ravel(), minlength=256)/1000, color=RGBC[ch], lw=.8)
        ax[i, j].set_xlim(0, 255); ax[i, j].set_ylim(0); ax[i, j].tick_params(labelsize=7)
    ax[0, j].set_title(n.replace("_512", ""), fontsize=9); ax[1, j].set_xlabel("Colour value")
for i in (0, 1): ax[i, 0].set_ylabel("Pixels (thousands)", fontsize=8)
fig.legend([plt.Line2D([], [], color=c, lw=1.5) for c in RGBC], ["Red", "Green", "Blue"], loc="upper center", ncol=3, frameon=False, bbox_to_anchor=(.5, 1.1)); fig.tight_layout(pad=.5, w_pad=1); savefig(fig, "fig_hist")
a = load("Kodim14"); ti, r, c = cut(a, 32); P, k = seal(ti, r, c, 32, DEV, sk); C = cimg(P, a.shape); g = np.random.default_rng(5); y = g.integers(0, a.shape[0]-1, 2500); x = g.integers(0, a.shape[1]-1, 2500)
fig, ax = plt.subplots(2, 4, figsize=(W2, 3.75))
for i, v in enumerate((a, C)):
    prs = [(v[y, x, 0], v[y, x+1, 0], RGBC[0], "Right neighbour"), (v[y, x, 1], v[y+1, x, 1], RGBC[1], "Neighbour below"), (v[y, x, 2], v[y+1, x+1, 2], RGBC[2], "Diagonal neighbour"), (v[y, x, 0], v[y, x, 1], "0.3", "Green value")]
    for j, (p, q, col, l) in enumerate(prs):
        ax[i, j].plot(p, q, ".", ms=1, color=col, rasterized=True); ax[i, j].set_aspect("equal"); ax[i, j].set_xlim(0, 255); ax[i, j].set_ylim(0, 255); ax[i, j].set_xticks([0, 100, 200]); ax[i, j].set_yticks([0, 100, 200]); ax[i, j].tick_params(labelsize=7); ax[i, j].set_ylabel(l, fontsize=8, labelpad=1)
        if i: ax[i, j].set_xlabel(("Red", "Green", "Blue", "Red")[j]+" value", fontsize=8)
fig.tight_layout(pad=.5, w_pad=1.5, h_pad=1); savefig(fig, "fig_corr")
