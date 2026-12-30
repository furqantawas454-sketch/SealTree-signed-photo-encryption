# Entropy, chi-square, correlation, one-bit changes of photo and device secret, special images.
import os
from common import *; from lockphoto import *
sk = Ed25519PrivateKey.generate(); T = 32; pid = bytes(16); rng = np.random.default_rng(6)
def enc(a, dev=DEV, pid=pid):
    ti, r, c = cut(a, T); k = photo_key(dev, pid, a.tobytes()); K = expand(k, 0, 0, side(r, c), r, c, {}); return paste({p: stream(K[p], ti[p]) for p in ti}, a.shape, T)
rows, cr, allH, allc, chi = [], [], [], [], 0; nrow = []; N_all = []; U_all = []
for n in IMAGES:
    a = load(n); C = enc(a); H = [entropy(C[..., i]) for i in range(3)]; X = [chisq(C[..., i]) for i in range(3)]; chi += sum(x < 293.248 for x in X); allH += H
    rows.append([n.replace("_512", ""), f"{np.mean([entropy(a[..., i]) for i in range(3)]):.4f}"]+[fmt(h) for h in H]+[f"{x:.1f}" for x in X])
    pc = [corr_all(a[..., i]) for i in range(3)]; cc = [corr_all(C[..., i]) for i in range(3)]; allc += [abs(v) for d in cc for v in d.values()]
    cr.append([n.replace("_512", "")]+[fmt(np.mean([d[q] for d in pc])) for q in "HVD"]+[fmt(max((d[q] for d in cc), key=abs)) for q in "HVD"])
    if n == "Peppers_512": setnum(PepH="/".join(fmt(d["H"]) for d in cc), PepV="/".join(fmt(d["V"]) for d in cc), PepD="/".join(fmt(d["D"]) for d in cc), PepEnt=f"{np.mean(H):.4f}")
    N, U = [], []
    for _ in range(20):
        b = a.copy(); y, x, z = [int(rng.integers(0, s)) for s in a.shape]; b[y, x, z] ^= 1; q = npcr_uaci(C, enc(b)); N.append(q[0]); U.append(q[1])
    N_all += N; U_all += U; nrow.append([n.replace("_512", ""), f"{min(N):.4f}", f"{np.mean(N):.4f}", f"{min(U):.4f}", f"{np.mean(U):.4f}", f"{max(U):.4f}"])
write_table("t_entropy", "Entropy and $\\chi^2$ test of the encrypted photos.", "tab:entropy", ["Photo", "Plain", "R", "G", "B", "$\\chi^2$ R", "$\\chi^2$ G", "$\\chi^2$ B"], rows, note="Columns 3 to 5: entropy of the encrypted colours (at most 8). The $\\chi^2$ limit at the 5\\% level is 293.25.")
write_table("t_corr", "Correlation of neighbouring pixels before and after encryption.", "tab:corr", ["Photo", "Plain H", "Plain V", "Plain D", "Encrypted H", "Encrypted V", "Encrypted D"], cr, note="H: horizontal, V: vertical, D: diagonal. All pixel pairs are used. Plain: mean of the three colours. Encrypted: the colour with the largest size.")
write_table("t_npcr", "NPCR and UACI in percent after a one-bit change of the photo, 20 places per photo.", "tab:npcr", ["Photo", "NPCR min.", "NPCR mean", "UACI min.", "UACI mean", "UACI max."], nrow)
a = load("Peppers_512"); C = enc(a); K = []; ps = []
for b in range(256):
    d = bytearray(DEV); d[b//8] ^= 1 << (b % 8); C2 = enc(a, bytes(d)); K.append(npcr_uaci(C, C2)); ps.append(psnr(a, C ^ (C2 ^ a)))
Pn = []
for b in range(128):
    d = bytearray(pid); d[b//8] ^= 1 << (b % 8); Pn.append(npcr_uaci(C, enc(a, DEV, bytes(d))))
K = np.array(K); Pn = np.array(Pn)
write_table("t_keysens", "Change of the encrypted Peppers photo when one bit of the device secret or of the photo number changes.", "tab:keysens", ["Changed bit", "Trials", "NPCR min. (\\%)", "NPCR mean (\\%)", "UACI min. (\\%)", "UACI mean (\\%)"],
  [[l, len(v), f"{v[:, 0].min():.4f}", f"{v[:, 0].mean():.4f}", f"{v[:, 1].min():.4f}", f"{v[:, 1].mean():.4f}"] for l, v in (("Device secret", K), ("Photo number", Pn))])
sp = []
yy, xx = np.mgrid[:512, :512]; S = {"Black": np.zeros((512, 512), int), "White": np.full((512, 512), 255), "Stripes": (xx//16 % 2)*255, "Ramp": xx//2}
for n, v in S.items():
    a = np.repeat(v[..., None], 3, 2).astype(np.uint8); C = enc(a); eq = len({C[y:y+T, x:x+T].tobytes() for y in range(0, 512, T) for x in range(0, 512, T)})
    cc = [abs(v) for i in range(3) for v in corr_all(C[..., i]).values()]; sp.append([n, f"{np.mean([entropy(a[..., i]) for i in range(3)]):.4f}", f"{np.mean([entropy(C[..., i]) for i in range(3)]):.4f}", f"{max(cc):.4f}", f"{eq} of 256"])
write_table("t_special", "Four special images after encryption.", "tab:special", ["Image", "Plain entropy", "Encrypted entropy", "Largest correlation", "Different encrypted tiles"], sp)
setnum(EntMean=f"{np.mean(allH):.4f}", ChiPass=chi, CorrMax=f"{max(allc):.4f}", CorrMean=f"{np.mean(allc):.4f}", NpcrMean=f"{np.mean(N_all):.4f}", UaciMean=f"{np.mean(U_all):.4f}", NpcrLo=f"{min(float(r[2]) for r in nrow):.4f}", NpcrHi=f"{max(float(r[2]) for r in nrow):.4f}", UaciLo=f"{min(float(r[4]) for r in nrow):.4f}", UaciHi=f"{max(float(r[4]) for r in nrow):.4f}", KeyMin=f"{K[:, 0].min():.4f}", KeyMean=f"{K[:, 0].mean():.4f}", KeyPsnr=f"{max(ps):.2f}")
