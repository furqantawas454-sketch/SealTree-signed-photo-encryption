# Common settings: plot style, test images, image measures and table writer.
import numpy as np, matplotlib, os, json
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from PIL import Image

plt.rcParams.update({
 "font.family": "serif", "font.serif": ["STIXGeneral", "DejaVu Serif"], "mathtext.fontset": "stix",
 "font.size": 9, "axes.labelsize": 10, "axes.titlesize": 10, "legend.fontsize": 8,
 "xtick.direction": "in", "ytick.direction": "in", "xtick.top": True, "ytick.right": True,
 "axes.linewidth": 0.8, "savefig.dpi": 600, "savefig.bbox": "tight", "figure.dpi": 150})
C1, C2, C3, C4, C5 = "#0072B2", "#D55E00", "#009E73", "#CC79A7", "#E69F00"   # Okabe-Ito
RGBC = ["#CC3311", "#009E73", "#0077BB"]
W2 = 7.16; W1 = 3.5
IMAGES = [f"{n}_512" for n in ("Peppers", "Baboon", "Airplane", "Fruits", "Astronaut")] + ["Kodim04", "Kodim14", "Kodim15", "Kodim18", "Kodim23"]

def savefig(fig, name, out="figs/", png=True):
    os.makedirs(out, exist_ok=True)
    fig.savefig(out + name + ".pdf", dpi=300)
    if png: fig.savefig(out + name + ".png", dpi=600)
    plt.close(fig)

# ---------------------------------------------------------------- image helpers
def load(name):
    return np.array(Image.open(f"imgs/{name}.png").convert("RGB"))

def save_png(a, path):
    Image.fromarray(a).save(path)

def npcr_uaci(a, b):
    a = a.astype(np.int16); b = b.astype(np.int16)
    return float(100*np.mean(a != b)), float(100*np.mean(np.abs(a-b))/255)

def entropy(ch):
    h = np.bincount(ch.ravel(), minlength=256)/ch.size; h = h[h > 0]
    return float(-(h*np.log2(h)).sum())

def corr_all(ch):
    ch = ch.astype(float)
    pairs = {"H": (ch[:, :-1], ch[:, 1:]), "V": (ch[:-1, :], ch[1:, :]), "D": (ch[:-1, :-1], ch[1:, 1:])}
    return {k: float(np.corrcoef(a.ravel(), b.ravel())[0, 1]) for k, (a, b) in pairs.items()}

def chisq(ch):
    o = np.bincount(ch.ravel(), minlength=256); e = ch.size/256
    return float(((o-e)**2/e).sum())

def bit_diff(a, b):
    return float(np.unpackbits(np.bitwise_xor(a, b).ravel()).mean())

def psnr(a, b):
    m = np.mean((a.astype(float) - b.astype(float))**2)
    return float("inf") if m == 0 else float(10*np.log10(255**2/m))

HERE = os.path.dirname(os.path.abspath(__file__))
import sys
os.makedirs(os.path.join(HERE, "nums"), exist_ok=True); os.makedirs(os.path.join(HERE, "tables"), exist_ok=True)

def setnum(**kw):
    """Single numbers used in the text, one file per script."""
    p = os.path.join(HERE, "nums", os.path.basename(sys.argv[0]).replace(".py", ".json"))
    d = json.load(open(p)) if os.path.exists(p) else {}
    d.update({k: (v if isinstance(v, str) else float(v)) for k, v in kw.items()}); json.dump(d, open(p, "w"), indent=1)

def write_table(name, caption, label, header, rows, align=None, note=None, group=None):
    align = align or ("l" + "r"*(len(header)-1))
    s = ["\\begin{table}[!htbp]", "\\centering", "\\footnotesize", f"\\caption{{{caption}}}\\label{{{label}}}",
         f"\\begin{{tabular}}{{{align}}}", "\\toprule"]+([group] if group else [])+[" & ".join(header)+" \\\\", "\\midrule"]
    s += ["\\midrule" if r == "MID" else " & ".join(str(c) for c in r)+" \\\\" for r in rows]
    s += ["\\bottomrule", "\\end{tabular}"]
    if note: s.append(f"\\par\\vspace{{2pt}}\\parbox{{0.95\\linewidth}}{{\\footnotesize {note}}}")
    open(os.path.join(HERE, "tables", name+".tex"), "w").write("\n".join(s+["\\end{table}"])+"\n")

def fmt(x, n=4):
    t = f"{x:.{n}f}"; return "$-$"+t[1:] if t[0] == "-" else t


DEV = bytes.fromhex("3a7f91c25e08d4b60f3d7a21c98e4b57e6122d9a8c431fb06e75a3d859c1f02e")   # demonstration device secret
