# Why the commitments need secret keys: guessing hidden digits from plain tile hashes.
import numpy as np, random, sys
from PIL import Image, ImageDraw, ImageFont
from common import *; from lockphoto import sha
F = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"; FT = ImageFont.truetype(F, 18)
def render(s):
    im = Image.new("RGB", (420, 64), (255, 255, 255)); ImageDraw.Draw(im).text((37, 21), s, fill=(20, 20, 20), font=FT); return np.array(im)
def hashes(a, T, x0=0, x1=10**9): return {(y, x): sha(a[y:y+T, x:x+T].tobytes()) for y in range(0, a.shape[0], T) for x in range(0, a.shape[1], T) if x0 <= x and x+T <= x1}
def guess(pub, n, T, cap):
    beams = [""]; tried = 0
    for i in range(n):
        nb = []
        for b in beams:
            for d in "0123456789":
                s = b+d; tried += 1; lim = 37+FT.getlength(s)-2 if i < n-1 else 10**9
                if all(pub[k] == v for k, v in hashes(render(s), T, x1=lim).items()): nb.append(s)
        beams = nb
        if not beams or tried > cap: return None, tried
    return beams, tried
rng = random.Random(3); rows = []
for T in (8, 16, 32, 64):
    ok = []; tr = []
    for _ in range(20 if T < 64 else 3):
        s = "".join(rng.choice("0123456789") for _ in range(16)); g, t = guess(hashes(render(s), T), 16, T, 30000); ok.append(g == [s]); tr.append(t)
    rows.append([f"${T}\\times{T}$", f"{sum(ok)} of {len(ok)}", f"{np.mean(tr):,.0f}"+(" (stopped)" if T == 64 else "")])
s = "1234567890123456"; a = render(s).astype(int); r = np.random.default_rng(0); ok = 0
for _ in range(20): ok += guess(hashes(np.clip(a+r.normal(0, 1.5, a.shape), 0, 255).astype(np.uint8), 16), 16, 16, 30000)[0] == [s]
rows.append(["$16\\times16$, photo noise", f"{ok} of 20", "stopped at once"])
write_table("t_hash", "Finding a hidden number of 16 digits in a screenshot when plain SHA-256 hashes of the hidden tiles are public.", "tab:hash", ["Tile size", "Number found", "Guesses (mean)"], rows,
    note="The attacker knows the font and the place of the text. The last row adds Gaussian noise with a standard deviation of 1.5 to imitate a camera. With our commitments the attacker would also have to guess a 256-bit key for every tile.")
print(rows)
