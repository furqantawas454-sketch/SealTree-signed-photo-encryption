# Time of every step on one core. Run alone.
import time, os
from PIL import Image
from common import *; from lockphoto import *; import jpegtiles as J
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
sk = Ed25519PrivateKey.generate(); pk = sk.public_key(); rows = []; base = Image.open("imgs/Kodim14.png").convert("RGB")
def med(f, n=7):
    t = []
    for _ in range(n): s = time.perf_counter(); o = f(); t.append(time.perf_counter()-s)
    return 1000*np.median(t), o
D = {}
for N in (512, 1024, 2048, 4096):
    a = np.array(base.resize((N, N), Image.BICUBIC)); g, _ = med(lambda: (AESGCM(DEV).encrypt(b"\0"*12, a.tobytes(), None), sk.sign(hashlib.sha256(a.tobytes()).digest())))
    for T in (16, 32, 64):
        ti, r, c = cut(a, T); h = mask(r, c, T, [(N//5, N//4, N//8, N//6), (N//2+7, N//2, N//10, N//8)]); reg = mask(r, c, T, [(N//5, N//4, N//8, N//6)])
        s, (P, k) = med(lambda: seal(ti, r, c, T, DEV, sk)); u, R = med(lambda: release(P, k, h)); v, o = med(lambda: check(R, pk)); w, _ = med(lambda: unlock(P, k, reg)); assert o[1] is None
        D[N, T] = (s, u, v, w); rows.append([f"${N}\\times{N}$" if T == 16 else "", T, f"{s:.1f}", f"{u:.1f}", f"{v:.1f}", f"{w:.2f}", len(R["keys"]), f"{release_bytes(R)/1024:.1f}", f"{g:.1f}" if T == 16 else ""])
    if N < 4096: rows.append("MID")
write_table("t_speed", "Time in ms on one core for colour photos with two hidden regions.", "tab:speed", ["Photo", "Tile", "Seal", "Release", "Check and open", "Unlock keys", "Keys", "Extra (KB)", "AES-GCM + signature"], rows, note="Median of 7 runs, Python with OpenSSL. Last column: the whole photo encrypted as one block and signed; it allows no hiding.")
base.resize((4000, 3000), Image.BICUBIC).save("/tmp/p.jpg", quality=90); J.split("/tmp/p.jpg", 32); t0, (ti, r, c, inf) = med(lambda: J.split("/tmp/p.jpg", 32), 3); t1, (P, k) = med(lambda: seal(ti, r, c, 32, DEV, sk)); h = mask(r, c, 32, [(800, 700, 500, 600)]); t2, R = med(lambda: release(P, k, h)); t3, o = med(lambda: check(R, pk))
x = D[4096, 32]; setnum(SealBig=f"{x[0]:.0f}", RelBig=f"{x[1]:.0f}", CheckBig=f"{x[2]:.0f}", MbsBig=f"{4096*4096*3/x[0]/1000:.0f}", SealSmall=f"{D[512, 32][0]:.1f}", JpgCut=f"{t0:.0f}", JpgSeal=f"{t1:.0f}", JpgRel=f"{t2:.0f}", JpgCheck=f"{t3:.0f}", MbsSmall=f"{512*512*3/D[512, 32][0]/1000:.0f}")
for q in rows: print(q)
print(open("nums/08_speed.json").read())
