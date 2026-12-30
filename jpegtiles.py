# JPEG mode: cut the quantised DCT coefficients of a JPEG file into independent tiles, without any loss.
import numpy as np, jpeglib
from numba import njit
ZZ = np.array([0,1,8,16,9,2,3,10,17,24,32,25,18,11,4,5,12,19,26,33,40,48,41,34,27,20,13,6,7,14,21,28,35,42,49,56,57,50,43,36,29,22,15,23,30,37,44,51,58,59,52,45,38,31,39,46,53,60,61,54,47,55,62,63])
# standard Huffman tables of the JPEG standard (Annex K); fixed tables tell nothing about the photo
_B = [[0,1,5,1,1,1,1,1,1,0,0,0,0,0,0,0],[0,3,1,1,1,1,1,1,1,1,1,0,0,0,0,0],[0,2,1,3,3,2,4,3,5,5,4,4,0,0,1,0x7d],[0,2,1,2,4,4,3,4,7,5,4,4,0,1,2,0x77]]
_V = [list(range(12)), list(range(12)),
 bytes.fromhex("01020300041105122131410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9fa"),
 bytes.fromhex("0001020311040521310612415107617113223281081442 91a1b1c109233352f0156272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a636465666768696a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9fa".replace(" ", ""))]
CODE = np.zeros((4, 256), np.int64); LEN = np.zeros((4, 256), np.int64); LOOK = np.zeros((4, 65536), np.int64)
for t in range(4):
    c = i = 0
    for l in range(16):
        for _ in range(_B[t][l]):
            s = _V[t][i]; CODE[t, s] = c; LEN[t, s] = l+1; LOOK[t, c << (15-l):(c+1) << (15-l)] = (l+1)*256+s; c += 1; i += 1
        c <<= 1

@njit(cache=True)
def _enc(blocks, comp, CODE, LEN, out):
    pos = 0; pred = np.zeros(3, np.int64)
    for b in range(len(blocks)):
        c = comp[b]; t = 1 if c else 0; run = 0
        for i in range(64):
            v = blocks[b, i]
            if i == 0: v, pred[c] = v-pred[c], v
            elif v == 0: run += 1; continue
            while i and run > 15:
                for j in range(LEN[t+2, 0xF0]-1, -1, -1): out[pos] = (CODE[t+2, 0xF0] >> j) & 1; pos += 1
                run -= 16
            a = abs(v); s = 0
            while a: a >>= 1; s += 1
            sym = s if i == 0 else run*16+s; tt = t if i == 0 else t+2
            for j in range(LEN[tt, sym]-1, -1, -1): out[pos] = (CODE[tt, sym] >> j) & 1; pos += 1
            m = v if v > 0 else v+(1 << s)-1
            for j in range(s-1, -1, -1): out[pos] = (m >> j) & 1; pos += 1
            run = 0
        if run:
            for j in range(LEN[t+2, 0]-1, -1, -1): out[pos] = (CODE[t+2, 0] >> j) & 1; pos += 1
    return pos

@njit(cache=True)
def _dec(bits, comp, LOOK):
    out = np.zeros((len(comp), 64), np.int64); pos = 0; pred = np.zeros(3, np.int64)
    for b in range(len(comp)):
        c = comp[b]; t = 1 if c else 0; i = 0
        while i < 64:
            w = 0
            for j in range(16): w = (w << 1) | bits[pos+j]
            e = LOOK[t if i == 0 else t+2, w]; pos += e//256; sym = e % 256
            if i:
                if sym == 0: break
                i += sym >> 4
                if sym == 0xF0: i += 1; continue
            s = sym & 15; m = 0
            for j in range(s): m = (m << 1) | bits[pos+j]
            pos += s
            if s and m < (1 << (s-1)): m -= (1 << s)-1
            if i == 0: pred[c] += m; m = pred[c]
            out[b, i] = m; i += 1
    return out

LADDER = [int(round(32*2**(i/2))) for i in range(24)]     # public list of allowed tile sizes in bytes

def split(path, T, pad="ladder"):
    """Returns tiles (bytes), rows, cols, info. T must be a multiple of the MCU size (8 or 16)."""
    j = jpeglib.read_dct(path); comps = [j.Y]+([j.Cb, j.Cr] if j.Cb is not None else [])
    sf = np.array(j.samp_factor)[:len(comps)]; mv, mh = int(sf[:, 0].max()), int(sf[:, 1].max())
    H, W = j.height, j.width; r, c = -(-H//T), -(-W//T); tiles, raw = {}, {}
    zz = [a.reshape(a.shape[0], a.shape[1], 64).astype(np.int64) for a in comps]; zz = [a[:, :, ZZ] for a in zz]
    bh = [(T//8*int(v)//mv, T//8*int(h)//mh) for v, h in sf]
    buf = np.zeros(4*T*T*3*16+4096, np.uint8)
    for y in range(r):
        for x in range(c):
            bl, co = [], []
            for i, a in enumerate(zz):
                p = a[y*bh[i][0]:(y+1)*bh[i][0], x*bh[i][1]:(x+1)*bh[i][1]].reshape(-1, 64); bl.append(p); co += [i]*len(p)
            n = _enc(np.concatenate(bl), np.array(co, np.int64), CODE, LEN, buf); raw[y, x] = n.to_bytes(4, "big")+np.packbits(buf[:n]).tobytes()
    big = max(map(len, raw.values()))
    for p, b in raw.items():
        L = {"none": len(b), "ladder": min(l for l in LADDER if l >= len(b)), "equal": big}[pad]
        tiles[p] = b+bytes(L-len(b))
    return tiles, r, c, dict(sf=sf, zz=[a.shape for a in zz], bh=bh, raw={p: len(b) for p, b in raw.items()}, src=j, coef=zz)


def join(tiles, info):
    """Coefficients in zigzag order; tiles that are not given stay zero (grey)."""
    out = [np.zeros(s, np.int64) for s in info["zz"]]
    for (y, x), b in tiles.items():
        n = int.from_bytes(b[:4], "big"); bits = np.concatenate([np.unpackbits(np.frombuffer(b[4:], np.uint8))[:n], np.zeros(32, np.uint8)])
        v = [out[i][y*h:(y+1)*h, x*w:(x+1)*w] for i, (h, w) in enumerate(info["bh"])]
        comp = np.concatenate([np.full(a.shape[0]*a.shape[1], i, np.int64) for i, a in enumerate(v)])
        d = _dec(bits.astype(np.int64), comp, LOOK); k = 0
        for a in v: m = a.shape[0]*a.shape[1]; a[:] = d[k:k+m].reshape(a.shape); k += m
    return out
