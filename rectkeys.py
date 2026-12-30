# Key rule of rectangle keys from four hash chains (rebuilt from Section 4.3 of the AuthCropper paper, eprint 2018/1202).
import hashlib
import numpy as np
sha = lambda b: hashlib.sha256(b).digest()
def run(v, m):
    o = [v]
    for _ in range(m-1): o.append(sha(o[-1]))
    return o
class RectKeys:
    def __init__(s, seed, rows, cols):
        s.LX = run(sha(b"LX"+seed), cols); s.LY = run(sha(b"LY"+seed), rows)
        s.RX = run(sha(b"RX"+seed), cols)[::-1]; s.RY = run(sha(b"RY"+seed), rows)[::-1]
    def block(s, y, x): return sha(s.LX[x]+s.LY[y]+s.RX[x]+s.RY[y])
    def key(s, y0, x0, y1, x1):                      # inclusive corners
        return (y0, x0, y1, x1, s.LX[x0], s.LY[y0], s.RX[x1], s.RY[y1])
def open_all(keys):
    """Block keys that follow from one or more rectangle keys."""
    a = min(keys, key=lambda k: k[1]); b = max(keys, key=lambda k: k[3])
    c = min(keys, key=lambda k: k[0]); d = max(keys, key=lambda k: k[2])
    x0, x1, y0, y1 = a[1], b[3], c[0], d[2]
    lx = run(a[4], x1-x0+1); rx = run(b[6], x1-x0+1)[::-1]; ly = run(c[5], y1-y0+1); ry = run(d[7], y1-y0+1)[::-1]
    return {(y, x): sha(lx[x-x0]+ly[y-y0]+rx[x-x0]+ry[y-y0]) for y in range(y0, y1+1) for x in range(x0, x1+1)}
