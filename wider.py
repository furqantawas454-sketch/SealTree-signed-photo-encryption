# Face boxes and photos of the WIDER FACE validation set (downloaded by get_wider.sh, not part of this repository).
import os
D = os.environ.get("WIDER", "../data")
def photos():
    L = open(f"{D}/split/wider_face_split/wider_face_val_bbx_gt.txt").read().split("\n"); i = 0; out = []
    while i < len(L)-1:
        n = int(L[i+1]); b = [tuple(map(int, l.split()))[:8] for l in L[i+2:i+2+max(n, 1)]]
        out.append((f"{D}/wider/WIDER_val/images/{L[i]}", [t[:4] for t in b if t[2] > 0 and t[3] > 0 and t[7] == 0])); i += 2+max(n, 1)
    return out
def grow(b, W, H, f=.15):
    x, y, w, h = b; dx, dy = int(w*f), int(h*f); x0, y0 = max(0, x-dx), max(0, y-dy)
    return x0, y0, min(W, x+w+dx)-x0, min(H, y+h+dy)-y0
