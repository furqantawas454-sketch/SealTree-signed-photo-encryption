# SealTree: signed photos with regions that can be hidden, unlocked or erased

Code for the paper "Hide a Face, Keep the Signature: Quadtree-Based Region Encryption for Authentic Photos" by Furqan Ahmad.

## Install and run

    pip install -r requirements.txt
    python 00_quick_check.py
    bash get_wider.sh                    # photos with marked faces, about 360 MB, for scripts 02 and 07
    bash run_all.sh                      # all figures and tables

## Core files

| File | Content |
|---|---|
| lockphoto.py | the scheme: seal, release, erase, unlock, check, and sending keys to one person |
| rectkeys.py | rectangle keys from four hash chains (key rule of AuthCropper), and how several keys are combined |
| jpegtiles.py | JPEG mode: independent tiles of the frequency values, without loss |
| wider.py, scenes.py | face boxes of WIDER FACE, regions of the example photos |
| common.py | plot style, photos, measures, table writer |

## Scripts, figures and tables

| Script | What it does | In the paper |
|---|---|---|
| 00_quick_check.py | all operations on 60 random photos | -- |
| 01_key_counts.py | number of keys: formula, bound, average, other trees | Fig. 6, Table 3 |
| 02_two_key_attack.py | combining rectangle keys on photos with faces | Fig. 3, Table 2 |
| 03_plain_hash.py | guessing hidden digits from plain hashes | Table 7 |
| 04_images.py | example photos, attack in pictures, histograms, pixel pairs | Figs. 2, 5, 8, 9 |
| 05_statistics.py | entropy, chi-square, correlation, NPCR, UACI, key sensitivity, special images | Tables 11, 13, 15, 17, 19 |
| 06_forgery.py | 16 ways to cheat, and honest releases | Table 6 |
| 07_real_photos.py | hiding all faces, tile sizes, JPEG mode | Fig. 7, Tables 4, 5 |
| 08_speed.py | time of every step on one core, run alone | Table 8 |

Figures 1 and 4 are drawn in LaTeX. Tables 9, 10, 12, 14, 16 and 18 compare with values from the cited papers.

This is research code. It has not been audited for use in products.

## Photos

`imgs/` holds photos from the USC-SIPI and Kodak sets and the Astronaut photo of NASA from scikit-image. Their original terms of use apply. WIDER FACE (CC BY-NC-ND 4.0) is not part of this repository.
