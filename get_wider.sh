#!/usr/bin/env bash
# Photos with marked faces (WIDER FACE, CC BY-NC-ND 4.0). About 360 MB.
set -e
D=${WIDER:-../data}; U=https://huggingface.co/datasets/CUHK-CSE/wider_face/resolve/main/data
mkdir -p $D/wider $D/split
curl -L -o $D/val.zip $U/WIDER_val.zip; curl -L -o $D/split.zip $U/wider_face_split.zip
unzip -q -o $D/val.zip -d $D/wider; unzip -q -o $D/split.zip -d $D/split
