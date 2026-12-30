#!/usr/bin/env bash
# Scripts 02 and 07 need the photos of WIDER FACE: run get_wider.sh first.
set -e
cd "$(dirname "$0")"
for s in 0*.py; do echo "== $s"; python "$s"; done
