#!/bin/sh
set -eu
PATH=/usr/local/bin:/usr/bin:/bin
export PATH
umask 022

project=${SURGE_SYNC_DIR:-$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)}
dist=${SURGE_SYNC_DIST:-"$project/dist"}
cd -- "$project"
python3 sync_modules.py --dist "$dist"
python3 sync_modules.py --dist "$dist" --verify
