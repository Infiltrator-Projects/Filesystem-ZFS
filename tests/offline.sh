#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
bin=$(realpath "$1")
driver=$(realpath "$2")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
cd "$work"
python3 - <<'PY'
with open("expected", "wb") as f:
    for b in range(4033):
        page = bytearray((j ^ b ^ 0xa5) & 255 for j in range(4096))
        if b == 0:
            page[4093:] = b"ABC"
        if b == 1:
            page[:3] = b"DEF"
        f.write(page[:min(4096,16515075-b*4096)])
PY
test "$(stat -c %s expected)" = 16515075
for s in 512 4096; do
    mkdir "$s"
    "$bin" "$driver" "$work/$s/pool.img" "$s"
    if command -v zdb >/dev/null; then
        zdb -e -p "$work/$s" -bccc TEST
        zdb -e -p "$work/$s" -r TEST /long-filename-across-slots.bin "$work/got$s"
        cmp expected "$work/got$s"
    fi
done
