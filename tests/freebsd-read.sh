#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# The FreeBSD guest receives only expendable disk images. The host keeps
# the package, trusted reader and reference bytes outside the guest tree.
set -euo pipefail
out=$RUNNER_TEMP/zfs-check
module=$RUNNER_TEMP/exchange-pkg/System/Libraries/Filesystems/ZFS.so
case "$1" in
prepare)
    mkdir -p "$out/zfs" "$out/ref"
    cp "$module" "$out/zfs/"
    sha256sum "$module"
    common=$PWD/exchange-headers/include
    (
        cd exchange-boot
        cc -std=c11 -O2 -Wall -Wextra -Werror -I"$common" tests/released_media.c -o "$out/create" -ldl
        cc -std=c11 -O2 -Wall -Wextra -Werror -I"$common" -fno-tree-loop-distribute-patterns \
            tests/common_v2_media_test.c src/core/common_v2_{elf,module,memory}.c -o "$out/check"
        bash tests/native/prepare.sh "$out" zfs
    )
    mv "$out/media" media
    truncate -s 512M media/native.img
    cp media/*.bin "$out/ref/"
    truncate -s 196608 "$out/ref/sparse.bin"
    cat "$out/ref/driver.bin" >> "$out/ref/sparse.bin"
    ;;
verify)
    cd media
    cmp "$out/ref/sparse.bin" sparse-ref.bin
    sha256sum provider.img native.img > "$out/sums"
    long=EXCHANGE/the-original-operating-system-wrote-this-long-filename-to-a-native-zap.bin
    failed=0
    for pool in provider native; do
        for sector in 512 4096; do
            for pair in PROOF.BIN:replacement KEEP.BIN:keep "$long:created" EXCHANGE/sparse.bin:sparse; do
                echo "FreeBSD pool=$pool sector=$sector file=${pair%:*}"
                if ! "$out/check" "$module" zfs "$pool.img" "$out/ref/${pair#*:}.bin" "/${pair%:*}" "$sector"; then
                    failed=1
                    break
                fi
            done
        done
    done
    sha256sum -c "$out/sums"
    test "$failed" = 0
    echo "ZFS exported FreeBSD pools, native and provider, nested, long and sparse reads PASS"
    ;;
*) exit 2 ;;
esac
