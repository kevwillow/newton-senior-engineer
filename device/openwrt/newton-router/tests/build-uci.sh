#!/bin/sh
# Build OpenWrt's uci for test_real_uci.py, into a folder outside the repo:
#   sh device/openwrt/newton-router/tests/build-uci.sh [FOLDER]
# The default folder is ~/.local/opt/uci-74f6277a, where the test looks.
# NEWTON_UCI names another binary. Needs git and gcc.
set -eu
UCI_COMMIT=74f6277aabffc943d026f406df57c22595134c42
LIBUBOX_COMMIT=c21ce7944b896140582be55c58739e8febc50341
out=${1:-$HOME/.local/opt/uci-74f6277a}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fetch() { # fetch NAME COMMIT
	git clone -q "https://github.com/openwrt/$1.git" "$work/$1"
	git -C "$work/$1" checkout -q "$2"
}
fetch uci "$UCI_COMMIT"
fetch libubox "$LIBUBOX_COMMIT"
mkdir -p "$work/inc" "$out"
ln -s "$work/libubox" "$work/inc/libubox"
echo '#define UCI_PREFIX "/usr"' > "$work/inc/uci_config.h"
cd "$work/uci"
gcc -O1 -w -I"$work/inc" -I. cli.c libuci.c file.c util.c delta.c parse.c blob.c \
	"$work/libubox/blob.c" "$work/libubox/blobmsg.c" "$work/libubox/utils.c" -o "$out/uci"
echo "built $out/uci"
