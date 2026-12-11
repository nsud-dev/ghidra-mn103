#!/bin/sh
# Build an installable Ghidra extension ZIP of the MN103 module for one Ghidra version.
# usage: make_extension.sh GHIDRA_INSTALL_DIR OUTDIR
# Writes OUTDIR/ghidra_<version>_PUBLIC_<yyyymmdd>_MN103.zip, with mn103.sla compiled by that Ghidra's own sleigh
# compiler, so the ZIP installs without a rebuild (File > Install Extensions in Ghidra, then restart).
# Ghidra only installs an extension without a warning when its version matches, so build one ZIP per Ghidra version.
set -e
G=$1
OUT=$2
[ -x "$G/support/sleigh" ] || { echo "not a Ghidra install: $G" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
VER=$(sed -n 's/^application.version=//p' "$G/Ghidra/application.properties")
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cp -r "$HERE/MN103" "$TMP/MN103"
rm -f "$TMP/MN103/data/languages/mn103.sla"
"$G/support/sleigh" "$TMP/MN103/data/languages/mn103.slaspec" "$TMP/MN103/data/languages/mn103.sla" >"$TMP/sleigh.log" 2>&1 \
  || { cat "$TMP/sleigh.log" >&2; exit 1; }
cat >"$TMP/MN103/extension.properties" <<PROPS
name=MN103
description=Panasonic MN103 / MN10300 / AM33 / AM33-2 processor module with decompiler support, built for camera firmware
author=ghidra-mn103 contributors
createdOn=$(date -u +%Y-%m-%d)
version=$VER
PROPS
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
NAME="ghidra_${VER}_PUBLIC_$(date -u +%Y%m%d)_MN103.zip"
rm -f "$OUT/$NAME"
(cd "$TMP" && zip -qr "$OUT/$NAME" MN103)
echo "$OUT/$NAME"
