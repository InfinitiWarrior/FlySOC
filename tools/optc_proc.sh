#!/bin/sh
# Process starts and logons from the kept raw OpTC files (O44), as raw JSON lines, one output per file.
#
#     tools/optc_proc.sh <raw dir> <out dir> <folder>...     e.g. benign short   (later: evaluation)
#
# Resumable: finished files are skipped, an interrupted one is redone. Stop with Ctrl-C.
RAW=$1 OUT=$2; shift 2
export RAW OUT
mkdir -p "$OUT"
for d in "$@"; do find "$RAW/ecar/$d" -name '*.json.gz' -printf '%P\n' | sed "s#^#$d/#"; done |
xargs -P "${JOBS:-12}" -I{} bash -c '
set -o pipefail
o="$OUT/$(echo "$1" | tr / _).gz"
[ -e "$o" ] && exit 0
zcat "$RAW/ecar/$1" |
  rg -a "^\{\"action\":\"(CREATE|REMOTE|LOGIN|INTERACTIVE)\".{1,400}\"object\":\"(PROCESS|USER_SESSION)\"" |
  gzip -1 > "$o.part" && mv "$o.part" "$o" || echo "FAILED $1"' _ {}
