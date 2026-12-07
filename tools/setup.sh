#!/bin/sh
# One-time setup (Phase 7): download the connectome at pinned commits, convert it, generate the
# synthetic telemetry, and check every file against tools/data.sha256, the bytes behind the
# published results. Rebuilds are deterministic (ISSUES D5), so a mismatch means a changed input.
#   sh tools/setup.sh          ~130 MB download, about a minute
set -e
cd "$(dirname "$0")/.."
mkdir -p data/raw
get() { [ -f "data/raw/$1" ] || curl -fL --retry 3 -o "data/raw/$1" "$2"; }
SHIU=https://github.com/philshiu/Drosophila_brain_model/raw
get Connectivity_783.parquet $SHIU/61555bc764aebab90e37a56fa1f312269fa4dde1/Connectivity_783.parquet
get Completeness_783.csv $SHIU/fc682c49ce381a1cfe4d7f861e7b3e3ae56621b2/Completeness_783.csv
get annotations.tsv https://github.com/flyconnectome/flywire_annotations/raw/a83b2776d60d5764cef36b927f5f9679c16c47a2/supplemental_files/Supplemental_file1_neuron_annotations.tsv
grep ' data/raw/' tools/data.sha256 | sha256sum -c --quiet
uv run tools/convert.py
python3 -I tools/gen_traffic.py > /dev/null
python3 -I tools/gen_intrusion.py > /dev/null
grep -E ' data/(fly|telemetry/[^/]*$)' tools/data.sha256 | sha256sum -c --quiet
echo "setup ok: data/fly.bin and data/telemetry/ match tools/data.sha256"
# LANL (optional, ~95 GB unpacked): download from csr.lanl.gov/data/cyber1 into data/lanl/, then
#   grep ' data/lanl/' tools/data.sha256 | sha256sum -c && gunzip -k data/lanl/*.gz && sh tools/lanl_slices.sh
#   grep ' data/telemetry/lanl/' tools/data.sha256 | sha256sum -c
