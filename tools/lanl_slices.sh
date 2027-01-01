#!/bin/sh
# Every LANL slice in data/telemetry/lanl/ (Phase 7): the windows were recovered from the session
# logs that made them and checked byte for byte against tools/data.sha256 (ISSUES D5).
#   sh tools/lanl_slices.sh [out_dir]     needs data/lanl/*.txt unpacked; ~15 min, 9 GB
set -e
L=${1:-data/telemetry/lanl}
mkdir -p "$L"
s() { echo $(($1 * 86400 + $2 * 3600)); }
one() { python3 -I tools/lanl.py "$@" > /dev/null; }
one $(s 5 7) 4 "$L/train.jsonl" &
one --attacker $(s 5 7) 4 "$L/train_att.jsonl" &
one $(s 3 8) 4 "$L/calib.jsonl" &
one 149400:2.25,225900:1.5,457200:4,482400:2.25 "$L/train_sup.jsonl" &   # red-team windows before day 6 (O45)
one $(s 7 12) 4 "$L/calib_wd.jsonl" &
one "$(s 6 7):4,$(s 7 12):4,$(s 9 19):4,$(s 16 6):4" "$L/calib_multi.jsonl" &
wait
RT=149400:2.25,225900:1.5,457200:4,482400:2.25,829800:1,1350900:3.75,2295000:3.5,2548800:1.5
echo $RT > "$L/train_rt.windows"
one $RT "$L/train_rt.jsonl" &
one --attacker $RT "$L/train_rt_att.jsonl" &
i=1; for x in 8:9 8:19 15:15 20:5 21:7 22:5; do one $(s ${x%:*} ${x#*:}) 4 "$L/eval_$i.jsonl" & i=$((i + 1)); done
wait
i=1; for x in 12:8 13:11 14:6 26:13 27:8 28:10 29:11; do one $(s ${x%:*} ${x#*:}) 4 "$L/final_$i.jsonl" & i=$((i + 1)); done
wait
