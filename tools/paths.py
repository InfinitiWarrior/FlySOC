#!/usr/bin/env python3
"""Phase 6: summarise `flysoc path` output.

    python3 -I tools/paths.py data/runs/p6/final_3*.jsonl
"""
import json, sys, collections
# per fly: episodes, mean count share, mean Kenyon cells for half the drive,
# and the component kinds (value stripped) with the largest mean share, attack vs other episodes
eps = collections.defaultdict(list)
for f in sys.argv[1:]:
    for l in open(f):
        e = json.loads(l)
        if e["second"] < 60: continue  # warm-up
        eps[(e["fly"], e["attack"])].append(e)
for (fly, attack), es in sorted(eps.items()):
    kinds = collections.Counter()
    for e in es:
        for k, v in e["kinds"].items():  # share by component kind, over all components
            kinds[k] += v / len(es)
    cs = sum(e["count_share"] for e in es) / len(es)
    half = sorted(e["kenyon_cells_for_half"] for e in es)[len(es) // 2]
    top = ", ".join(f"{k} {v:.0%}" for k, v in kinds.most_common(4))
    print(f"{fly:>10} {'attack' if attack else 'other':>6} {len(es):>3} episodes  counts {cs:.0%}  median KCs for half {half:>4}  top: {top}")
