#!/usr/bin/env python3
"""Phase 12 test: replays a JSONL event file at real speed, up to <seconds>.

    python3 -I tools/pace.py <events.jsonl> <seconds> | flysoc live <train.jsonl>
"""
import json, sys, time
# replays a JSONL file at real speed, up to argv[2] seconds
start, end = time.time(), float(sys.argv[2])
for line in open(sys.argv[1]):
    ts = json.loads(line)["ts"]
    if ts >= end: break
    time.sleep(max(0.0, start + ts - time.time()))
    print(line, end="", flush=True)
