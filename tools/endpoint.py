"""O43: endpoint features as plain counts: processes new to a host, rare in the fleet or new to its
peers, optionally after a logon from a new source. Definitions in docs/ISSUES.md O43.

    python3 -I tools/endpoint.py history                   LANL first-seen table (all cores, once)
    python3 -I tools/endpoint.py synthetic <events.jsonl> <alarms.tsv>
    python3 -I tools/endpoint.py lanl <start_s> <events.jsonl> <alarms.tsv>
    python3 -I tools/endpoint.py annotate synthetic|<start_s> <in.jsonl> <out.jsonl>
    python3 -I tools/endpoint.py check

annotate copies telemetry and gives each process event the peer+logon count as "new_processes",
which the flies then smell in place of the plain process count (detect.rs `History::observe`).

Alarms are written as tools/baselines.py writes them (second, detector, suspects, strength).
"""
import collections, json, multiprocessing, os, pickle, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # our tools/, also under -I
from lanl import human

T = "data/telemetry"
HISTORY = "data/cache/lanl_first_seen.pickle"
DAY, WINDOW_S, LOGON_S, RARE, GATE = 86400, 60, 300, 0.01, 2
CALM_QUANTILE = 0.995  # cluster.rs
CALIB_WD = 7 * DAY + 12 * 3600  # tools/lanl_slices.sh
DETECTORS = [f + l for f in ("new", "rare", "peer") for l in ("", "+logon")]


def _scan(job):
    """First time of each pair in one byte range of a LANL log (sorted by time)."""
    name, lo, hi = job
    first = {}
    with open(f"data/lanl/{name}.txt", "rb") as f:
        if lo:
            f.seek(lo - 1)
            f.readline()
        pos = f.tell()
        for line in f:
            if pos >= hi:
                break
            pos += len(line)
            r = line.decode().rstrip("\n").split(",")
            if name == "proc":
                if r[4] != "Start":
                    continue
                pair = r[2], r[3]
            else:
                if r[7] != "LogOn" or r[3] == r[4] or not human(r[1]):
                    continue
                pair = r[3], r[4]
            if pair not in first:
                first[pair] = int(r[0])
    return first


def build_history():
    out = {}
    with multiprocessing.Pool(max(1, os.cpu_count() - 4)) as pool:
        for name in ("proc", "auth"):
            size, n = os.path.getsize(f"data/lanl/{name}.txt"), 200
            first = {}
            for part in pool.imap(_scan, [(name, size * i // n, size * (i + 1) // n) for i in range(n)]):
                for k, t in part.items():
                    first.setdefault(k, t)  # parts come in time order
            out[name] = first
            print(name, len(first), "pairs", file=sys.stderr)
    with open(HISTORY + ".part", "wb") as f:
        pickle.dump(out, f)
    os.replace(HISTORY + ".part", HISTORY)


def read_all(path):
    with open(path) as f:
        yield from map(json.loads, f)


def read(path):
    return [e for e in map(json.loads, (l for l in open(path) if '"proc"' in l or '"auth"' in l)) if e["kind"] in ("proc", "auth")]


class Known:
    """What was known up to a day before a stretch starting at `start`, and first-seen times after."""

    def __init__(self, procs, logons, start):
        self.procs, self.logons, self.start = procs, logons, start
        old = start - DAY
        servers = {d for (_, d), t in logons.items() if t <= old}
        self.hosts, self.fleet, self.group = {h for (h, _), t in procs.items() if t <= old}, collections.Counter(), set()
        self.servers = servers
        for (h, p), t in procs.items():
            if t <= old:
                self.fleet[p] += 1
                self.group.add((h in servers, p))
        self.few = max(1, RARE * len(self.hosts))

    def new(self, table, pair, t):
        """First seen less than a day before absolute time t (never seen: now)."""
        return t - table.get(pair, t) < DAY


def counts(events, known):
    """Every event with its {detector: count}; empty for all but processes new to their host."""
    recent, logon = collections.defaultdict(collections.deque), {}
    for e in events:
        t = known.start + e["ts"]
        if e["kind"] == "auth":
            if e["src"] != e["dst"] and e["result"] == "ok" and known.new(known.logons, (e["src"], e["dst"]), t):
                logon[e["dst"]] = t
        if e["kind"] != "proc":
            yield e, {}
            continue
        h, p = e["host"], e["process"]
        if not known.new(known.procs, (h, p), t):
            yield e, {}
            continue
        q = recent[h]
        q.append((t, p))
        while q[0][0] < t - WINDOW_S:
            q.popleft()
        now = {x for _, x in q}
        c = {"new": len(now), "rare": sum(known.fleet[x] <= known.few for x in now),
             "peer": sum((h in known.servers, x) not in known.group for x in now)}
        after = t - logon.get(h, -1e18) <= LOGON_S
        yield e, c | ({f + "+logon": n for f, n in c.items()} if after else {})


def scores(events, known):
    """{detector: {second: (count, host)}}: each second's highest count and its host."""
    out = {d: {} for d in DETECTORS}
    for e, c in counts(events, known):
        s = int(e["ts"])
        for d, n in c.items():
            if n > out[d].get(s, (0,))[0]:
                out[d][s] = (n, e["host"])
    return out


def annotate(net, path, out):
    if net == "synthetic":
        known = synthetic_known(benign("train") + benign("calib"))
    else:
        with open(HISTORY, "rb") as f:
            h = pickle.load(f)
        known = Known(h["proc"], h["auth"], int(net))
    with open(out, "w") as f:
        for e, c in counts(read_all(path), known):
            if e["kind"] == "proc":
                e["new_processes"] = c.get("peer+logon", 0)
            f.write(json.dumps(e) + "\n")


def threshold(per_second, seconds):
    v = sorted(c for c, _ in per_second.values())
    v = [0] * (seconds - len(v)) + v
    return v[min(len(v) - 1, int(CALM_QUANTILE * len(v)))]


def alarms(events, known, calib, calib_known, out):
    calm = scores(calib, calib_known)
    seconds = int(calib[-1]["ts"]) + 1
    with open(out, "w") as f:
        for d, per in scores(events, known).items():
            above = max(threshold(calm[d], seconds), GATE - 1)
            print(f"{d:>12}: alarm above {above}", file=sys.stderr)
            for s, (c, h) in sorted(per.items()):
                if c > above:
                    f.write(f"{s}\t{d}\t{h}\tat {c / above:.3f}x its threshold\n")


def benign(name):
    return [e for e in read(f"{T}/cluster_{name}.jsonl") if e["label"].startswith("benign")]


def synthetic_known(evs):
    old = -2 * DAY
    return Known({(e["host"], e["process"]): old for e in evs if e["kind"] == "proc"},
                 {(e["src"], e["dst"]): old for e in evs if e["kind"] == "auth" and e["src"] != e["dst"] and e["result"] == "ok"}, 0)


def synthetic(path, out):
    """Known: the benign events of train and calib. The calibration itself knows only train."""
    train, calib = benign("train"), benign("calib")
    alarms(read(path), synthetic_known(train + calib), calib, synthetic_known(train), out)


def lanl(start, path, out):
    with open(HISTORY, "rb") as f:
        h = pickle.load(f)
    alarms(read(path), Known(h["proc"], h["auth"], int(start)), read(f"{T}/lanl/calib_wd.jsonl"), Known(h["proc"], h["auth"], CALIB_WD), out)


def check():
    old = -2 * DAY
    k = Known({("a", "x"): old, ("b", "y"): old, ("c", "y"): old}, {("w", "a"): old}, 0)
    ev = [dict(ts=1, kind="proc", host="a", process="x"), dict(ts=2, kind="proc", host="a", process="y"),
          dict(ts=3, kind="auth", src="z", dst="a", result="ok"), dict(ts=4, kind="proc", host="a", process="v"),
          dict(ts=70, kind="proc", host="a", process="v")]
    s = scores(ev, k)
    assert s["new"] == {2: (1, "a"), 4: (2, "a"), 70: (1, "a")}, s["new"]  # x is known on a
    assert s["rare"][4] == (1, "a") and s["peer"][4] == (2, "a"), s  # y is on 2 hosts, none a server
    assert 2 not in s["new+logon"] and s["new+logon"][4] == (2, "a"), s
    print("endpoint: ok")


if __name__ == "__main__":
    {"history": build_history, "synthetic": synthetic, "lanl": lanl, "annotate": annotate, "check": check}[sys.argv[1]](*sys.argv[2:])
