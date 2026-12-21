"""Alert fatigue (ISSUES O40): false cases per 8-hour shift and recall, for any detector's alerts.

Definitions, the same for every row:
  alert       one alarmed second about an entity, naming some entities (`named`)
  case        alerts linked as the coordinator links them (cluster.rs `case`): an alert joins the
              first open case (last alert at most CASE_S ago) that holds anything it names, else
              opens a new one
  true case   holds an alert about an intrusion: its entity takes part in the intrusion, between
              the intrusion's first event and TAIL_S after its last (attribution.py)
  false case  any other case: look-alikes, scanners and nothing at all alike
  recall      intrusions with at least one alert about them
  entry       alerts about one entity less than GAP_S apart (attribution.py's queue entry); false
              like a case. On a 5-server network cases merge through the servers, so entries too
  shift       8 hours of telemetry: from the data file's first to last event

Alerts come from `flysoc cluster` JSON (tiers by "kind") or from a TSV of alarmed seconds
(FLYSOC_FLY_LOG, tools/baselines.py: second, detector, suspects, "... at <k>x its threshold ...");
`k` keeps only TSV alarms at least that far over threshold, a stricter threshold after the fact.

    python3 -I tools/fatigue.py check
"""
import functools, json, math, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # our tools/, also under -I
from attribution import episodes, GAP_S, TAIL_S

CASE_S = 600  # cluster.rs CASE_S
SHIFT_H = 8.0
STRENGTH = re.compile(r"at ([0-9.]+)x its threshold")


def json_alerts(path, kinds):
    for line in open(path):
        x = json.loads(line)
        if x["kind"] in kinds:
            yield x["ts_start"], x["entity"], x["named"]


@functools.lru_cache(maxsize=None)
def _tsv(path):
    out = []
    for line in open(path):
        s, det, sus, *why = line.rstrip("\n").split("\t")
        m = STRENGTH.search(why[0]) if why else None
        if sus:
            out.append((det, float(m[1]) if m else None, int(s), tuple(sus.split(","))))
    return out


def tsv_alerts(path, detector, k=1.0):
    for det, x, s, sus in _tsv(path):
        if det == detector and (x is None or x >= k):
            yield s, sus[0], sus


def cases(alerts):
    """[(alerts of the case, its entities)] in the coordinator's way."""
    out = []  # [alerts, entities, last]
    for s, ent, named in sorted(alerts, key=lambda a: a[0]):
        c = next((c for c in out if s - c[2] <= CASE_S and any(n in c[1] for n in named)), None)
        if c is None:
            c = [[], set(), s]
            out.append(c)
        c[0].append((s, ent))
        c[1] |= set(named)
        c[2] = s
    return [(a, e) for a, e, _ in out]


@functools.lru_cache(maxsize=None)
def span(path):
    a = b = None
    for line in open(path):
        t = json.loads(line)["ts"]
        a, b = (t, t) if a is None else (min(a, t), max(b, t))
    return a, b


def hours(path):
    a, b = span(path)
    return (b - a) / 3600


@functools.lru_cache(maxsize=None)
def intrusions(data):
    return {k: v for k, v in episodes(data).items() if k.startswith("intrusion")}


def score(pairs):
    """pairs: [(data file, alerts)]. Returns dict(hours, cases, false, caught, intrusions)."""
    r = dict(hours=0.0, cases=0, false=0, entries=0, false_entries=0, caught=[], intrusions=0)
    for data, alerts in pairs:
        ep = intrusions(data)
        r["hours"] += hours(data)
        r["intrusions"] += len(ep)
        caught, alerts, last = set(), list(alerts), {}
        for s, e, _ in sorted(alerts, key=lambda a: a[0]):
            if s - last.get(e, -1e18) >= GAP_S:
                r["entries"] += 1
                r["false_entries"] += not any(a <= s <= b + TAIL_S and e in ents for a, b, ents in ep.values())
            last[e] = s
        for als, _ in cases(alerts):
            about = {lab for s, e in als for lab, (a, b, ents) in ep.items() if a <= s <= b + TAIL_S and e in ents}
            caught |= about
            r["cases"] += 1
            r["false"] += not about
        r["caught"] += [f"{data.rsplit('/', 1)[-1]}:{lab}" for lab in sorted(caught)]
    return r


def poisson_ci(n, z=0.95):
    """Exact (Garwood) two-sided interval for a Poisson mean, given n events."""
    def cdf(k, mu):
        return sum(math.exp(-mu + i * math.log(mu) - math.lgamma(i + 1)) for i in range(k + 1)) if mu > 0 else 1.0
    def solve(f):  # f decreasing in mu: find f(mu) = 0
        lo, hi = 0.0, n + 20 + 10 * math.sqrt(n + 1)
        for _ in range(100):
            mid = (lo + hi) / 2
            lo, hi = (mid, hi) if f(mid) > 0 else (lo, mid)
        return lo
    a = (1 - z) / 2
    low = 0.0 if n == 0 else solve(lambda mu: a - (1 - cdf(n - 1, mu)))
    high = solve(lambda mu: cdf(n, mu) - a)
    return low, high


def row(r):
    sh = r["hours"] / SHIFT_H
    lo, hi = poisson_ci(r["false"])
    rate = f"{r['false'] / sh:.1f} ({lo / sh:.1f}-{hi / sh:.1f})"
    return dict(shifts=f"{sh:.2f}", false=r["false"], cases=r["cases"], rate=rate, entries=f"{r['false_entries'] / sh:.1f}",
                recall=f"{len(r['caught'])}/{r['intrusions']}")


def check():
    # cases link through anything named, only while open
    c = cases([(0, "a", ["a", "x"]), (10, "b", ["b", "x"]), (700, "b", ["b"]), (2000, "c", ["c"])])
    assert [len(x[0]) for x in c] == [2, 1, 1], c
    # Garwood: n=0 -> (0, 3.689); n=5 -> (1.623, 11.668)
    assert abs(poisson_ci(0)[1] - 3.689) < 0.01 and abs(poisson_ci(5)[0] - 1.623) < 0.01 and abs(poisson_ci(5)[1] - 11.668) < 0.01, (poisson_ci(0), poisson_ci(5))
    print("fatigue: ok")


if __name__ == "__main__":
    check()
