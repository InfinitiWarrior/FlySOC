"""O44: the endpoint count (O43) on DARPA OpTC, from tools/optc_proc.sh's files. Rules in docs/ISSUES.md O44.

    python3 -I tools/optc_endpoint.py run <proc dir> <from day> <to day> [redteam.csv]
    python3 -I tools/optc_endpoint.py check

Days are of September 2019 at -04:00, <to day> included: 20 22 is the benign gate, 23 25 the test.
Without a labels file every case counts as false. Calm is always 20-22 Sep.
"""
import bisect, collections, csv, datetime, glob, gzip, json, multiprocessing, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # our tools/, also under -I
from endpoint import DAY, GATE, Known, scores, threshold
from fatigue import CASE_S, cases, poisson_ci

SEP1 = datetime.datetime.fromisoformat("2019-09-01T00:00:00-04:00").timestamp()
ROWS = ("peer", "peer+logon", "new")  # the first is the one that counts
SYSTEM = ("NT AUTHORITY", "NT SERVICE", "WINDOW MANAGER", "FONT DRIVER HOST")


def day(d):
    return (int(d) - 1) * DAY


def parse(line):
    """(second since 1 Sep, kind, host, process or account) of one eCAR line, or None."""
    e = json.loads(line)
    p, t = e["properties"], datetime.datetime.fromisoformat(e["timestamp"]).timestamp() - SEP1
    if e["object"] == "PROCESS" and e["action"] == "CREATE":
        name = p.get("image_path", "").rsplit("\\", 1)[-1].lower()
        return (t, "proc", e["hostname"], name) if name else None
    user = p.get("user", "")
    if e["object"] == "USER_SESSION" and e["action"] == "REMOTE" and user and not user.endswith("$") and not user.upper().startswith(SYSTEM):
        return t, "auth", e["hostname"], user.upper()


def load(path):
    """First time of each (kind, host, name) in a file, and the events that could still be new."""
    first, ev, bad = {}, [], 0
    with gzip.open(path, "rt", errors="replace") as f:
        for line in f:
            try:
                r = parse(line)
            except (ValueError, KeyError):
                bad += 1
                continue
            if r:
                k = r[1:]
                first[k] = min(first.get(k, r[0]), r[0])
                ev.append(r)
    return first, [r for r in ev if r[0] - first[r[1:]] < DAY], bad, sum(1 for r in ev if r[1] == "auth")


def alarms(ev, procs, logons, lo, hi):
    """{detector: {second: (count, host)}} over [lo, hi), knowing what was seen a day before lo."""
    part = [dict(ts=t - lo, kind=k, host=h, process=n) if k == "proc" else dict(ts=t - lo, kind=k, src=n, dst=h, result="ok")
            for t, k, h, n in ev if lo <= t < hi]
    return scores(part, Known(procs, logons, lo))


def red_flows(labels, flows="data/optc/flows", addresses="data/optc/optc_known_addresses.json"):
    """{host: sorted times} of the labelled red-team flows, both ends."""
    ids = {r["id"] for r in csv.DictReader(open(labels))}
    host, hits = json.load(open(addresses)), []
    for path in glob.glob(f"{flows}/evaluation__*.tsv.gz"):
        with gzip.open(path, "rt") as f:
            for line in f:
                ts, i, name, sip, dip, *_, way = line.rstrip("\n").split("\t")
                host[sip if way == "outbound" else dip] = name
                if i in ids:
                    hits.append((datetime.datetime.fromisoformat(ts).timestamp() - SEP1, sip, dip))
    out = collections.defaultdict(list)
    for t, *ends in sorted(hits):
        for a in ends:
            out[host.get(a, a)].append(t)
    return out


def near(times, a, b):
    """Is one of the sorted times within CASE_S of the stretch a..b?"""
    i = bisect.bisect_left(times, a - CASE_S)
    return i < len(times) and times[i] <= b + CASE_S


def judge(alerts, red):
    """(false cases, {(host, day)} caught, all cases) of [(second, host)]."""
    false, caught, cs = [], set(), cases([(t, h, {h}) for t, h in alerts])
    for al, _ in cs:
        h, ts = al[0][1], [t for t, _ in al]
        if near(red.get(h, []), min(ts), max(ts)):
            caught |= {(h, int(t // DAY) + 1) for t in red[h] if min(ts) - CASE_S <= t <= max(ts) + CASE_S}
        else:
            false.append((h, min(ts), len(al)))
    return false, caught, cs


def run(folder, a, b, labels=None):
    first, ev, bad, logons_n = {}, [], 0, 0
    with multiprocessing.Pool(min(8, os.cpu_count())) as pool:
        for f, e, x, n in pool.imap_unordered(load, sorted(glob.glob(f"{folder}/*.gz"), key=os.path.getsize, reverse=True)):
            for k, t in f.items():
                first[k] = min(first.get(k, t), t)
            ev += e
            bad, logons_n = bad + x, logons_n + n
    ev = sorted(r for r in ev if r[0] - first[r[1:]] < DAY)
    procs = {(h, n): t for (k, h, n), t in first.items() if k == "proc"}
    logons = {(n, h): t for (k, h, n), t in first.items() if k == "auth"}
    print(f"{len(procs)} (host, process) and {len(logons)} (account, host) pairs, {logons_n} remote account logons, {bad} unreadable lines", file=sys.stderr)
    calm, lo, hi = alarms(ev, procs, logons, day(20), day(23)), day(a), day(int(b) + 1)
    per = alarms(ev, procs, logons, lo, hi)
    red = red_flows(labels) if labels else {}
    truth = {(h, int(t // DAY) + 1) for h, ts in red.items() for t in ts if lo <= t < hi}
    shifts = (hi - lo) / (8 * 3600)
    print("| detector | alarm above | cases | false | false per shift (95%) | caught (host, day) |\n|---|---|---|---|---|---|")
    for d in ROWS:
        above = max(threshold(calm[d], 3 * DAY), GATE - 1)
        al = [(lo + s, h) for s, (c, h) in sorted(per[d].items()) if c > above]
        false, caught, cs = judge(al, red)
        l, u = poisson_ci(len(false))
        print(f"| {d} | {above} | {len(cs)} | {len(false)} | {len(false) / shifts:.2f} ({l / shifts:.2f}-{u / shifts:.2f}) | {len(caught & truth)}/{len(truth)} |")
        if d == ROWS[0]:
            detail = [f"false: {h} at {t / DAY + 1:.3f} Sep, {n} alarms" for h, t, n in false] + [f"caught: {h} on {x} Sep" for h, x in sorted(caught)]
    print("\n" + "\n".join(detail[:200]))


def check():
    base = dict(hostname="h", timestamp="2019-09-23T00:00:00.5-04:00")
    line = lambda **k: json.dumps(base | k)
    assert parse(line(object="PROCESS", action="CREATE", properties=dict(image_path="\\Device\\X\\Cmd.EXE"))) == (day(23) + .5, "proc", "h", "cmd.exe")
    logon = lambda u: parse(line(object="USER_SESSION", action="REMOTE", properties=dict(user=u)))
    assert logon("D\\bob")[3] == "D\\BOB" and not logon("D\\PC$") and not logon("NT AUTHORITY\\ANONYMOUS LOGON")
    # history on 17 Sep; on the 23rd bob logs on to h for the first time, then two processes new to h's peers
    old, t = day(17), day(23) + 1000
    ev = [(t, "auth", "h", "BOB"), (t + 5, "proc", "h", "x"), (t + 6, "proc", "h", "y"), (t + 7, "proc", "h", "known"), (t + 8, "proc", "g", "x"), (t + 9, "proc", "g", "z")]
    s = alarms(ev, {("h", "known"): old, ("h", "x"): t + 5, ("h", "y"): t + 6, ("g", "x"): t + 8, ("g", "z"): t + 9}, {("BOB", "h"): t}, day(23), day(24))
    assert s["peer+logon"] == {1005: (1, "h"), 1006: (2, "h")}, s["peer+logon"]  # g had no logon, "known" is not new
    false, caught, cs = judge([(t, "h"), (t + 500, "h"), (t + 5000, "h"), (t, "g")], {"h": [t + 1000]})
    assert len(cs) == 3 and caught == {("h", 23)} and sorted(f[0] for f in false) == ["g", "h"], (false, caught)
    print("optc_endpoint: ok")


if __name__ == "__main__":
    {"run": run, "check": check}[sys.argv[1]](*sys.argv[2:])
