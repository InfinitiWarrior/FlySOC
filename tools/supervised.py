# /// script
# dependencies = ["numpy", "scikit-learn"]
# ///
"""O45: logistic regression and gradient boosting on what the plain baselines see. Rules in docs/ISSUES.md O45.

    uv run tools/supervised.py <train.jsonl> <calib.jsonl> <out dir> <events.jsonl>...
    uv run tools/supervised.py check

One row per (source, minute): tools/baselines.py's 9 activity counts and the highest of each of its
5 sliding counts; positive if the source starts a labelled intrusion event in that minute. Default
settings, balanced classes. Threshold: the 99.5% calm quantile of the calibration file's per-minute
maximum. min_samples_leaf is 5 because attack minutes are few (ISSUES O45). Every source above it alarms for the whole minute, written as baselines.py writes alarms,
with the odds over the threshold's odds as strength. LANL slices must start after the training and
calibration files end (START_S), so nothing leaks backwards.
"""
import multiprocessing, os, sys
from collections import defaultdict
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from baselines import COUNTS, Distinct, minute_rows, read, threshold

H = 3600
at = lambda d, h: d * 86400 + h * H
START_S = {"train_sup": 149400, "calib_wd": at(7, 12)}  # tools/lanl_slices.sh, ISSUES O45
END_S = {"train_sup": 482400 + 2.25 * H, "calib_wd": at(7, 16)}
START_S |= {f"eval_{i + 1}": at(*x) for i, x in enumerate([(8, 9), (8, 19), (15, 15), (20, 5), (21, 7), (22, 5)])}
START_S |= {f"final_{i + 1}": at(*x) for i, x in enumerate([(12, 8), (13, 11), (14, 6), (26, 13), (27, 8), (28, 10), (29, 11)])}


def table(path):
    """(keys [(minute, source)], features, labels) of a telemetry file."""
    state = {n: Distinct(c[3]) for n, c in COUNTS.items()}
    top, red = defaultdict(lambda: [0.0] * len(COUNTS)), set()
    for e in read(path):
        k = int(e["ts"]) // 60, e.get("src") or e.get("host")
        if e["label"].startswith("intrusion"):
            red.add(k)
        for j, (n, (kind, key, val, _, fails)) in enumerate(COUNTS.items()):
            if e["kind"] == kind:
                v = e.get(val)
                if fails and e.get("result") != "fail":
                    v = None
                top[k][j] = max(top[k][j], state[n].add(e[key], e["ts"], None if v is None else str(v)))
    rows = minute_rows(path)
    keys = sorted(rows)
    return keys, np.log1p(np.array([rows[k] + top[k] for k in keys])), np.array([k in red for k in keys])


def models():
    return {"logistic regression": make_pipeline(StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=2000)),
            "gradient boosting": HistGradientBoostingClassifier(class_weight="balanced", min_samples_leaf=5, random_state=0)}


def log_odds(model, x):
    return model.decision_function(x)


def main(train, calib, out, *events):
    name = lambda p: os.path.basename(p).removesuffix(".jsonl")
    if name(train) in END_S:  # LANL: strictly older data only
        for p in events:
            assert START_S[name(p)] >= max(END_S[name(train)], END_S[name(calib)]), f"{p} starts before training ends"
        assert START_S[name(calib)] >= END_S[name(train)], "calibration overlaps training"
    os.makedirs(out, exist_ok=True)
    with multiprocessing.Pool(4) as pool:  # reading is most of the work
        (_, x, y), (ck, cx, _), *tables = pool.map(table, [train, calib, *events], chunksize=1)
    print(f"train: {len(y)} source-minutes, {y.sum()} positive", flush=True)
    fitted = {}
    for n, m in models().items():
        m.fit(x, y)
        best = defaultdict(lambda: -np.inf)
        for (minute, _), s in zip(ck, log_odds(m, cx)):
            best[minute] = max(best[minute], s)
        fitted[n] = m, threshold(best.values())
        print(f"{n}: alarm above log-odds {fitted[n][1]:.3f}", flush=True)
    for p, (k, ex, ey) in zip(events, tables):
        with open(f"{out}/{name(p)}.tsv", "w") as f:
            for n, (m, thr) in fitted.items():
                s = log_odds(m, ex)
                ap = average_precision_score(ey, s) if ey.any() else float("nan")
                hit = s > thr
                print(f"{name(p)} | {n} | rows {len(ey)}, positive {ey.sum()}, alarmed {hit.sum()}, right {(hit & ey).sum()}, AP {ap:.4f}, accuracy {(hit == ey).mean():.5f}, accuracy of 'never alarm' {1 - ey.mean():.5f}", flush=True)
                for i in np.flatnonzero(hit):
                    strength = np.exp(min(s[i] - thr, 27))
                    for sec in range(60):
                        f.write(f"{k[i][0] * 60 + sec}\t{n}\t{k[i][1]}\tat {strength:.3f}x its threshold\n")


def check():
    import json, tempfile
    d = tempfile.mkdtemp()
    def write(name, red):
        with open(f"{d}/{name}.jsonl", "w") as f:
            for m in range(300):
                for s in range(5):
                    f.write(json.dumps(dict(ts=m * 60 + s, kind="auth", src=f"C{s}", dst="D", user=f"U{s}", result="ok", label="benign")) + "\n")
                if red and m % 50 == 9:  # a spray: 8 accounts fail from one source
                    for u in range(8):
                        f.write(json.dumps(dict(ts=m * 60 + 10 + u, kind="auth", src="EVIL", dst="D", user=f"X{u}", result="fail", label=f"intrusion@{m}:spray")) + "\n")
    write("a", True), write("b", False), write("c", True)
    main(f"{d}/a.jsonl", f"{d}/b.jsonl", f"{d}/out", f"{d}/c.jsonl")
    lines = [l.split("\t") for l in open(f"{d}/out/c.tsv")]
    assert {l[2] for l in lines if l[1] == "logistic regression"} == {"EVIL"}, "the spray and nothing else"
    assert {l[2] for l in lines} == {"EVIL"} and len({l[1] for l in lines}) == 2, "both models find it"
    try:
        main("x/train_sup.jsonl", "x/calib_wd.jsonl", d, "x/calib_wd.jsonl")
    except AssertionError as e:
        assert "before training ends" in str(e)
    else:
        raise SystemExit("a leaky split was accepted")
    print("supervised: ok")


if __name__ == "__main__":
    check() if sys.argv[1] == "check" else main(*sys.argv[1:])
