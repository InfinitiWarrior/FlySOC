#!/usr/bin/env python3
"""Phase 12: turn real logs into FlySOC events (one JSON line each, ts in seconds since the feed began).

    python3 -I tools/live.py zeek <logdir> [--follow]   # Zeek conn.log + dns.log (JSON or TSV)
    python3 -I tools/live.py windows < events.jsonl      # Sysmon 1/3/22, Security 4624/4625, as JSON lines
    python3 -I tools/live.py linux                       # this machine: new processes, TCP sessions, sshd logons
    python3 -I tools/live.py check                       # self-check of the parsers

Record normal traffic to train on, then follow live:
    python3 -I tools/live.py linux > data/live/normal.jsonl          # a day or more, Ctrl-C to stop
    python3 -I tools/live.py linux | flysoc live data/live/normal.jsonl >> data/live/alerts.jsonl

Without --follow, Zeek logs are read whole and time starts at their first event. With --follow (and
for `linux`) time starts now and only new lines count. Windows events are read from stdin, time
from their first event; any exporter that writes one JSON object per event works (winlogbeat,
`Get-WinEvent | ConvertTo-Json -Compress`, nxlog), fields flat or under EventData/winlog.event_data.
"""
import json, os, re, socket, subprocess, sys, time
from datetime import datetime


def emit(ev):
    print(json.dumps(ev), flush=True)


class Clock:
    """ts relative to t0: the first event's time, or now when following."""
    def __init__(self, t0=None):
        self.t0 = t0

    def __call__(self, t):
        if self.t0 is None:
            self.t0 = t
        return round(max(t - self.t0, 0.0), 3)


# ---- Zeek -------------------------------------------------------------------------------------

def zeek_rows(f, fields):
    """Rows of a Zeek log as dicts, JSON or TSV (#fields header); `fields` carries the TSV header."""
    for line in f:
        line = line.rstrip("\n")
        if line.startswith("#fields"):
            fields[:] = line.split("\t")[1:]
        elif line.startswith("{"):
            yield json.loads(line)
        elif line and not line.startswith("#") and fields:
            yield dict(zip(fields, line.split("\t")))


def zeek_event(kind, r):
    ts = float(r["ts"])
    if kind == "conn" and r.get("id.resp_p", "-") != "-":
        return ts, {"kind": "conn", "src": r["id.orig_h"], "dst": r["id.resp_h"], "dport": int(r["id.resp_p"])}
    if kind == "dns" and r.get("query", "-") not in ("-", ""):
        return ts, {"kind": "dns", "host": r["id.orig_h"], "query": r["query"]}
    return None


def zeek(logdir, follow):
    clock = Clock(time.time() if follow else None)
    files = {k: os.path.join(logdir, f"{k}.log") for k in ("conn", "dns")}
    if not follow:
        events = []
        for kind, path in files.items():
            if os.path.exists(path):
                with open(path) as f:
                    events += [e for e in (zeek_event(kind, r) for r in zeek_rows(f, [])) if e]
        for ts, ev in sorted(events, key=lambda x: x[0]):
            emit({"ts": clock(ts), **ev})
        return
    open_ = {}  # kind -> (file, inode, fields)
    while True:
        for kind, path in files.items():
            try:
                inode = os.stat(path).st_ino
            except FileNotFoundError:
                continue
            if kind not in open_ or open_[kind][1] != inode:  # new or rotated
                f = open(path)
                fields = []
                if kind not in open_:  # first open: skip what is already there, keep the header
                    for _ in zeek_rows(f, fields):
                        pass
                open_[kind] = (f, inode, fields)
            f, _, fields = open_[kind]
            for r in zeek_rows(f, fields):
                e = zeek_event(kind, r)
                if e:
                    emit({"ts": clock(e[0]), **e[1]})
        time.sleep(0.5)


# ---- Windows (Sysmon, Security log) -----------------------------------------------------------

def windows_event(r):
    data = {**r, **r.get("EventData", {}), **r.get("winlog", {}).get("event_data", {})}
    eid = int(r.get("EventID") or r.get("Id") or r.get("winlog", {}).get("event_id") or r.get("event", {}).get("code") or 0)
    host = r.get("Computer") or r.get("MachineName") or r.get("winlog", {}).get("computer_name") or r.get("host", {}).get("name", "?")
    when = r.get("TimeCreated") or r.get("@timestamp") or r.get("UtcTime")
    if isinstance(when, str) and when.startswith("/Date("):  # ConvertTo-Json on PowerShell 5
        ts = int(re.findall(r"\d+", when)[0]) / 1000
    elif isinstance(when, str):
        ts = datetime.fromisoformat(when.replace("Z", "+00:00")).timestamp()
    else:
        ts = time.time()
    exe = lambda k: re.split(r"[\\/]", data.get(k) or "?")[-1].lower()
    if eid == 1:
        return ts, {"kind": "proc", "host": host, "process": exe("Image"), "parent": exe("ParentImage")}
    if eid == 3 and data.get("Initiated") in (True, "true", "True", None):
        return ts, {"kind": "conn", "src": data["SourceIp"], "dst": data["DestinationIp"], "dport": int(data["DestinationPort"])}
    if eid == 22:
        return ts, {"kind": "dns", "host": host, "query": data["QueryName"]}
    if eid in (4624, 4625) and data.get("TargetUserName", "").rstrip("$") == data.get("TargetUserName"):  # skip machine accounts
        src = data.get("IpAddress") or "-"
        return ts, {"kind": "auth", "user": data["TargetUserName"], "src": host if src in ("-", "::1", "127.0.0.1") else src,
                    "dst": host, "result": "ok" if eid == 4624 else "fail"}
    return None


def windows():
    clock = Clock()
    for line in sys.stdin:
        try:
            e = windows_event(json.loads(line))
        except (ValueError, KeyError) as err:
            print(f"skipped: {err}", file=sys.stderr)
            continue
        if e:
            emit({"ts": clock(e[0]), **e[1]})


# ---- Linux, this machine ----------------------------------------------------------------------

SSHD = re.compile(r"(Accepted|Failed) \S+ for (?:invalid user )?(\S+) from (\S+)")


def comm(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            s = f.read()
        return s[s.index("(") + 1:s.rindex(")")], s[s.rindex(")") + 2:].split()[1]  # name, ppid
    except (OSError, ValueError):
        return None


# ponytail: polls /proc and ss every 0.5 s, so processes and TCP sessions shorter than that are
# missed; auditd or eBPF (root) would see them all. For a network, use Zeek or Sysmon instead.
def linux():
    clock, host = Clock(time.time()), socket.gethostname()
    journal = subprocess.Popen(["journalctl", "-f", "-n0", "-o", "cat", "_COMM=sshd"], stdout=subprocess.PIPE, text=True)
    os.set_blocking(journal.stdout.fileno(), False)
    running = lambda: {p: c for p in os.listdir("/proc") if p.isdigit() and (c := comm(p))}
    pids, sessions = running(), None  # pid -> (name, ppid); a pid that execs a new name counts again
    while True:
        now = clock(time.time())
        alive = running()
        for p, c in alive.items():
            if pids.get(p, (None,))[0] != c[0] and c[1] != "2":  # new, or exec'd; children of kthreadd are kernel threads
                parent = alive.get(c[1])
                emit({"ts": now, "kind": "proc", "host": host, "process": c[0], "parent": parent[0] if parent else "?"})
        pids = alive
        current = set()  # TCP sessions, client -> server (the lower port is the service)
        for line in subprocess.run(["ss", "-tnH", "state", "established"], capture_output=True, text=True).stdout.splitlines():
            local, peer = line.split()[-2:]
            (lip, lp), (pip, pp) = local.rsplit(":", 1), peer.rsplit(":", 1)
            current.add((lip, pip, int(pp)) if int(pp) < int(lp) else (pip, lip, int(lp)))
        for src, dst, port in current - (sessions if sessions is not None else current):
            emit({"ts": now, "kind": "conn", "src": src.strip("[]"), "dst": dst.strip("[]"), "dport": port})
        sessions = current
        for line in iter(journal.stdout.readline, ""):
            m = SSHD.search(line)
            if m:
                emit({"ts": now, "kind": "auth", "user": m[2], "src": m[3], "dst": host, "result": "ok" if m[1] == "Accepted" else "fail"})
        time.sleep(0.5)


def check():
    tsv = ["#separator \\x09", "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p", "1700000000.5\tC1\t10.0.0.2\t50000\t10.0.0.9\t445"]
    r = next(zeek_rows(iter(tsv), []))
    assert zeek_event("conn", r) == (1700000000.5, {"kind": "conn", "src": "10.0.0.2", "dst": "10.0.0.9", "dport": 445}), r
    r = next(zeek_rows(iter(['{"ts":1.0,"id.orig_h":"10.0.0.2","query":"example.org"}']), []))
    assert zeek_event("dns", r) == (1.0, {"kind": "dns", "host": "10.0.0.2", "query": "example.org"})
    ps = {"Id": 1, "MachineName": "ws1", "TimeCreated": "/Date(1700000000000)/",
          "EventData": {"Image": "C:\\Windows\\System32\\cmd.exe", "ParentImage": "C:\\Windows\\explorer.exe"}}
    assert windows_event(ps) == (1700000000.0, {"kind": "proc", "host": "ws1", "process": "cmd.exe", "parent": "explorer.exe"})
    beat = {"@timestamp": "2026-12-14T10:00:00Z", "winlog": {"event_id": 4625, "computer_name": "dc1",
            "event_data": {"TargetUserName": "alice", "IpAddress": "10.0.0.7"}}}
    assert windows_event(beat)[1] == {"kind": "auth", "user": "alice", "src": "10.0.0.7", "dst": "dc1", "result": "fail"}
    beat["winlog"]["event_data"]["TargetUserName"] = "WS1$"
    assert windows_event(beat) is None, "machine accounts are skipped"
    m = SSHD.search("Failed password for invalid user admin from 203.0.113.5 port 4242 ssh2")
    assert (m[1], m[2], m[3]) == ("Failed", "admin", "203.0.113.5")
    c = Clock()
    assert (c(100.0), c(101.25), c(99.0)) == (0.0, 1.25, 0.0)
    print("live.py: parsers ok")


if __name__ == "__main__":
    a = sys.argv[1:]
    try:
        if a[:1] == ["zeek"] and len(a) in (2, 3):
            zeek(a[1], a[2:] == ["--follow"])
        elif a == ["windows"]:
            windows()
        elif a == ["linux"]:
            linux()
        elif a == ["check"]:
            check()
        else:
            sys.exit(__doc__)
    except (KeyboardInterrupt, BrokenPipeError):
        pass
