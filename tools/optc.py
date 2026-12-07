# /// script
# dependencies = ["gdown"]
# ///
"""Fetch DARPA OpTC's internal FLOW START events without keeping the ~1 TB of raw eCAR (O34).

    uv run tools/optc.py data/optc/ids.txt data/optc/flows

ids.txt lines are "<drive id> <path under the OpTC Drive folder>" (ecar/ files only), listed with
gdown.download_folder(id="1n3kkS3KR31KUegn42yk3-e6JkZvf0Caa", skip_download=True) (FiveDirections/OpTC-data). For each file:
download it, keep the FLOW START events between internal addresses as LMDEval's extract_optc.py
does (cl-anssi/LMDEval, Larroche 2026), write them as one tab-separated line each, delete the raw
file. Resumable: a file whose output exists is skipped. Downloaded data is untrusted: lines are
parsed as JSON only, nothing in them is executed.
"""
import gzip, json, os, sys
import gdown

FIELDS = ("src_ip", "dest_ip", "src_port", "dest_port", "l4protocol", "direction")


def internal(a):  # LMDEval's include_ip
    return (a.startswith("10.") and not a.endswith(".255")) or (a.startswith("142.") and a != "142.20.59.255") or a.startswith("fe80:")


def extract(raw, out):
    n = kept = 0
    with gzip.open(raw, "rt", errors="replace") as f, gzip.open(out + ".part", "wt") as o:
        for line in f:
            n += 1
            if line[1:17] != '"action":"START"' or '"object":"FLOW"' not in line:
                continue
            e = json.loads(line)
            p = e["properties"]
            if internal(p["src_ip"]) and internal(p["dest_ip"]):
                o.write("\t".join([e["timestamp"], e["id"], e["hostname"]] + [str(p[k]) for k in FIELDS]) + "\n")
                kept += 1
    os.rename(out + ".part", out)
    return n, kept


def main(ids, outdir):
    os.makedirs(outdir, exist_ok=True)
    for line in open(ids):
        fid, path = line.split(maxsplit=1)
        out = os.path.join(outdir, path.strip().removeprefix("ecar/").replace("/", "__") + ".tsv.gz")
        if os.path.exists(out):
            continue
        raw = out + ".raw"
        if not gdown.download(f"https://drive.google.com/uc?id={fid}", raw, quiet=True):
            print(f"FAILED {path.strip()} (Drive quota? rerun later)", flush=True)
            continue
        n, kept = extract(raw, out)
        os.remove(raw)
        print(f"{path.strip()}: {kept} internal flow starts of {n} events", flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:3])
