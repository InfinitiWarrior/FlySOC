# /// script
# dependencies = ["gdown"]
# ///
"""Fetch DARPA OpTC's internal FLOW START events without keeping the ~1 TB of raw eCAR (O34).

    uv run tools/optc.py data/optc/ids.txt data/optc/flows [rclone remote]

Anonymous downloads hit Drive's per-file quota ("Too many users have viewed or downloaded this file
recently"). With an rclone remote of type drive (`rclone config`, signed in to any Google account,
scope drive.readonly) files are fetched as that account instead.

ids.txt lines are "<drive id> <path under the OpTC Drive folder>" (ecar/ files only), listed with
gdown.download_folder(id=ROOT, skip_download=True) (FiveDirections/OpTC-data). For each file:
download it, keep the FLOW START events between internal addresses as LMDEval's extract_optc.py
does (cl-anssi/LMDEval, Larroche 2026), write them as one tab-separated line each, delete the raw
file, unless FLYSOC_OPTC_RAW=<dir> keeps it there (under its Drive path; ~1 TB in all), so a different
extraction never needs the download again. Resumable: a file whose output exists is skipped.
To pause, `touch data/optc/STOP`: the file in progress is finished, then it exits. Remove STOP and
rerun to continue. Downloaded data is untrusted: lines are
parsed as JSON only, nothing in them is executed.
"""
import gzip, json, os, subprocess, sys
import gdown

ROOT = "1n3kkS3KR31KUegn42yk3-e6JkZvf0Caa"  # the OpTC Drive folder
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


def main(ids, outdir, remote=None):
    os.makedirs(outdir, exist_ok=True)
    stop = os.path.join(os.path.dirname(outdir), "STOP")
    for line in open(ids):
        if os.path.exists(stop):
            print(f"{stop} exists: stopping; remove it and rerun to continue", flush=True)
            return
        fid, path = line.split(maxsplit=1)
        out = os.path.join(outdir, path.strip().removeprefix("ecar/").replace("/", "__") + ".tsv.gz")
        keep = os.environ.get("FLYSOC_OPTC_RAW")
        raw = os.path.join(keep, path.strip()) if keep else out + ".raw"
        if os.path.exists(out) and (not keep or os.path.exists(raw)):
            continue
        if keep:
            os.makedirs(os.path.dirname(raw), exist_ok=True)
        try:
            if os.path.exists(raw):  # kept from an earlier run
                ok = True
            elif remote:  # signed-in download: the anonymous per-file quota does not apply
                ok = subprocess.run(["rclone", "copyto", f"{remote},root_folder_id={ROOT}:{path.strip()}", raw]).returncode == 0
            else:
                ok = gdown.download(f"https://drive.google.com/uc?id={fid}", raw, quiet=True)
        except Exception as e:  # Drive's per-file quota ("Too many users...") raises
            ok = False
            print(f"  {str(e).split(chr(10))[-1][:120]}", flush=True)
        if not ok:
            print(f"FAILED {path.strip()} (rerun later; done files are skipped)", flush=True)
            continue
        if os.path.exists(out):  # extracted before the raw file was kept: only keep it now
            print(f"{path.strip()}: raw kept", flush=True)
            continue
        n, kept = extract(raw, out)
        if not keep:
            os.remove(raw)
        print(f"{path.strip()}: {kept} internal flow starts of {n} events", flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:4])
