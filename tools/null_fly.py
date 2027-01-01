# /// script
# dependencies = ["numpy"]
# ///
"""Null and lesioned connectomes (ISSUES O41): data/fly.bin -> another fly.bin, same neurons.

    uv run tools/null_fly.py rewire|shuffle|random|lesion:NAME[+NAME] <seed> <out.bin>

rewire   each synapse keeps its presynaptic neuron and signed weight; its postsynaptic neuron is
         permuted among synapses of the same (pre cell class, post cell class): degrees and class-pair
         counts kept, who connects to whom inside them random
shuffle  the same among all synapses with both ends in the simulated circuit (detect.rs LAYERS),
         class pairs ignored: degrees kept, layers gone
random   both ends of every synapse in the circuit drawn uniformly from its neurons, weights dealt out
         at random: same neurons, synapse count and weights, no degrees, no layers (ISSUES O45)
lesion   outgoing synapses of every neuron whose cell class or cell type is a NAME removed
Layout as tools/convert.py writes it.
"""
import json, sys
import numpy as np

LAYERS = {"olfactory", "ALPN", "ALLN", "ALIN", "ALON", "Kenyon_Cell", "LHLN", "LHCENT", "MBON", "MBIN"}  # detect.rs
NONE = 0xFFFFFFFF


def main(mode, seed, out):
    names = json.load(open("data/fly.json"))
    raw = np.fromfile("data/fly.bin", np.uint32)
    n, m = raw[:2]
    o = 2 + 3 * n + n  # past pos, class
    row_ptr = raw[o:o + n + 1].astype(np.int64)
    syn = raw[o + n + 1:o + n + 1 + m].copy()
    cc, ct = raw[o + n + 1 + m:o + n + 1 + m + n], raw[o + n + 1 + m + n:]
    pre = np.repeat(np.arange(n), np.diff(row_ptr))
    post = (syn & 0x3FFFF).astype(np.int64)
    name = lambda codes, lst: np.array([lst[c] if c != NONE else "" for c in codes])
    cls, typ = name(cc, names["cell_class"]), name(ct, names["cell_type"])
    rng = np.random.default_rng(int(seed))
    if mode in ("rewire", "shuffle"):
        if mode == "rewire":
            key = cc[pre].astype(np.int64) << 32 | cc[post]
        else:
            inside = np.isin(cls, list(LAYERS)) & (typ != "DPM")
            key = np.where(inside[pre] & inside[post], 0, np.arange(m) + 1)  # outside the circuit: unchanged
        by_key, shuffled = np.argsort(key, kind="stable"), np.lexsort((rng.random(m), key))
        new = post.copy()
        new[by_key] = post[shuffled]  # within each key group, a random permutation of its targets
        assert (np.bincount(new, minlength=n) == np.bincount(post, minlength=n)).all()  # in-degrees kept
        if mode == "rewire":
            assert (cc[new] == cc[post]).all()  # class pairs kept
        syn = (syn & ~np.uint32(0x3FFFF)) | new.astype(np.uint32)
    elif mode == "random":
        circuit = np.isin(cls, list(LAYERS)) & (typ != "DPM")
        inside, nodes = circuit[pre] & circuit[post], np.flatnonzero(circuit)
        k = inside.sum()
        weights = rng.permutation(syn[inside] & ~np.uint32(0x3FFFF))
        syn[inside] = weights | rng.choice(nodes, k).astype(np.uint32)
        pre[inside] = rng.choice(nodes, k)
        order = np.argsort(pre, kind="stable")
        syn, row_ptr = syn[order], np.concatenate([[0], np.cumsum(np.bincount(pre, minlength=n))])
        before = raw[o + n + 1:o + n + 1 + m]
        assert (np.sort(syn >> 18) == np.sort(before >> 18)).all() and row_ptr[-1] == m  # same weights, same count
        after_pre, after_post = pre[order], syn & 0x3FFFF
        assert (circuit[after_pre] & circuit[after_post]).sum() == k  # nothing crosses the circuit's edge
        print(f"{len(nodes)} neurons, {k} synapses drawn at random")
    else:
        gone = np.isin(cls, mode.split(":")[1].split("+")) | np.isin(typ, mode.split(":")[1].split("+"))
        assert gone.any(), mode
        keep = ~gone[pre]
        syn = syn[keep]
        row_ptr = np.concatenate([[0], np.cumsum(np.bincount(pre[keep], minlength=n))])
        print(f"{gone.sum()} neurons silenced, {m - keep.sum()} synapses removed")
    with open(out, "wb") as f:
        np.array([n, len(syn)], np.uint32).tofile(f)
        raw[2:o].tofile(f)
        row_ptr.astype(np.uint32).tofile(f)
        syn.tofile(f)
        cc.tofile(f)
        ct.tofile(f)
    json.dump(names, open(out.removesuffix(".bin") + ".json", "w"))  # Fly::load reads names beside the .bin
    print(f"{mode} seed {seed} -> {out}")


if __name__ == "__main__":
    main(*sys.argv[1:4])
