# Issues log

Every problem hit while building FlySOC: what we saw, why it happened, how we fixed it, and where
the fix lives. Newest entries go at the end of their section. Open issues are listed first.

Each entry follows this shape:

> **Symptom**: what we observed, with numbers.
> **Cause**: why, once we knew.
> **Fix**: what changed, and where.
> **Lesson**: what to remember (optional).

Phases follow the roadmap in README "Status": P0 viewer, P1 encoding, P2 learning, P3 cluster, P4
red vs blue, P5 proofs, P6 alarm paths, P7 reproducibility, P8 baselines, P9 counts and time, P10
marks and sleep, P11 explanations, P12 live mode, P14 write-up.

---

## Open

### O1. The team does not beat the single fly on everything (P3)
**Symptom**: on the final set (10 intrusions, 50 look-alikes, never used for choices), the default
rule D (the team confirms the single fly) catches 10/10 at a median +89 s, with 20/50 look-alikes
and 2/2549 false-alarm seconds. The single fly alone: 10/10, +78 s, 21/50, 2. The team costs a
little time and buys nothing measurable. (Before E9 and L7: D 16 false seconds and +137 s, single
fly 46 and +102 s; before L8, both +94 s on thresholds set too low by luck; before E10, D +360 s.)
O12 is the same weakness seen from red's side: rule D can only be as good as the single fly.
**Cause, as far as we can tell**: requiring agreement costs time. The history components (E7) helped
the single fly as much as the specialists, and one circuit has enough capacity for all four kinds.
**Next**: a coordinator that learns how much to trust each fly, per-entity learning from look-alike
labels, and real data (O4).

### O4. Mostly synthetic; real data has started (LANL)
**Symptom**: the Phase 2-4 results come from our own generators (`tools/gen_traffic.py`,
`tools/gen_intrusion.py`), so the flies may be learning quirks of the generator.
**Progress**: the public LANL enterprise data (Kent 2015, 17,684 computers, red-team labels) runs
through `tools/lanl.py` (README "Real data"). First eval results: the identity fly names the red
team's computer in both daytime incidents among 21 alarms in 4 hours; it misses the evening
campaign (O15). Weekday calibration was needed (M11).
**Limits of the data**: LANL labels only the red team's logons, so only the identity fly can be
scored; process names and most ports are anonymised, DNS has no domain names, flows thin out on day 15 and stop on day 23 (O42).
**Since**: O15's evening miss is caught (Phase 9), the final slices are reported (O16, O20), and
fresh days show the fly does not generalise (O24). **Next**: a second real dataset judged blind,
DARPA OpTC (O34). OTRF Security-Datasets would label endpoint activity.

### O15. Low-and-slow lateral movement with stolen accounts (LANL eval_2)
**Symptom**: on eval_2 (day 8, 19:00-23:00) the red team logs on 136 times from `C17693` with 18
different accounts in 15 minutes (the next busiest computer: 6), and the identity fly never alarms.
Its 20 s average stays at a median 6.2 MBON spikes/s, max 14.7 near red-team logons, against a
threshold of 39.1 set on a busy afternoon. Raw spikes at red-team seconds reach 83, but only 8 of
136 are above the evening's own 99th percentile (32).
**Cause**: two. (1) One threshold for the whole day: the evening background is a third of the
afternoon's. (2) The auth fly's history counts only *failed* users per source (built for sprays);
this attacker succeeds, so nothing counts the accounts it uses, and one logon a minute averages
away over 20 s.
**Tried**: count every user per source, failed or not (R1). Worse everywhere. Eval_1: 0 of 21
identity episodes about the attack (was 4); eval_2 still silent; synthetic eval rule D 26/50
look-alikes alerted (was 23), E 33/50 (was 30), first alerts +88 s / +77 s (were +87 / +74). Shared
machines also reach 16 users in 15 minutes by day, and 16 and 18 share a power-of-two bucket.
Reverted; raw runs in `data/runs/r1/` and `data/runs/lanl/r1_*`.
Offline, the R1 count separates well: red-team logons have a median 6 users per source in 15
minutes on eval_2, where 0.06% of benign logons reach 6 (eval_1: 5, 1.6%). The fly cannot use it
because its readout sums every logon: one odd logon a minute among ~600 normal ones in a 20 s
average. And no threshold helps on its own: near red-team logons the 20 s average peaks at 14.7,
the evening's benign maximum is 15.1.
**Tried**: shards (`FLYSOC_SHARDS=1`, `FLYSOC_REPLICAS=10`: each role's 10 individuals smell only
sources hashing to their tenth of the network, the role reads its most alarmed individual).
- Most readout spikes wins: the busiest shard sets the bar (identity threshold 107.7). eval_1: 1 of
  14 identity episodes about the attack.
- Each shard against its own background (`relative`: 20 s average over its 30-minute average), so
  busy and quiet shards and hours share one threshold. False episodes over both slices fall from 45
  to 19, and the network fly names `C17693` from its unlabelled flows (eval_1 +3700 s, 1 episode, 0
  false); the single fly does too (eval_2 +12371 s). But the identity fly loses its eval_1 catch.
- The same with the R1 count: identical to the second within one second. The count does not reach
  the identity fly's readout at all.

| (eval slices, all flies) | eval_1 episodes: attack / false | eval_2 | first naming `C17693` |
|---|---|---|---|
| 1 fly per role | 4 / 29 | 0 / 16 | identity +38 s, +689 s (eval_1) |
| 10 shards, loudest | 1 / 25 | 0 / 7 | identity names `C1610`, not the attacker |
| 10 shards, each relative | 2 / 7 | 1 / 12 | network +3700 s (eval_1), single fly +12371 s (eval_2) |

Default behaviour is unchanged (synthetic eval reproduced exactly). Training 50 flies on a 4-hour
slice takes 449 s, calibration 614 s, a slice about 4 minutes. Raw runs: `data/runs/lanl/s*`.
**Probe done** (O16): the count did not reach the readout because the fields drowned it; the
identity fly now smells only counts and catches eval_2 at +57 s with no false episode. Open: the
fly still finds far fewer attack episodes than the plain count on the final slices.

### O5. The whole brain still ignites (P0 viewer)
**Symptom**: in the whole-brain viewer, steady input makes about 60% of Kenyon cells fire at once
every minute or so (see S8).
**Status**: detection no longer uses the whole brain (see L1, L2), so this only affects the viewer.
The proper fix would be homeostasis, or the layered rule from L2 applied brain-wide.


### O12. Low-and-slow scans evade rule D because the single fly drowns them (P4; partly fixed by leads)
**Symptom**: on 20 fresh backgrounds (seeds 9001-9020), red's #2 and #3 (37 ports over 900 s,
exfiltration over 1600 s) reach kill-chain progress 0.79: usually never caught. With the 15-minute
counts of E10, the network fly does see the slow scan: its evidence peaks at 1.5x its threshold
during recon in 12 of 12 replays (backgrounds 7001-7003, `data/runs/two/o9_peaks_new.txt`). The
single fly crosses its threshold in only 5 of 12, and rule D needs the single fly
(`docs/red_vs_blue.png`, right).
**Cause, as far as we can tell**: the single fly smells all four kinds, ~40 events a second. A
scan event every 24 s is one smell in a thousand; its evidence (a 20 s average of MBON spikes) is
dominated by the volume of everything else.
**Tried**: a specialist at $\kappa$ times its threshold standing in for the single fly
(`cluster.rs`, eval set, backgrounds 9001-9020 for red):

| rule | eval: first alert, look-alikes, false s | red progress (9001-9020) |
|---|---|---|
| D (single fly + one specialist) | +87 s, 23/50, 0 | 0.58, 0.79, 0.79, 0.33 |
| D or strong specialist alone, κ = 1.25 / 1.5 / 2 / 3 | +41 / +60 / +81 / +87 s, 35 / 33 / 25 / 23, **195 / 166 / 127 / 65** | - |
| D or strong specialist + any other fly, κ = 1.25 | +74 s, 32/50, 3 | - |
| D or strong specialist + any other fly, κ = 1.5 | +74 s, 30/50, 0 | 0.50, 0.54, 0.79, 0.27 |
| D or strong specialist + any other fly, κ = 2 | +81 s, 25/50, 0 | 0.58, 0.76, 0.79, 0.33 |

**Partial fix**: the paired rule at κ = 1.5 is rule E (`Rule::ConfirmedOrStrong`, `STRONG`). Its
extra look-alike alerts (7 of 50 on the eval set) are too many to call incidents, so it is a second
tier: `Coordinator::alert` returns an incident when D fires and a lead when only E does (JSON
`"kind"`, and the `watch` status line). Reported on data not used to choose: final set, D 10/10 at
+89 s with 20/50 look-alikes and 2 false seconds; incidents plus leads 10/10 at +60 s, all within
2 minutes, 24/50, 2 (since Phase 9: +75 s, 9 of 10 within 2 minutes, 26/50, 2; README "Phase 3"). Red on backgrounds 9101-9120: progress 0.38, 0.51, 0.68, 0.36 against D's
0.38, 0.70, 0.73, 0.49; 58 of 80 alerted instead of 52.
**Still open**: red's #3 sprays only 8 accounts, too few for the identity fly, so nothing names the
scanning workstation with the network fly and it reaches 0.68. Next: a lead from one specialist
far above its threshold that stays there (sustained, not a single second), or a coordinator that
learns how much to trust each fly.


### O13. Red adapted to leads by slowing every stage at once (P4)
**Symptom**: red evolved against rule E (incidents plus leads), 6 generations of 8, 8 backgrounds
per candidate (`data/runs/red8/`, about 2 hours). Its best rose from 0.49 to 0.88. Replayed on 20
backgrounds no generation used (9101-9120, `data/runs/red8/fresh.txt`):

| genome | against D | against E |
|---|---|---|
| #1: 32 ports over 919 s, 15 accounts over 883 s, exfil over 1583 s | 0.84 | **0.84** |
| #2: 37 ports over 235 s, 15 accounts over 60 s, exfil over 1583 s | 0.82 | 0.41 |
| #3: 37 ports over 1263 s, 15 accounts over 60 s, exfil over 1583 s | 0.84 | 0.68 |
| unchanged Phase 3 intrusion | 0.49 | 0.36 |
| caught, of 80 replays | 35 | 53 |

The baseline's 0.49 against D and 0.36 against E match the earlier run on the same backgrounds
(O12), so the replays are consistent. Leads stop #2 (0.82 → 0.41) and half of #3, which spray 15
accounts in a minute and so give the identity fly a reason to name the attacker. #1 is the real
adaptation: it also spreads the spray over 15 minutes, and reaches 0.84 against both rules.
**Cause** (measured below): a lead needs a specialist at 1.5x its threshold plus a second fly
naming the same host within HORIZON_S (300 s). Slowed down, no stage pushes any fly past about
1.25x, and the stages are minutes apart. A fast spray still gives the identity fly a strong,
brief reason to name the attacker, which is why #2 and #3 are caught more often.
**Measured** (`tools/o9.py`, which now also counts seconds above threshold; red's 3 best and the
baseline on backgrounds 7001-7003, `data/runs/red8/o9.txt`): nothing stays above its threshold. The
network fly crosses it during recon in 11 of 12 replays, but for a median 5 s, at 1.25x; the
identity fly during the spray in 10 of 12, for 6 s, at 1.21x. So a "sustained specialist" lead has
nothing to sustain. Each specialist does fire in its own stage, about the attacker, minutes apart.
**Tried**: rule F, rule E or two different specialists that fired about the same entity within a
slow horizon (any strength), one of them now. Eval set:

| slow horizon | first alert | look-alikes | false alert seconds |
|---|---|---|---|
| (rule E) | +74 s | 30/50 | 0 |
| 600 s | +34 s | 40/50 | **43** |
| 1200 s | +34 s | 41/50 | **42** |
| 1800 s | +34 s | 41/50 | **44** |
| 2400 s | +34 s | 42/50 | **45** |

Rejected: specialists name the same few busy servers all the time, so two of them agreeing over
minutes is noise (`data/runs/o13/`).
**Next**: a coordinator that links an entity's stages in kill-chain order (scan, then logins from
the same source, then ...), rather than any two flies agreeing.
**Replayed against today's flies** (2026-12-15, after Phases 9-11; same genomes, same backgrounds
9101-9120, `data/runs/o13now/fresh.txt`): rule D 0.84 / 0.82 / 0.84 / baseline 0.48, caught 34 of
80, as before; rule E **0.48 / 0.27 / 0.34 / 0.23, caught 73 of 80** (was 0.84 / 0.41 / 0.68 /
0.36, 53). The gain is in the leads. Likely cause, not measured per replay: O20's fine scale makes
a slow spray readable to the identity fly.
**Red evolves again** (2026-12-15, `data/runs/red9/`, 6 generations of 8 against rule E, then its 3
best on backgrounds 9101-9120, `fresh.sh`, which asserts the rule it scores, D6): rule D 0.90 / 0.83
/ 0.89 / 0.48, caught 32 of 80; rule E **0.67 / 0.44 / 0.47 / 0.23, caught 66 of 80**. Red's best
sprays only 6 accounts (after a 21-minute scan and a 5-minute pause); the others spray 15 over 15
minutes, or 8. Red's answer to the fine scale is a smaller count, one the background shows too.
**Answered by O38**: linking stages in kill-chain order would not have helped (the identity fly
fires only once the spray starts, when rule E already catches it); persistence of one fly about one
source does, at a cost in queue precision.

### O14. Every intrusion fills the queue with about 4 alerts, and the scanner adds some (P3, P4; partly fixed by cases)
**Symptom**: scored as an analyst's queue (M10), rule D raises 43 alerts on the final set: 34 about
the 10 intrusions, 5 about the authorised scanner, 4 about nothing labelled (precision 79%).
**Cause**: alerts are per entity, and an intrusion involves several: the attacker's workstation,
the target server, the sprayed user, the servers reached by lateral movement. The scanner's sweep
smells exactly like recon: E4 removed host identity from the odour on purpose.
**Tried**: familiarity, a glomerulus lit when the source had fanned out this far before, on safe
training traffic, and frozen after training like the mushroom body (`History::learned_from`).
On the eval set it made no difference (D +82 s; look-alikes alerted by entity 9/50 against 8/50),
because there the scanner caused only 1 alert. Two lessons on the way: lit on every count, the
flag made later files smell different from training everywhere (D: 19 false-alarm seconds); and
reserving 2 more glomeruli for it changed which glomeruli every field hashes into, which alone
cost D 18 false seconds (E9 again: results hang on the hashing layout). Reverted.
Also tried: a 4x longer training file (`cluster_train_long.jsonl`, 9600 s: 8 intrusions, every
look-alike 8 times, seed 51), so the flies learn what is safe from 8 examples instead of 2, with the
calibration quantile re-swept. Eval set, rule D, scored as a queue (`data/runs/long/`):

| training, quantile | first alert | queue alerts | not about an intrusion |
|---|---|---|---|
| 2400 s (current), 0.995 | +87 s | 44 | **4** |
| 9600 s, 0.995 | **+74 s** | 73 | 18 |
| 9600 s, 0.998 | +74 s | 48 | 7 |
| 9600 s, 0.999 | +82 s | 38 | 5 |

More safe training depresses more synapses, so calm output drops and the thresholds with it
(network 31 → 26, DNS 57 → 39): the flies get faster and noisier together. Re-raising the quantile
slides back along the same curve; at equal speed it is no better. Kept: 2400 s, 0.995.
**Lesson**: with this encoding, more of the same synthetic data buys speed or precision, not both.
What is left that could move the curve itself: a learned readout on the Kenyon cell code instead of
a threshold on MBON spikes, and better data (O4).
**Partial fix: cases** (`Coordinator::case`, `CASE_S`; JSON `"case"` and `"named"`). An alert
joins an open case when anything its firing flies name was named in it before. Prototyped on the
eval alerts first: linking two alerts through *any* event between their entities joined everything,
because every workstation talks to the 5 servers all the time; linking only through what the flies
named works. Forbidding servers to join a case on their own split 7 of 10 intrusions in two, so
servers do join. Window, eval set (rule D incident cases): 300 s, 18 cases, 9 of 10 intrusions split
(stages are minutes apart); **600 s**, 8 cases, 1 split, 3 holding two intrusions; 900 s, 7 cases, 1
split, 4 holding two. Reported (`tools/cases.py`, `data/runs/fp/`): final set, 43 queue alerts → 5
cases, all about intrusions, none split; holdout 2 cases, one per intrusion. (With today's flies:
45 alerts → 5 cases, README "Phase 3".)
**Still open**: on the final set every case holds both of its file's intrusions (they share
servers within 10 minutes), and the alerts about no intrusion (9 then, 6 today: 1 scanner, 5 about nothing) are folded into
those cases rather than shown alone, so a case can hide an unrelated alert. A network with more than 5 servers would
show whether this is the synthetic network or the linking.

---

### O16. On LANL a count of the identity fly's own input beat the fly (P8, partly fixed in P9)
**Symptom**: LANL final slices (days 12-14, 6 incidents). Distinct users failing from a source in
15 minutes, thresholded like the flies: 45 alarm episodes, 33 about the attack, 12 false. The
identity fly, fed exactly that count: 41 episodes, 6 about the attack, 35 false. The other flies
add 149 false episodes and nothing else. On the eval slices the count names `C17693` at +24 s
and +246 s; the identity fly misses eval_2 entirely.
**Cause** (partly known): the count reaches the fly as 4 of 20 history glomeruli per logon, one
logon among ~29 a second, and the readout is a population rate averaged over 20 s (O15). False
alarms on the final slices also come from calibrating on one weekday afternoon (M11) and watching
mornings and other days.
**On synthetic data the reverse holds**: the single fly names all 10 final intrusions with no
false episode, and the network fly beats the port count outright (9/10 at +36 s against 0/10),
because it learned that the authorised scanner is safe.
**Probe** (P9, README "Phase 9"): the identity fly added 20-50 readout spikes per new logon whether
the source's failed-users count was 1 or 16. It smelled new names, not counts, and on 17,684
computers new names are the background (median 23 spikes/s).
**Partial fix**: the identity fly smells only its history components (`HISTORY_ONLY` in
`cluster.rs`). Background median 0 spikes/s. LANL eval: 10 episodes, all about the attack, eval_2
caught at +57 s. LANL final: 12 episodes, 5 about the attack, 7 false (the count: 45, 33, 12); both
name 2 of 6 incidents. Synthetic final: rule D unchanged; rule E +75 s, 26/50, 45 false seconds
(was +60 s, 24/50, 2); the identity fly 102 false seconds (was 0).
**Tried**: every fly on counts only. The network fly lost the scanner/attacker distinction (eval
534 false seconds, was 230; rule D 22, was 0) and LANL's dns fly raised 49 false episodes. The
endpoint fly as well as identity: synthetic false episodes 11 to 4, LANL 3 to 1, but still 2 of 10
intrusions named and rule E +80 s: not worth it. (Retested after Phases 9-11: O37, still not.)
**Why the count still wins** (P9 probe, counts-only fly): each injected logon still fires 40-100
Kenyon cell spikes, the same at count 1 and 16, and adds ~0 readout spikes. The Kenyon cells see
the counts; the output synapses learned to ignore them, because the learning rule depresses a
pattern on every harmless sighting and a big network shows even rare counts harmlessly during 4
hours of training. A count gets "rare" from a percentile; the fly has no notion of frequency.
**Tried**: two global learning-rate changes, each a separate binary (`data/runs/p9/rec_*`, `lr_*`):
faster recovery (RECOVERY 0.002 to 0.01 per window) and gentler depression (LR_SAFE 0.1 to 0.02).
Both restore a readout response (8-77 spikes per logon), but flat across counts 1-16, and a few
extreme training seconds push the threshold above 300. LANL eval: 2 attack / 2 false episodes, and
0 / 7 (default: 10 / 0). Rejected. A uniform rate cannot make the fly frequency-aware; a rule that
weighs how often each pattern was harmless can (Phase 10's sleep phase, README "Phase 10 design").
**Tried** (P9): give a history-only fly every glomerulus for its counts (26 per code instead of 10)
and each bucket its own block of 4, so a high count shares no glomerulus with the common low ones.
For the first time the readout rose with the count in the probe (+11 to +27 spikes per logon over
counts 8-15), but ordinary count-1 logons now light a big block too: background p99 4 to 49 spikes/s,
threshold 0.6 to 14.5, and the control run (count stuck at 1) swung by up to 164. LANL eval: 2
attack / 4 false episodes (default 10 / 0); synthetic eval identity 19 / 5 and 27/50 look-alikes
(was 18 / 0, 14/50); rule D unchanged. Reverted (`data/runs/p9b/`); a test now pins the overlapping
code glomerulus for glomerulus.
**Where this stands**: four attempts (global learning rates, two sleeps, a disjoint code) moved the
readout or the noise, never the precision past the default history-only fly. On LANL final it is on
par with a plain count of its input (7 false episodes against 12, 5 attack episodes against 33;
since O18's fan-out vote 6 and 4). Since O20's fine count scale 7 false and 19 attack episodes (73%, the count's precision). At the readout the trained fly passes on 1.4 times more of a red team second's drive than of
a harmless one's, against 5 times on synthetic data (O19).

### O19. Training lights every Kenyon cell: the trained-fly guarantee is nearly empty (P5)
**Symptom**: Lean's `drive_loss_le_overlap` says training can only take an odour's drive through
Kenyon cells harmless traffic lit. `flysoc cover` measured how much of the drive goes through the
other cells: a median of 0 in every fly, attack or not, on LANL and synthetic final sets. Only 1%
of LANL red team seconds have any such drive (identity fly), 8% of synthetic intrusion seconds
(identity), 55% (single fly), 89% (DNS fly). No second of 409,000 broke the theorem.
**Cause**: the guarantee is about cells *never* lit, and over a training day of 4 hours (LANL)
every Kenyon cell fires in some harmless second. The fly separates attacks by how far the weights
were depressed, which the theorem does not bound (without sleep, only $w_j > 0$).
**What it showed instead**: the trained-to-untrained drive ratio. Synthetic identity fly: 0.287 in
intrusion seconds against 0.055 in harmless ones (5x). LANL: 0.019 against 0.013 (1.4x). The
trained LANL identity fly barely passes on more of the red team's drive than of the background's,
the readout-level face of O16. The single fly on LANL passes on 0.3% of either.
**Where this stands**: open. A graded guarantee would bound the weight by how often a cell was lit
(sleep's floor $w^0_j e^{-f_j/r}$ is one, `sleep_bounded`), but sleep did not help (O17). The real
fix is upstream: odours whose Kenyon cells differ from the background's (Phase 9).
**Where**: `MushroomBody::cover` (detect.rs), `cluster::cover`, `flysoc cover`.
**Lesson**: check what a proof covers on the real data before calling it a property of the trained
system; a true theorem can be vacuous in practice.

### O20. On LANL the identity fly could not smell a handful of failed logons (P9; fine scale, partly fixed)
**Symptom**: on LANL eval (day 8, 3 red-team incidents) a plain count of distinct failed users per
source names all 3 at a median +246 s (38 episodes, 35 about the attack); the identity fly 2 at
+785 s (10 episodes, all about the attack).
**What it was not: labels or too few attacks.** Two suspects, both measured on eval and rejected:
- *The attacker's traffic was trained as safe.* LANL labels only red-team logons, so the training
  slice had 11 attack events and 6,006 flows (plus 1 failed logon) from the attacking computer
  `C17693` labelled benign. `tools/lanl.py --attacker` labels every event of a red-team source
  within 30 min of its red-team logons (5,851 in that slice). Identity fly: 10 episodes, 9 about the
  attack, 1 false, named 2 of 3 (unchanged); endpoint fly 7 false instead of 3.
- *Too few attacks to learn from.* `train_rt.jsonl`: 8 windows, about 20 hours, around every
  red-team burst on days that are neither eval nor final (1, 2, 5, 9, 15, 26, 29; windows in
  `data/telemetry/lanl/train_rt.windows`), 98 red-team logons in 11 incidents instead of 11.
  Identity fly: 14 episodes, 12 about the attack, 2 false, named 2 of 3, +781 s. With `--attacker`
  as well (10,290 labelled events): 16 episodes, 13 about, 3 false, the same naming.
**Cause**: every red-team logon on eval succeeds; the count works because the attacker also fails
logons with other accounts, which LANL does not label. A per-second trace (`FLYSOC_TRACE`) against
the attacker's 15-minute failed-user count: while it was 1-6 (80 seconds) the fly's evidence never
crossed its threshold; from 7 on (30 seconds, eval_2 only) it did in 21. In eval_1 the attacker
never passed 5. The count's own threshold is 3. The power-of-two code puts 4-7 in one bucket
sharing 3 of 4 glomeruli with 2-3, which every busy source reaches daily and training marks safe;
and the history-only identity fly used only 20 of its 53 glomeruli (the 33 field glomeruli idle).
**Fix**: default since O20 (`FLYSOC_FINE=0` turns it off), `Encoder::fine`: a history-only fly smells raw counts on a fine
scale, every count up to 12 its own bucket, then powers of two (`fine_bucket`), over all 53
glomeruli (two codes of 26). A count of 5 now shares 1 glomerulus with 2, 6 none.
`History::observe` now hands encoders raw counts; flies with fields still bucket them by powers of
two (`log_bucket`), so their odours are unchanged.
**Results**: LANL eval (chosen on): identity fly 17 episodes, 15 about the attack, 2 false, 2 of 3
named at +135 s (before 10, 10, 0, +785 s; eval_1's first incident at +24 s instead of +1513 s).
The fine scale with the 20-hour training set named all 3 but with 9 false episodes, so training
stays on the 4-hour slice. Synthetic eval: rule D unchanged, E 35/50 and 16 false seconds (before
34/50, 5), identity fly 40 false seconds (22). Final, once: LANL identity fly 26 episodes, 19 about
the attack, 7 false (before 10, 4, 6; the failed-users count 45, 33, 12); synthetic identity fly 8
false seconds (94), rules A, B, C, E 2-12 (38-81), D unchanged, queues 87% and 85% (84%, 82%).
A bug caught by the test (13 shared 12's bucket, larger counts one bucket low) was fixed and the
eval re-run before the final runs; LANL eval was identical.
**Where this stands**: the fly now matches the count's precision on LANL final and finds 19 attack
episodes to its 33; both name 2 of 6 incidents. Still missing: the evening incident of eval_1
(count at most 5, sparse) and speed on LANL final (count +4988 s, fly +5503 s).
**Where**: `fine_bucket`, `log_bucket`, `Encoder::fine`, `Encoder::neurons` (detect.rs);
`cluster::fine`; `tools/lanl.py` (`--attacker`, several windows); runs in `data/runs/o20/`.
**Lesson**: two plausible causes (labels, data volume) were cheap to test and wrong; the per-second
trace against the competing detector's own score found the real one in minutes.

### O21. On LANL the coordinator's queue was empty or useless while single flies looked good (P9, partly fixed)
**Symptom**: O20 reported the identity fly at 73% on LANL final, scored per fly. The coordinator's
JSON queue, what an analyst reads, had never been scored on LANL: 0 alerts on eval, and on final 133
alerts with 1 about the red team (1%), 1 of 6 incidents.
**Cause**: rules D and E need two flies to name an entity. This red team shows only in logons, so
only the identity fly sees it; the alerts that did pass were the endpoint and single flies agreeing
about busy computers.
**Fix**: `FLYSOC_ROSTER=identity` (`roster`, `Coordinator::solo`, cluster.rs): only listed flies
fire, and a roster of one raises leads alone, never incidents. Unset, output is byte-identical
(`cluster_final_31`). `tools/attribution.py` no longer crashes on a queue with no catch.
**Results**: eval (chosen on) 17 alerts, 15 about the attack (88%), 2 of 3 incidents. Final, once:
36 alerts, 20 about the attack (56%), 2 of 6, first at +5503 s.
**Rejected**: calibrating on 16 benign hours over four days (`calib_multi.jsonl`): on eval 12
identity episodes, 11 about the attack, +462 s (was 17, 15, +135 s), endpoint 5 false (3).
**Where this stands**: open. 4 of 6 final incidents are still unnamed and 44% of the queue is false.
The roster is chosen per data source by hand; nothing picks it automatically.
**Where**: cluster.rs; runs in `data/runs/o21/`.
**Lesson**: score the output the user actually receives. A per-component metric hid a pipeline
that produced almost nothing useful.

### O22. A longer memory of failed logons did not catch the slow LANL incident (P9, rejected, open)
**Symptom**: with the O21 roster, eval incident `intrusion@1888` is never named: 28 logons over
6004 s, the longest gap 1374 s, too slow for a 15-minute count to add up.
**Evidence for trying it**: offline, distinct failed users per source over 60 minutes, against the
highest value any source reached on `calib_wd` (6), names @1888 at +3292 s and @475 at +0 s, misses
@12982, and no benign source crosses the line. 15 minutes misses @1888. This is a plain count on
three incidents with a threshold from one calibration file, not a fly.
**Tried on eval, identity fly, queue score** (baseline: 17 alerts, 88%, 2 of 3, median +12 s):

| memory of failed users | alerts | about the attack | incidents | median first alert | fly threshold (eval_1) | false seconds (eval_1) |
|---|---|---|---|---|---|---|
| 15 min (current) | 17 | 88% | 2 of 3 | +12 s | 1.3 | 0 |
| 60 min instead | 39 | 72% | 2 of 3 | +1870 s | 2.4 | 64 |
| 15 and 60 min, three codes | 35 | 69% | 2 of 3 | +757 s | 5.0 | 79 |

Both variants name @1888 and lose @12982, which the current fly names at +24 s.
**Cause**: not established. The calibrated threshold rose with each variant, and false seconds
appeared, which fits a longer count making benign traffic look more varied to the fly. No run
isolated that.
**Fix**: none. Both variants were removed; `src/detect.rs` is back to its committed state and the
LANL `eval_1` queue is byte-identical to O21's. The final sets were not run.
**Where**: runs in `data/runs/o22/`.
**Lesson**: a count that separates cleanly offline does not necessarily help once it is an input to
the fly. Test it through the queue before believing it.

### O23. A plain 60-minute failed-logon count beside the fly passed eval and failed final (P9, rejected, open)
**Symptom**: after O22, the count was tried outside the fly: a lead whenever a new failed user took
a source above the highest count any source reached on `calib_wd` (6 users in 60 minutes).
**Results**, identity fly plus the count, queue score:

| | alerts | about the attack | false | incidents | median first alert |
|---|---|---|---|---|---|
| eval, fly alone | 17 | 15 (88%) | 2 | 2 of 3 | +12 s |
| eval, fly + count | 28 | 26 (93%) | 2 | **3 of 3** | +24 s |
| final, fly alone | 36 | 20 (56%) | 16 | 2 of 6 | +5503 s |
| final, fly + count (once) | 49 | 27 (55%) | 22 | **2 of 6** | +5147 s |

On final the count added 13 queue entries, 7 about the attack and 6 false, and named no new
incident. Its false leads include sources C6010, C1089 and C1139.
**Cause**: not established. The 3-of-3 on eval rested on one count alert for `intrusion@1888`, and
the 30- and 120-minute windows both missed that incident, so the eval gain was fragile. The final
incidents were deliberately not inspected, to keep them usable as a test.
**Fix**: none. `FLYSOC_SLOW_COUNT` was removed. Unset, it had left `eval_1` byte-identical to O21.
**Where**: runs in `data/runs/o22/slow_eval_*` and `data/runs/o23/`.
**Lesson**: three eval incidents can make a rule look perfect by one alert. Final has now been used
for O20, O21 and O23, so the LANL final numbers carry some selection across attempts; fresh red-team
days should judge the next candidate.

### O24. On fresh LANL days the identity fly names nothing (P9, open)
**Symptom**: on four days it had never been scored on (`eval_3`-`eval_6`, days 15, 20, 21, 22, the
busiest red-team 4 hours of each), the O21 setup (`FLYSOC_ROSTER=identity`, trained on day 5) queues
**12 alerts, 0 about the red team, 0 of 6 incidents**. The 56% of O21 does not generalise.
**Cause, part known**: 3 of the 6 incidents are a single logon, and in 4 of the 6 (those 3 and a
3-logon incident) every user-source pair had been seen before. A fan-out count cannot see one
logon. Why the fly also misses the two 11-logon incidents is not established. A first-seen check over all
logons since day 1 (`data/runs/o24/edges.py`, output `edges_eval.txt`) finds:

| signal, 16 h of eval | red logons flagged (of 28) | benign logons flagged | incidents touched |
|---|---|---|---|
| new source-destination pair | 5 | 2,244 | 3 of 6 |
| new user-source pair | 5 | 1,104 | 2 of 6 |
| user, source and destination pairs all new | 4 | 52 | 2 of 6 |

The strictest signal would be about 7% precise per flagged logon and still miss 4 of 6 incidents.
Those 4 have no logon with all three pairs new. History here includes the red team's own earlier
logons, as it would in a live system.
**Fix**: none yet. No code changed.
**New sets**: `eval_3`-`eval_6` for choosing. `final_4`-`final_7` (days 26-29, busiest 4 hours each)
were cut and sealed while this entry's scan ran, which stopped before day 23. O25 then used them.
**Where**: runs in `data/runs/o24/`.
**Lesson**: a slice chosen for having an attack says little about the next attack. Before quoting
accuracy on real data, test on days that played no part in any earlier decision.

### O25. A plain logon-relationship detector finds 8 of 10 incidents, at 15% precision (P9, partly fixed)
**Symptom**: O24, the identity fly names 2 of 9 dev incidents and 2 of 10 on the sealed days.
**What the literature suggested**: [Hopper](https://arxiv.org/abs/2105.13442) (Ho et al., USENIX
Security 2021) detects lateral movement from credential switches. A
[re-evaluation of graph detectors](https://arxiv.org/abs/2607.29390) reports about 0.98 AUC and 0.02%
average precision for Euler on LANL (O32), so everything here is judged by queue precision, never AUC.
**Tried on dev** (days 8, 15, 20, 21, 22; 9 incidents): credential switching alone found **0 of 9**
and was dropped. New-relationship bursts found 4 of 9, failed users 4 of 9. Requiring two signals on
one source within an hour gave 4 alerts, 1 false.
**Method**: `tools/lanl_relations.py`, no fly involved. Per source over one hour: logons with all
three pairs new, failed users, new destinations. Two above their lines put the source on a watchlist
until an analyst clears it, and each later successful logon from it is a lead.
**The leak, caught before reporting**: lines first came from days 16-19, later than the day 8 alert
that fills the watchlist. That gave 75% on the sealed days (4 alerts, 1 false, 8 of 10). A live
system cannot know those lines. With lines from red-free days 3-4 (1, 2, 10 instead of 1, 5, 12),
five busy computers outside the red-team labels join the watchlist and stay:

| one queue entry per entity-hour | alerts | about the attack | false | precision | incidents |
|---|---|---|---|---|---|
| dev, identity fly | 12 | 1 | 11 | 8% | 2 of 9 |
| dev, relations | 31 | 4 | 27 | 13% | 7 of 9 |
| **sealed days 26-29, identity fly** | 19 | 2 | 17 | 11% | **2 of 10** |
| **sealed days 26-29, relations** | 20 | 3 | 17 | **15%** | **8 of 10** |

**Where this stands**: recall improved four-fold at the same number of false alerts. Precision is
still low. On the sealed days every alert comes from the watchlist: all 8 caught incidents involve
C17693, listed on day 8, and the 2 missed are C19932 alone. The result therefore rests on the red
team reusing one computer. A red team that changes machines would not be caught this way.
The sealed days were run twice, once with the leaking lines and once with the fixed ones. The
change was made because of the leak and lowered the score. They are no longer unseen.
**Where**: `tools/lanl_relations.py` (`check` self-test); runs in `data/runs/o25/`. Not in the Rust
engine or the flies.
**Lesson**: check where every threshold came from in time. A threshold from the future turned 15%
into 75%.
**Update**: O26 removes these false listings without using future data.

### O26. Warm-up listings caused the false alerts; the detector now lists one machine in 58 days (P9, partly fixed)
**Symptom**: O25's watchlist held five computers outside the red-team labels, and they stayed listed.
**Cause**: the detector was armed from day 0. With almost no history every logon looks new, so busy
computers were listed in the first days, before the lines' own calibration days had even passed.
**Fix** (`tools/lanl_relations.py`): no alert or listing before day 5 (`ARMED_S`), and a signal counts
only above both its line and that source's own highest count so far (`peak`). On days 8, 15, 20-22 arming
alone left 11 false alerts, the baseline alone 18, both together 2.
**Rejected on days 8, 15, 20-22**: watchlist expiry, tested before arming: 1 or 3 days lost incidents (5 of 9), 7 days kept 7 of 9 with 23 false.
Keeping the busiest 1% or 5% of sources off the list changed nothing once the detector was armed.

| one queue entry per entity-hour | detector | alerts | about the attack | false | precision | incidents |
|---|---|---|---|---|---|---|
| days 8, 15, 20-22 (rules chosen here) | identity fly | 12 | 1 | 11 | 8% | 2 of 9 |
| | relations | 6 | 4 | 2 | 67% | 7 of 9 |
| days 12-14 (never scored for this detector) | identity fly | 13 | 2 | 11 | 15% | 2 of 6 |
| | relations | 4 | 4 | 0 | 100% | 6 of 6 |
| days 26-29 (third use) | identity fly | 19 | 2 | 17 | 11% | 2 of 10 |
| | relations | 4 | 3 | 1 | 75% | 8 of 10 |

**Whole dataset, 58 days, 101.7 million remote human logons** (`data/runs/o26/full.txt`): exactly one
computer is ever listed, C17693, on day 8.415. No computer is listed in the 28 days after the last
red-team logon (day 29.6), which no earlier step had read. Of its 812 watchlist leads, 611 are
labelled red-team logons (75%). 629 of the 715 distinct labelled logons come after the listing (88%).
**What these numbers do not show**:
- **One detection.** Every alert in the table names C17693, so the 21 caught incidents are one
  discovery followed over time, not 21 independent catches.
- **1 of 4 red-team sources.** C19932, C22409 and C18025 (32 distinct labelled logons) are never found.
- **Late.** The first red logon from C17693 is on day 1.75, before the detector is armed. It is
  listed 6.7 days after that.
- **Chosen with this machine in view.** Arming and the baseline were picked on days that include its
  listing, so its discovery is not independent evidence. The clean 28 days are.
- The "false" queue entries are hours on C17693 with no labelled logon nearby. LANL labels only
  logons, so some may be the attacker's own activity; they are counted as false.
**Where**: `tools/lanl_relations.py`; runs in `data/runs/o26/`. Also `flysoc relations` (`src/relations.rs`),
same alerts on every scored slice.
**Lesson**: when a result looks perfect, count independent events. Here 100% was one machine.

### O27. Following accounts from the listed machine does not find the other three (P9, rejected)
**Symptom**: O26 finds C17693 but not C19932, C22409 or C18025. All three share an account with
C17693 at some point, so following its accounts to other machines looked like a way to find them.
**Test** (`data/runs/o27/pivot.py`, all 58 days): flag each account-machine pair first seen within a
window around the time the account is tied to C17693 (the listing, or its first later logon there).
There are 4 red account-machine pairs on those three sources. One, U3486 on C22409, never has a
successful logon, so at most 3 can be found.

| rule | accounts followed | pairs flagged | machines | red pairs found |
|---|---|---|---|---|
| 7 days back and forward | 117 | 3,278 | 3,108 | 3 of 4 |
| 3 days back and forward | 117 | 2,212 | 2,174 | 1 of 4 |
| 7 days, accounts on at most 50 machines | 116 | 581 | 490 | 2 of 4 |
| 7 days, accounts on at most 20 machines | 108 | 422 | 371 | 1 of 4 |

**Cause**: accounts on C17693 are ordinary roaming accounts. U1653 alone reaches 3,382 machines, and
U737 and U748 reach 47 and 65, so a new machine for one of them is normal. Best precision is 2 of 581
pairs (0.3%). The account cap was also read with the labels in view, so even that is optimistic.
**Fix**: none. Not added to `tools/lanl_relations.py`.
**Measurement trap**: counted per machine, a first run showed C18025 found in windows that cannot
reach its red logon (day 2.43), because a different, innocent account was new there. Count the exact
labelled pair.
**Lesson**: a shared account links machines but does not implicate them. Account overlap can help an
analyst look around a confirmed machine, but it is not an alert.

### O36. A week on a live network (P12, open)
**Goal**: Phase 12's "done when": FlySOC runs for a week on a live network with alarms and analyst
marks logged. **Built**: `flysoc live` (`cluster.rs` `live`; `Player::push` takes events as they
arrive), `tools/live.py` (Zeek, Windows/Sysmon, local Linux), live marks (`FLYSOC_LIVE_MARKS`,
`MushroomBody::mark_safe`, weights kept in `<marks>.fly`). **Checked**: the holdout through stdin
gives `cluster`'s 447 alerts byte for byte (449 since O38, rechecked); at real speed over 700 s, 48 alerts the same, and a mark
taken within a second (README "Phase 12"). **Waiting on**: a network to run it on, and a recording
of its normal traffic to train on.
**Found while building the Linux source** (`tools/live.py linux`, all fixed):
- Kernel worker threads came out as processes with ever-new names (`kworker/18:2-events`): children
  of `kthreadd` (ppid 2) are now skipped.
- A process born between two listings of `/proc` in one poll was marked seen but never reported:
  `/proc` is now listed once per poll.
- A process that `exec`s keeps its pid (a shell running its last command does this), so tracking
  pids alone missed it, e.g. a 2 s `python3` in a test: processes are tracked as (pid, name).
- Polling every 0.5 s misses processes and TCP sessions shorter than that (a `curl` in the test):
  not fixable without root (auditd, eBPF). Marked `ponytail:` in the code and stated in the README.
**Lesson**: the first equivalence test (240 s) had no alerts in it and passed trivially: a test
of "same output" must include output.

### O29. The neurons the MBONs feed latch or time out; they do not integrate (P9, open)
**Symptom**: Phase 9 asks to replace the hand-written 20 s evidence average (`cluster.rs`
`evidence`, `EVIDENCE_S`) with a circuit from the connectome. 20 s of telemetry is 1 s of fly time,
so that circuit must hold activity for about a second, in proportion to how much input it got.
**Probe** (`cargo test --release memory -- --ignored --nocapture`, `src/main.rs` `downstream_memory`;
output in `data/runs/o29/memory.txt`): the 96 MBONs plus every neuron with at least 20 (1,118
neurons) or 5 (2,510) excitatory synapses from them, all their connections kept, loops included.
The MBONs are driven for 100 ms, then silent. Downstream spikes per 50 ms after the input stops:

| adaptation (mV per spike) | MBONs at 5 Hz | MBONs at 100 Hz |
|---|---|---|
| 0 | about 1,500 per bin, forever | the same |
| 0.5 | about 1,000 per bin for 350 ms, then 0 | the same, 400 ms |
| 1 | 250 ms, then 0 | 200 ms |
| 2 to 10 (the brain's) | under 100 ms | under 100 ms |

**Cause**: the downstream wiring is dense enough to run on its own once kicked, and with this point
neuron model the run is all or nothing. Without adaptation a single weak kick latches it for good.
Adaptation turns that into a timer whose length is set by the adaptation, not by the input: 5 Hz and
100 Hz give the same burst. Of the 300 most MBON-excited neurons, mostly unannotated SMP, SIP and
CRE types, the median gets 11% of its excitatory input from the others, and they inhibit each other
more than they excite. Nothing there sums inputs gradually.
**Fix**: none. The 20 s average stays, documented as a departure (README "Model").
**What could still work**: memory that lives in synapses rather than spikes, such as the MBON-DAN
feedback loops (10 of the 300 neurons the MBONs excite most are DANs), which act through
plasticity. That needs a model of dopamine release, which this simulation leaves out (`detect.rs`
`NOT_SIMULATED`).
**Lesson**: check a circuit's input-output curve before wiring it in. Activity that lasts is not
memory unless it grows with the input.

### O30. Analyst marks cut false alarms, and a mark on a benign machine blinded the fly to the attacker (P10, open)
**What was built** (`FLYSOC_MARKS=<n>`, `cluster.rs` `play_marked`, `detect.rs` `play_marked`): a
simulated analyst reviews new queue entries as they are raised, up to n per run and each machine
once. An entry is real if an event involving the machine in the last 60 s is labelled red team,
else a false alarm. A false alarm is the dopamine signal of training (`MushroomBody::learn`, safe)
for the flies that fired, on that second's Kenyon cells, and they play on with the new weights.
Test: `a_mark_teaches_only_the_marked_fly` (no marks equals plain play; a mark changes only the
marked fly, and quiets it). Off by default; with 0 marks every slice reproduces O24's numbers.
**Chosen on the dev slices** (days 8, 15, 20-22, `FLYSOC_ROSTER=identity`, 10 marks per 4-hour
slice, `data/runs/p10/`). Every variant gave the same queue: 12 entries with 11 false became 9 with
8, still 2 of 9 incidents. They differed in side effects:

| variant | side effect on dev |
|---|---|
| every mark teaches; a real mark restores weights (the training rule) | alarm seconds about benign C1611 rose from 10 to 268: restoring weights made the fly louder for everything sharing those Kenyon cells |
| a false verdict sticks: every later alarm on that machine teaches "safe" | C17693 was marked false in an hour with no labelled logon nearby (LANL labels only logons); its red-labelled alarm seconds fell from 33 to 13 |
| **each machine once, only false alarms teach** (kept) | the same wrong mark cost 33 to 31 |

**Reported once** (10 marks per slice, one queue entry per entity-hour, `tools/lanl_relations.py` scoring):

| slices | marks used | queue | false | precision | incidents |
|---|---|---|---|---|---|
| days 12-14, no marks | 0 | 13 | 11 | 15% | 2 of 6 |
| days 12-14, marks | 12 (2 real) | 12 | 10 | 17% | 2 of 6 |
| days 26-29, no marks | 0 | 19 | 17 | 11% | 2 of 10 |
| days 26-29, marks | 14 (0 real) | 14 | 13 | 7% | **1 of 10** |

Alarm volume falls where marks land: on day 29, 4 marks took the alarm seconds from 283 to 70.
**Symptom**: on day 26 (`final_4`) the analyst marked two benign machines, C5808 and C5787, and the
fly then missed its only catch, C17693 at 1.0-1.2x its threshold about 3 hours later. Phase 10's
done-when asks that a mark on one benign source not blind the fly to an attack from another: this
fails.
**Cause**: the identity fly smells only counts, not names (Phase 9, O16). "This was safe on C5787"
is learned as "this count pattern is safe", for every machine. A marginal catch drops under.
Also, one of the 14 marks on days 26-29 called C17693 a false alarm (`final_5`), because no
labelled logon fell in the minute before. A real analyst would know better; the simulation cannot.
**Fix**: none yet. Marks stay off by default.
**Tried: shards**, so that a mark teaches only the individual smelling the marked machine
(`FLYSOC_SHARDS=1 FLYSOC_REPLICAS=10`, no marks yet, dev slices): the identity fly then names 0 of 9
incidents (3 queue entries, all false), against 2 of 9 for one fly. Its threshold rises to 166
MBON spikes/s, set by the busiest shard, and C17693 never crosses it. Rejected before adding marks.
**Next**: a mark has to attach to one machine, and the identity fly's odour has no machine in it.
Left: a fly that smells the source's name beside the counts (names drowned the counts before, O16),
or a per-machine allowance in the coordinator, which is a suppression list rather than learning.
**Lesson**: learning from a mark generalises exactly as far as the odour does. A fly that cannot
tell machines apart cannot be told that one machine is fine.

## Measured and closed (since Phase 8)

### O31. Dreams of red's attacks made the flies forget their training (P10, rejected)
**What was built** (`FLYSOC_DREAMS=<file>`, `cluster.rs` `build`; `python3 tools/red.py dream <train>
<out> [k]`): after training, every fly replays red's k best evolved intrusions (`data/runs/red8`,
k = 3, no background, 20 minutes apart: 756 events over 3.3 hours) through `detect::play_marked`,
with every second that holds an attack event marked as an attack for the Hige rule (`learn`, not
safe). Idle seconds teach nothing. The dream file is part of the cluster cache key.
**Symptom**: every threshold rose about 24-fold (network fly 30.7 to 736 MBON spikes/s, single fly
39 to 1232). Chosen on the eval set (`cluster_eval_21`-`25`, rule D): look-alikes 23 to 17 of 50,
false seconds 0 to 2, median first alert +87 s to +107 s; the network fly's false seconds fell from
229 to 2. Against red on 20 backgrounds (9201-9220, rule D), mean progress of red's dreamt three
went 0.79 to 0.75, but the unchanged Phase 3 intrusion, which was not dreamt, went **0.40 to 0.70**;
caught 38 to 41 of 80 replays. Reported once on the final set (`cluster_final_31`-`35`, `data/runs/dreams/`):

| final set | caught | median first alert | look-alikes | false seconds |
|---|---|---|---|---|
| rule D, no dreams | 10/10 | +89 s | 20/50 | 2/2549 |
| rule D, dreams | 10/10 | **+524 s** | 21/50 | 0/2549 |
| identity fly, no dreams / dreams | 10/10 / **8/10** | +248 s / +276 s | 15 / 5 | 8 / 3 |
| network fly, no dreams / dreams | 10/10 / 10/10 | +34 s / +48 s | 23 / 20 | 252 / 7 |

Half the intrusions are now caught only after 10 minutes, and the identity fly misses both on
`final_31`.
**Cause**: the Hige rule only weakens. A safe second depresses the output weights of the Kenyon
cells that fired; an attack second pulls weights back toward rest (`LR_RECOVER`) and every marked
second applies `RECOVERY` to every synapse. Measured (O33, `data/runs/o33/diag.txt`): summed output
weight went from 66.4% to 85.3% of rest, so the dreams undid 56% of the learned depression, on
152,331 of 311,305 synapses. (An earlier version of this entry said 78%, from 1 - 0.998^756; that
was arithmetic, not a measurement.) Dreams are forgetting: the flies grow louder everywhere,
thresholds are recalibrated on calm traffic to match, and what was learned to be harmless is no
longer quieter than the rest. The quieter network fly is a side effect of the higher threshold,
not of learning attacks. Rehearsing attacks needs a rule that raises a weight above rest, and
four such rules already changed nothing (E10).
**Fix**: none. Dreams stay off; the code stays so the measurement can be rerun.
**Note on test data**: the dreams are red's genomes that the duel then plays, on fresh backgrounds
and hosts. Even with that advantage they did not help.
**Lesson**: with a depression-only rule, an "attack" label can only undo; check what a label can
do to the weights before rehearsing with it.

### O18. Flies voted on alarms with nothing behind them (P11)
**Symptom**: on LANL, the DNS fly raised 25 alarm episodes on the eval slices and 72 on the final
ones, none about the attack. Phase 11's explanations said why for every one: *no fan-out behind
C1936 (count 1): the fly reacted to the event itself*. LANL's DNS records name computers, not
domains, so names-per-domain is always 1 and the fly reacts to unfamiliar computer pairs.
**Cause**: a fly fired whenever its evidence passed its threshold, whatever drove it. On a big
network novelty alone keeps a fly near threshold.
**Fix**: the coordinator counts a fly as firing only if the count behind its suspects is at least
2 (`fan_out` in `cluster.rs`, `Coordinator::second`'s `fan`); the evidence keeps accumulating, so
the fly fires at once when fan-out appears. Chosen on eval: no attack episode lost on either eval
set, the 25 DNS episodes gone, rules D and E unchanged to the second. Reported on the final sets:
LANL false episodes 156 to 82 (DNS 72 to 0; identity 12/5/7 to 10/4/6 episodes/attack/false);
synthetic final rule D and E unchanged, queue precision D 75% to 84%, E 75% to 82%; holdout
unchanged. Raw runs: `data/runs/p11g/`, `p11f/`.
**Lesson**: an explanation is also a measurement. Reading why each false alarm fired found a
rule in one pass that four rounds of tuning the circuit had not.

### M12. Explanations named a cause the fly had not been asked about (P11)
**Symptom**: Phase 11's sentences ("9 distinct users failed to log in from C17693") read as the
fly's reason, but they come from FlySOC's history bookkeeping: the most extreme count among the
fly's recent events. Phase 9's probe had shown a fly can fire for something else (names) while the
count beside it is high.
**Fix**: say so (README "Who says what"), and ask the fly: `FLYSOC_VERIFY=1` replays the 120 s
before an alarm with and without the suspect's events (history primed with the 15 minutes before)
and reports whether the fly still fires (`cluster::verify`). Final sets: the identity fly is
confirmed in 25 of 27 synthetic episodes and 7 of 10 on LANL; the endpoint fly in 11 of 18 and 24
of 44.
**Tried**: demoting unconfirmed cluster alerts. Unconfirmed per-fly episodes are mostly false
(synthetic eval 8 of 9, final 13 of 17), but in the queue the 4 demoted rule D entries were all
about intrusions (93% to 92%): corroboration already fixes the entity. Not adopted.
**Lesson**: a confirmation tests the cause, not the intent. On LANL 50 of 52 confirmed episodes
are false: the fly really did fire because a server started 109 processes; that server is busy,
not compromised.

### O32. Under a published fair protocol, the relationship detector scores AP 41% where Argus scores 0.09% (P8, measured)
**Why**: our LANL numbers (queue entries, incidents named) cannot be compared with anyone's. Larroche
(ANSSI, arXiv 2607.29390, 2026) re-ran graph lateral-movement detectors under one protocol and their
published precision collapsed: Argus AP 32.27% to 0.09 ± 0.04%, Euler 5.23% to 0.02%, Pikachu to
0.00% (AUC 98.44, 97.97, 78.28).
**What was built**: `flysoc fair <auth.txt> <redteam.txt>` (`relations.rs` `fair`) applies that
protocol as their `cl-anssi/LMDEval` `extract_lanl.py` does: every LogOn with source != destination,
any account, any result; malicious if (time, destination user, source, destination) is in
redteam.txt; scored per event after the first 41 hours, over all 58 days. It finds the paper's 702
malicious events exactly. The relationship detector reads the events in order; an event's score is
the number of its source's signals that counted in the last hour, plus 4 if the source is listed
(`suspicion`, fixed before the first run). AP and AUC come from counts per score (`ap_auc`, ties as
one threshold; test `ap_auc_by_hand`). A never-seen (source, destination) pair is scored beside it.
**Result** (`data/runs/fair/`, one deterministic run each, about 6 minutes for 1.05 billion lines):

| detector, per event, days 1.7-58 | AP | AUC |
|---|---|---|
| relationship detector, learning from human accounts (as built, O25) | **41.1%** | 0.952 |
| relationship detector, learning from every account | 1.94% | 0.952 |
| never-seen (source, destination) | 0.017% | 0.705 |
| Argus / Euler / Pikachu (Larroche, not re-run here) | 0.09% / 0.02% / 0.00% | 0.984 / 0.980 / 0.783 |

**What the 41% is**: one discovery. The detector lists C17693 on day 8.42, and from then on its 1,356
logons score 4-7: 616 malicious, 740 benign (45%). The 86 malicious events before that score 0-1,
tied with 358.8 million benign ones, which is why AUC is below Argus's. The other three red sources
are never listed (O26, O27). Learning from machine and anonymous accounts lists 30 more machines, 20
of them within 2.5 days of arming (machine accounts' first logons look like new relationships),
and AP falls to 1.94%.
**Caveats**: the detector's lines, warm-up and human-account filter were chosen on LANL days with the
red-team labels visible (O25-O27); the score formula was fixed before this run and nothing was tuned
on it. The graph detectors were designed on LANL too, with their original papers' settings. LANL
holds one intrusion, so this is one success, not a rate. Larroche's numbers are averages of 10 runs
we did not repeat.
**Lesson**: a protocol is a measurement instrument. On the same events, the same labels and the same
metric, a 4-rule detector with a watchlist beats published graph learners by 400x in AP; under each
paper's own protocol, the same graph learners looked 300x better than they are.

### O33. Dreams by the timing rule beat red, cost the eval set, and stay off (P10, measured)
**What was built** (`FLYSOC_DREAM_CAP=<c>` with `FLYSOC_DREAMS`; `MushroomBody::dreaming`,
`detect.rs` `learn`): while dreaming there is no drift toward rest, and an attack second pulls
the active cells' weights toward c x rest instead of rest. That is the timing rule: dopamine
*before* an odour potentiates (Handler et al. 2019, Cell; used on the same FlyWire + Shiu LIF model
by Asis 2026), bounded at 1.8 x rest as there. c = 1.8 was fixed from the papers, not tuned. Test:
`a_dream_strengthens_what_it_smells_and_forgets_nothing`.
**Proved** (Lean, `train_and_dream_bounded`): training and dream seconds in any order keep every
weight in (0, c x rest]. The old bound (0, rest] holds for training only.
**Diagnostic** (`data/runs/o33/diag.txt`): summed output weight 66.4% to 79.4% of rest, 70,757
synapses moved (O31 rule: 85.3%, 152,331). Thresholds rose about as much as O31's (network fly
30.7 to 823 MBON spikes/s; O31 736): the attack cells now fire louder than anything calm.
**Against red** (rule D, backgrounds 9201-9220, mean progress, lower is better):

| genomes | no dreams | timing dreams |
|---|---|---|
| red's dreamt top 3 + Phase 3 baseline | [0.85, 0.72, 0.79, 0.40], caught 38/80 | [0.48, 0.56, 0.59, 0.56], 64/80 |
| red8 genomes 4-8, not dreamt (near-clones) + baseline | mean 0.89, baseline 0.40, 38/120 | mean 0.47, baseline 0.56, 99/120 |
| 5 random genomes in the ATT&CK bounds (seed 33, fixed before running) | [0.67, 0.76, 0.13, 0.98, 0.64], 58/100 | [0.32, 0.25, 0.22, 0.74, 0.41], 95/100 |

Generalises beyond the dreamt genomes, except the fast Phase 3 intrusion, which gets further every
time (0.40 to 0.56; O31: 0.70).
**Eval set** (`cluster_eval_21`-`25`, rule D): all 10 caught either way; median first alert +87 s to
+100 s, look-alikes 23 to 30 of 50, false seconds 0 to 5. Worse on all three, so it stays off.
**Final set, reported once** (`cluster_final_31`-`35`, `data/runs/o33/final.txt`; no-dream numbers
from `data/runs/dreams/final.txt`):

| final set | caught | median first alert | look-alikes | false seconds |
|---|---|---|---|---|
| rule D, no dreams | 10/10 | +89 s | 20/50 | 2/2549 |
| rule D, timing dreams | 10/10 | +150 s | 27/50 | 1/2549 |
| identity fly, no dreams / timing | 10/10 / **9/10** | +248 s / +284 s | 15 / 7 | 8 / 4 |
| network fly, no dreams / timing | 10/10 / 10/10 | +34 s / +43 s | 23 / 19 | 252 / 3 |

**Cause**: red's duel scores an attack by how far it gets before rule D fires; the dreams make red's
kind of slow, spread-out stages loud, so they are cut short. The calibration then raises every
threshold to match, and the opening seconds of an intrusion that do not look like red's dreams
(and the fast baseline) now sit further below it.
**Fix**: none adopted. `FLYSOC_DREAM_CAP` stays as an opt-in knob for a deployment that cares more
about stopping slow attacks than about the first alert.
**Note on test data**: the duel backgrounds are fresh, the random genomes were drawn after the rule
was fixed. The eval and final sets are the same ones used for O31.
**Lesson**: two benchmarks, two verdicts. The duel measures how far an attacker gets, the scorecard
how soon the first alert comes; a rule can move them in opposite directions, so report both.

### O35. Inside the network, the flies with names alarm through names, and a right alarm looks like a wrong one (P6, measured)
**Question**: Phase 11's sentences say why a fly fired from FlySOC's bookkeeping, and O16 inferred from
the outside that names drown counts on LANL. What carries an alarm inside the network?
**Built**: `flysoc path` (`cluster.rs` `path`): at each new alarm episode the fly's MBON drive over
the last 60 s (weighted like the 20 s evidence average) is handed back to Kenyon cells by w x
(`MushroomBody::kc_drive`), to ALPNs and receptors by synapses x spikes (`detect::credit`, test
`credit_flows_back_in_proportion_and_is_conserved`), and to the event components on each glomerulus
(`Encoder::glomeruli`, split out of `neurons`; the encoding tests still pin every odour).
`FLYSOC_PATH_IMAGES` draws it (`view::path_image`, `docs/paths.png`).
**Checks**: the count-only identity fly traces to 100% counts in every episode, as it must; all of
the drive reaches the receptors in every run; the identity fly's 26 LANL final episodes and the
single fly's 33 are the published counts.
**Result** (`data/runs/p6/`, `tools/paths.py`; synthetic final set and LANL `final_1`-`3`, once):
every fly that smells names alarms 58-85% through them (network fly 36% counts, `src` 40%; endpoint
23%; DNS 42%; single fly 36%). On LANL the endpoint fly's 42 episodes run 82% through host and process
names. Attack and other episodes differ by at most 7 points in every fly. Half an identity-fly alarm
runs through ~2% of the 5,177 Kenyon cells, a name-smelling fly's through 9-21%.
**Meaning**: O16 seen from inside, and a limit on explanations: the path says what carried an alarm,
not whether it was right. Moving more flies to counts (Phase 9 did it for identity) is the lever the
trace points at; the network fly needs its names to tell the scanner from an attacker.
**Caveat**: proportional attribution ignores inhibition and spike timing; it is not a
counterfactual. "Attack" means an intrusion event in the last 60 s, not that the fly named it.
**Live**: `watch` lights the same trace for red flies (P key, `FLYSOC_WATCH_PATH`; `Paths` in
`cluster.rs`, `path_glow` in `view.wgsl`, `docs/watch_path.png`). The shader's local `glow` would
have shadowed a buffer of that name, so the buffer is `path_glow`.
**Tooling note**: the first run was stopped after a rebuild changed the binary mid-loop (D4's trap):
everything reported comes from one binary, rerun from scratch.

### O37. The endpoint fly on counts only, after Phases 9-11: names every intrusion, alarms 24x longer (P6 follow-up, measured, not adopted)
**Question**: O35 points at counts as the lever, and LANL's endpoint fly alarms 82% through names.
O16's test of this (endpoint and identity both on counts) predates the fine count scale and the
leads. Does it pay now?
**Run** (`data/runs/o37/run.sh`; eval sets only: LANL `eval_1`-`2` with `calib_wd`, synthetic
`cluster_eval_21`-`25`; arms: today's default against `FLYSOC_HISTORY_ONLY=identity,endpoint`).
**Result**:

| eval, summed | default | endpoint on counts |
|---|---|---|
| synthetic, endpoint fly: intrusions caught | 5/10 | 10/10 |
| synthetic, endpoint fly: false alert seconds | 20 of 2,809 | 485 of 2,809 |
| synthetic, endpoint fly: median first naming | +260 s (2 named) | +472 s (10 named) |
| synthetic, rule D | 10/10, 23/50, 0 false s | unchanged |
| synthetic, rule E | 10/10, 35/50, 16 false s | 10/10, 35/50, 32 false s |
| LANL, endpoint fly: false alert seconds | 33 of 7,419 | 8 of 7,419 |
| LANL, identity fly and rules D/E | | unchanged |

**Decision**: not adopted, so the final sets were not run. On counts the endpoint fly names every
synthetic intrusion, but 3-4 minutes later than the network, single and identity flies already do,
and it alarms 24x longer on the background; rule E's false seconds double. On LANL it is quieter
but still names nothing. Rule D does not move either way.
**Lesson**: a fly that names what others already name, later, adds only noise. The lever O35 points
at is real for a fly whose signal is a count (identity); the endpoint fly's attack signal is which
process ran, and that is a name.

### O38. Rule F: a fly naming the same source in a second episode stops red's slow attacks, at a cost in queue precision (P4, adopted)
**Question**: red's best against today's flies (O13) sprays 6 accounts after a 21-minute scan and
reaches 0.67 under leads. O13 proposed linking stages in kill-chain order.
**Diagnosis** (backgrounds 9301-9302, `data/runs/o38/g1_*`, used only for this): the identity fly
fires only once the spray starts (+1,573 s and +1,553 s), when rule E already catches it, so
ordering stages gains nothing. During the scan the network fly names the attacker in short
separate episodes (247, 358, 497 s into one run; 646, 802 s in the other); its benign alarms on
those backgrounds came as one burst in the first minute.
**Built**: rule F (`Rule::Persistent`, `Coordinator::episodes`, `persist_s`): rule E, or a
specialist naming, as its top suspect, an entity it named in an earlier episode (60 s apart,
`EPISODE_S`) within `persist_s`. One fly is enough, so Lean's `alert_corroborated` does not cover
it. Test `rule_f_needs_a_second_episode_about_the_same_suspect_within_the_window`.
**Chosen on eval** (`data/runs/o38/p*`, scorecards; LANL eval_1-2 with calib_wd, synthetic eval):

| eval | rule E | F, 600 s | F, 900 s | F, 1800 s |
|---|---|---|---|---|
| LANL incidents caught, no roster | 0 of 3 | 2 of 3, 0 false s | the same | the same |
| synthetic: median first alert | +72 s | +66 s | +66 s | +54 s |
| synthetic: look-alikes | 35/50 | 38/50 | 39/50 | 40/50 |
| synthetic: false alert seconds | 16 | 49 | 49 | 52 |

The window hardly matters; 600 s is the quietest. (Medians corrected in O39: this row first read
+75, +69, +69, +62 s, with rule E's final median in its eval column and a miscount for F.) Against red's 3 best and the baseline on 20 new
backgrounds (9401-9420, `duel3.py`, all three rules from one run each, `fresh.txt`):

| red's genome | rule D | rule E | rule F |
|---|---|---|---|
| #1 spray of 6 accounts | 0.82 | 0.52 | **0.12** |
| #2 15-minute spray of 15 | 0.89 | 0.73 | **0.10** |
| #3 spray of 8 | 0.84 | 0.33 | **0.10** |
| unchanged Phase 3 intrusion | 0.38 | 0.20 | **0.14** |
| caught, of 80 | 32 | 63 | **80** |

On these backgrounds rule E holds red's #1 to 0.52 and lets #2 reach 0.73; on 9101-9120 it was
0.67 and 0.44 (O13): with 20 backgrounds, per-genome numbers move by about 0.2.
**Decision**: rule F became the lead tier (`LEAD`), on the eval sets and red; the queue cost had not
been measured on eval, only the scorecard. (O39 scored it there: 96 alerts at 67%, E's 71 at 86%.
The cost was visible on eval; it was not looked at.)
**Reported once** (`data/runs/o38/`, `final.sh`; D and E reproduce their published numbers exactly):

| final | rule E | rule F |
|---|---|---|
| synthetic: caught, median first alert, within 2 min | 10/10, +75 s, 9 | 10/10, **+40 s**, 9 |
| synthetic: look-alikes, false alert seconds | 26/50, 2 | 34/50, 2 |
| synthetic queue, incidents + leads | 66 alerts, 85% | **94 alerts, 65%** (32 about nothing, 1 scanner) |
| holdout queue | 8 alerts, 100% | 10 alerts, 80% |
| LANL days 12-14 queue, no roster (rule D alone: 133, 1%, 1 of 6) | | 168 alerts, 10%, **3 of 6** |
| LANL days 26-29 queue, no roster (rule D alone: 0 alerts) | | 42 alerts, 2%, 1 of 10 |

**What it means**: persistence is the signal red's slow attacks leave, and F catches every replay,
mostly during the scan. The price is a noisier lead tier: on the synthetic final set a third of the
leads are about nothing, against one in seven for rule E. On LANL without a roster F names more
incidents than any earlier fly setup (3 of 6 on days 12-14; the identity roster named 2), but in a
queue that is 90% false. The LANL final slices have been used before (O20, O21, O23, O24-O26), so
they are not unseen. Incidents (rule D) are unchanged.
**Red against F** (`data/runs/red10/`, 6 generations of 8 with `FLYSOC_RULE="cluster F
E|persistent"`, then `duel3.py` on 9501-9520, `fresh.txt`): best 0.21 on training backgrounds;
the top 3 dropped the slow scan (2-minute scan, 15 accounts). On new backgrounds rule F holds them
to 0.15/0.16/0.18 (baseline 0.17), rule E 0.22 each (baseline 0.23), rule D 0.38/0.34/0.32 (0.45);
80/80 caught under E and F, 72/80 under D. No gap found in 48 genomes; not a proof.
**Precision**: fixed by O39 (rule G). The fix named here before, F's leads only for a source and
not a busy server, would have changed nothing: F names a fly's first suspect, always the source or
host.
**Where**: `cluster.rs` (`Rule::Persistent`, `LEAD`, `Coordinator::second`); `tools/attribution.py`
labels the lead tier; runs in `data/runs/o38/`.
**Lesson**: look at what the attack actually does to each fly before building the rule the plan
names. The planned kill-chain link would have added nothing; one diagnostic run showed what would.

### O39. Rule G: a persistent lead needs a rising count; F's queue precision back, red still held (P4, adopted)

**Symptom**: rule F (O38) cost the synthetic final lead queue 85% → 65% precision. Scored on the
eval set (`data/runs/o39/leadF_*`; O38's eval JSON had been written with LEAD = E, so it is E's queue):
F 96 alerts, 64 about an intrusion (67%); E 71 at 86%; rule D 44 at 91%.
**Cause**: of F's 28 eval queue entries about nothing, about 17 are the DNS fly on hosts that look
up 30 names under one domain, and about 8 name the real attacker 100-450 s after its intrusion
ended (`nothing.py`). Its ordinary traffic still carries the 15-minute count of the scan or spray,
so the fly fires again, but the count does not grow. Red's slow stages add ports or accounts
between episodes. (The fix O38 named, sources only, would have done nothing: F already names the
first suspect, the source or host; the two eval leads naming a server came from rule E.)
**Fix**: rule G (`Rule::Escalating`, "G E|escalating"): F, only if the highest count behind the
suspect in this episode is above the previous episode's. The coordinator now gets each fly's count
instead of a fan-out flag (`count`, the gate is `count >= 2` as before), and keeps each episode's
highest count. Test `rules_f_and_g_need_a_second_episode_about_the_same_suspect_within_the_window`.
Scorecards of D, E and F reproduce O38's exactly.
**Chosen on eval** (`run.sh`, synthetic eval 21-25, LANL eval 1-2 with calib_wd):

| eval | rule E | rule F | rule G |
|---|---|---|---|
| synthetic queue, incidents + leads | 71 alerts, 86% | 96 alerts, 67% | **73 alerts, 85%** |
| synthetic: median first alert, look-alikes, false s | +72 s, 35/50, 16 | +66 s, 38/50, 49 | +72 s, 35/50, 16 |
| LANL queue, no roster | 0 alerts, 0 of 3 | 12 alerts, 100%, 2 of 3 | **5 alerts, 100%, 2 of 3** |

and on red's best 3 plus the baseline on new backgrounds (`duel4.py`, `fresh.txt`):

| replays | D | E | F | G |
|---|---|---|---|---|
| red9 (slow, against E), 9601-9620 | 0.84 / 0.83 / 0.79, base 0.40 | 0.51 / 0.51 / 0.32, 0.21 | 0.09 / 0.11 / 0.11, 0.14 | **0.12 / 0.11 / 0.12, 0.14** |
| caught, of 80 | 37 | 71 | 80 | **80** |
| red10 (against F), 9621-9640 | 0.40 / 0.52 / 0.40, 0.32 | 0.20 / 0.22 / 0.20, 0.20 | 0.14 / 0.17 / 0.12, 0.19 | **0.14 / 0.17 / 0.12, 0.19** |
| caught, of 80 | 64 | 80 | 80 | **80** |

**Decision**: G became the lead tier, before any final set was run.
**Reported once** (`final.sh`; D, E and F reproduce O38's numbers):

| final | rule E | rule F | rule G |
|---|---|---|---|
| synthetic: caught, median first alert, within 2 min | 10/10, +75 s, 9 | 10/10, +40 s, 9 | 10/10, **+44 s**, 9 |
| synthetic: look-alikes, false alert seconds | 26/50, 2 | 34/50, 2 | 29/50, 2 |
| synthetic queue, incidents + leads | 66 alerts, 85% | 94 alerts, 65% | **67 alerts, 85%** (9 about nothing, 1 scanner) |
| holdout queue | 8 alerts, 100% | 10 alerts, 80% | 8 alerts, 100% |
| LANL days 12-14 queue, no roster (D: 133, 1%, 1 of 6) | | 168 alerts, 10%, 3 of 6 | 148 alerts, 4%, 3 of 6 |
| LANL days 26-29 queue, no roster (D: 0 alerts) | | 42 alerts, 2%, 1 of 10 | 19 alerts, 0%, 0 of 10 |

Holdout through `flysoc live`: 447 alerts, byte-identical to `cluster` (449 under F).
**What it means**: on synthetic data G keeps nearly all of F's speed (+44 s against +40 s) at E's
queue precision. On LANL it is mixed: the same 3 of 6 incidents named on days 12-14 with 20 fewer
alerts, but 10 fewer of them about the red team (6 against 16), and days 26-29 lose F's one
incident (0 of 10) while the false entries halve (19 against 41). Those slices were used before
(O20-O26), so they are not unseen.
**Open**: red has not evolved against G. A slow attack that keeps its count flat between episodes
(the same ports again) would pass G as an echo, but then it learns nothing new.
**Where**: `cluster.rs` (`Rule::Escalating`, `LEAD`, `Coordinator::second`, `count`);
`tools/attribution.py` labels the lead tier; runs in `data/runs/o39/`.
**Lesson**: score every tier the analyst sees on the eval set before choosing, not only the
scorecard. F's queue cost was there on eval; O38 never computed it.

### O40. Alert fatigue: false cases per 8-hour shift, with recall (P8, open)

**Symptom**: on LANL the queue holds about 5 false entries an hour (12 an hour on days 12-14,
34 an hour on the slice `final_3` alone, 1.2 on days 26-29), and most of what it holds is false.
**Budget**: at most 1 false case per 8-hour shift, never reported without recall.
**Definitions** (`tools/fatigue.py`, written before any result): a *case* is alerts linked the
coordinator's way (an alert joins the first open case, last alert at most 600 s ago, that holds
anything it names); a case is *true* if any of its alerts is about an intrusion (its entity takes part
in it, from the intrusion's first event to 60 s after its last), else *false*. *Recall* is the
intrusions with at least one alert about them. A *shift* is 8 hours of telemetry. Scored for
incidents (rule D), leads (rule G) and both together, per fly and against plain counts
(`tools/baselines.py`) and the relationship detector; 95% intervals are exact Poisson (Garwood).
Recall at the budget: the lowest threshold scale (`FLYSOC_THRESHOLD_SCALE`, an evaluation knob,
default 1; for single detectors applied afterwards from each alarm's strength) at which the eval
set has at most 1 false case per shift. The scorer reproduces the coordinator's case ids exactly
on 12 files (rule G's synthetic eval and LANL final runs of O39).
**LANL attack scoring**: LANL labels logons only, so the endpoint and DNS flies cannot be scored
for attacks there; their alarm volume is reported, not their recall. Rules D and G are scored with
all flies and without those two (`FLYSOC_ROSTER=network,identity,single fly`).
**Removal rule** (for the ablation that follows, written before it): a component (fly, rule, tier)
goes if a simpler one (fewer flies, a plain count, the relationship detector) catches the same eval
incidents with no more false cases per shift.
**Pre-registered final days, false cases only**: every LANL day with red-team events (1, 2, 5-9,
12-15, 20-22, 26-29) has been used for training, calibration, eval or final, so no unseen day can
measure recall; OpTC stays for one blind run at the end (O34). Days 10, 11, 17, 18, 19, 23, 24,
25, 30, 31, 32, 33, 34 and 35 (no red-team event on any; first written as "all four sources", which is wrong, see O42)
have never been played to a fly. Earlier touches: days 10 and 11 had their logon rate counted
(M11, weekends), days 17-19 gave the relationship detector's lines a try (O25), and the
relationship detector has run over all 58 days (O26, O32), so for it no day is unseen. Each day is
scored whole, 3 shifts, weekdays and weekends apart (weekends: 10, 11, 17, 18, 24, 25, 31, 32, by M11's 7-day pattern, to be checked when the days are cut).
**Results, step 1** (eval sets, all slices; `data/runs/o40/table.md`). Synthetic eval is 5 files,
0.42 shifts, 10 intrusions. LANL eval is `eval_1`-`eval_6`, 3.00 shifts, 9 incidents. Rules ran at
threshold scales 1, 1.5, 2, 3, 5 and 8. Single detectors were scaled afterwards, by 1.08 per step.

| detector | synthetic false cases per shift (95%) | synthetic recall (at budget) | LANL false cases per shift (95%) | LANL recall (at budget) |
|---|---|---|---|---|
| rule D (incidents) | 0.0 (0.0-8.9), 0 of 7 | 10/10 (10/10) | 0.0 (0.0-1.2), 0 cases | 0/9 |
| rule G (leads) | 4.8 (0.6-17.3), 2 of 11 | 10/10 (10/10 at x1.5) | 4.3 (2.3-7.4), 13 of 17 | 2/9 (2/9 at x1.5) |
| D + G | 0.0 (0.0-8.9), 0 of 7 | 10/10 | 4.3 (2.3-7.4) | 2/9 |
| D + G without endpoint, DNS | - | - | 0.0 (0.0-1.2), 0 of 4 | 2/9 (2/9) |
| endpoint fly | 141.6, 59 of 62 | 2/10 (0/10) | 215.3 (199.0-232.6), 646 cases | volume only |
| identity fly | 2.4 (0.1-13.4) | 10/10 (10/10) | 3.3 (1.6-6.1) | 2/9 (1/9) |
| plain count: failed users | 0.0 (0.0-8.9) | 10/10 (10/10) | 1.7 (0.5-3.9) | 3/9 (1/9) |
| plain count: processes | 0.0 (0.0-8.9), 0 of 20 | 10/10 (10/10) | 14.3 (10.4-19.3) | 0/9 (0/9) |
| relationship detector (dev here) | - | - | 30.7 (24.7-37.6), 92 of 105 | 7/9 (no knob) |

What the results say:

- **LANL false cases come from the endpoint fly.** With all flies, all 13 of rule G's false LANL
  cases involve it. Without the endpoint and DNS flies, G catches the same 2 incidents (eval_1
  @12982, eval_2 @475) with 0 false cases.
- **The network and single flies never fire on the LANL eval slices** at the `calib_wd`
  thresholds. The binary's own scorecard agrees, so rule D has no LANL cases.
- **Synthetic eval cannot show that the budget is met.** With 0.42 shifts, 0 false cases still
  allows up to 8.9 per shift (95%). On LANL, 0 allows up to 1.2.
- **Plain counts match the rules on synthetic eval.** Failed users, users and processes catch
  10/10 with 0 false cases, as rule D does. On synthetic, the processes count also has 0 false
  entries, against rule D's 9.6.
- **The relationship detector has the best LANL recall**, 7/9, but at 31 false cases per shift.
  Its rules were chosen on these slices.

**Caveats**:
- Synthetic cases merge through the 5 shared servers, so the false-entries column is also given.
- Single-detector strengths after the fact come from 0.1-rounded fly-log values.
- No model has changed yet.

**Where**: `tools/fatigue.py`, `FLYSOC_THRESHOLD_SCALE` in `Coordinator::new`, the strength
column of `tools/baselines.py`; runs in `data/runs/o40/` (`run.sh`, `table.py`, `table.md`).

### O41. Does the fly's wiring matter? Null connectomes, lesions, chance alerts (P8, done; wiring answered by O45)
**Why**: on synthetic eval plain counts match rule D (10/10, 0 false cases, O40), so a reviewer's
first question is whether a random network of the same size, run the same way, does as well.
Nothing so far compared the FlyWire wiring with anything but other detectors.
**Design, written before any null run** (`tools/null_fly.py`; the same simulator, training,
calibration, eval slices, threshold scales 1, 1.5, 2, 3 and scorer, `tools/fatigue.py`, as O40; only
`FLYSOC_FLY` changes):
- *rewire*: every synapse keeps its presynaptic neuron and signed weight; its postsynaptic neuron
  is permuted among synapses with the same (pre cell class, post cell class). Every neuron keeps
  its in- and out-degree, every class pair its synapse count, so the circuit's layers
  (`detect.rs` LAYERS) and which connections survive its forward cut stay the same; who connects
  to whom inside them is random. Seeds 1, 2, 3.
- *shuffle*: the same permutation among all synapses with both ends in the simulated circuit,
  class pairs ignored: degrees kept, layer structure gone. Seeds 1, 2, 3.
- *lesions*: the outgoing synapses of APL (the Kenyon cells' feedback inhibition), of the antennal
  lobe's local neurons (ALLN) and of the lateral horn (LHLN, LHCENT) removed, one at a time.
- *chance*: each detector's own alerts, with their entities kept and their times drawn uniformly over
  the file, 100 draws: volume without timing.
In real flies projection neuron to Kenyon cell wiring is itself close to random (Caron et al.
2013), so *rewire* may well change nothing; *shuffle* tests the layers.
**Pre-registered reading**, on rule D + G (all flies; on LANL also without the endpoint and DNS
flies) at threshold scale 1 and at the budget: the wiring "is not shown to matter" if a null's mean
over seeds is within the real connectome's 95% interval on false cases per shift and catches at
least the same eval incidents, on both networks. A lesion "matters" if it loses an incident or adds false cases
beyond that interval. Eval sets only; whichever way it comes out, it is reported.
**Cache**: the trained-cluster cache was keyed on training file, calibration file and binary but not
on the connectome, so a null connectome with as many plastic synapses would have loaded the real
one's trained weights. Fixed before any null run: `FLYSOC_FLY`'s file is in the key (`cluster.rs`
`build`).
**First run, stopped 2026-12-20 01:37**: every null and lesion job failed at load
(`data/null/<name>.json: No such file`), because `Fly::load` reads neuron names from a `.json` next
to the `.bin` and `tools/null_fly.py` wrote only the `.bin`. The 9 name files are now copies of
`data/fly.json`. The real-connectome and fly-removal jobs ran, and the real one reproduces O40
byte for byte on `syn_21` and `lanl_1` at x1. That shows the cache-key rebuild changed nothing.
Resume: `P=8 data/runs/o41/run.sh` (finished jobs are skipped).

**Results** (eval sets, `data/runs/o41/table.md`; rule D + G at x1, false cases per shift, then
recall; "same two" are the real connectome's LANL incidents, eval_1 @12982 and eval_2 @475, "other
two" are eval_3 @1641 and @8383):

| connectome | synthetic | LANL, all flies | at budget | LANL without endpoint, DNS | at budget | LANL incidents |
|---|---|---|---|---|---|---|
| real | 0.0, 10/10 | 4.3 (2.3-7.4), 2/9 | 2/9 | 0.0 (0.0-1.2), 2/9 | 2/9 | same two |
| rewire 1 | 0.0, 10/10 | 5.3, 4/9 | 1/9 | 1.0, 4/9 | 1/9 | same two + other two |
| rewire 2 | 0.0, 10/10 | 6.7, 4/9 | 1/9 | 1.0, 4/9 | 1/9 | same two + other two |
| rewire 3 | 0.0, 10/10 | 8.3, 3/9 | 2/9 | 1.3, 3/9 | 2/9 | eval_2 @475 + other two |
| shuffle 1, 2, 3 | 0.0, 10/10 | 13.3, 14.7, 13.0, 2/9 | 0/9 | 0.7, 0.7, 0.7, 2/9 | 2/9 | other two only |
| lesion APL | 0.0, 10/10 | 8.0, 2/9 | 0/9 | 0.7, 2/9 | 2/9 | other two only |
| lesion ALLN | 0.0, 10/10 | 0.0, 2/9 | 2/9 | 0.0, 2/9 | 2/9 | same two |
| lesion lateral horn | 2.4, 10/10 | 2.0, 2/9 | 2/9 | 0.0, 2/9 | 2/9 | same two |

**Correction (O45)**: the "at budget" 1/9 of rewire 1 and 2 without endpoint and DNS is a rounding
error: 3 false cases in 3 shifts came out as 1.0003 per shift. Counted in cases both stay at 4/9.

Verdicts by the pre-registered reading:
- **Shuffle: fails, so the class-to-class structure matters here.** Its mean of 13.7 false cases per
  shift is outside the real 2.3-7.4, and all three seeds lose both of the real connectome's
  incidents. They catch two others, so the equal count (2/9) hides a complete swap.
- **Rewire: the condition for "not shown to matter" is not fully met, and no benefit of the real
  wiring is shown either.** Mean false cases (6.8; 1.1 without endpoint and DNS) are inside the real
  intervals, but seed 3 loses eval_1 @12982, and at the budget two seeds catch 1/9 against 2/9. At x1
  all three catch more than the real one (3-4 of 9). Three seeds and 9 incidents cannot settle it.
- **Lesions**: APL matters (loses both incidents, 8.0 false cases). ALLN and the lateral horn do not.
  Without ALLN the false cases fall from 13 to 0; seen on eval only, so a lead, not a result.
- **Synthetic eval separates none of the connectomes**: 10/10 for every one, at most 1 false case.

**Fly removal** (real connectome, removal rule of O40):

| without | synthetic | LANL | rule says |
|---|---|---|---|
| endpoint | 0.0, 10/10 | 0.0, same two | goes |
| DNS | 0.0, 10/10 | 4.3, same two | goes |
| endpoint and DNS | 0.0, 10/10 | 0.0, same two | goes |
| identity | 0.0, 10/10 | 4.3, 0/9 | stays |
| network | 2.4 (1 case), 10/10 | 4.3, same two | stays, by one false case |
| single fly | 2.4 (1 case), 10/10 | 4.3, same two | stays, by one false case |

The network and single flies' place rests on one synthetic false case in 0.42 shifts; without either,
false entries fall from 26.4 to 12.0 per shift. With all five flies the plain failed-users count beats
the team by the same rule (O40: 10/10 and 0.0 on synthetic; on LANL 1.7 against 4.3 and the same two
incidents plus one). Without the endpoint and DNS flies the team has fewer false cases on LANL (0.0)
but still one incident less.
**Chance** (100 draws of the same alerts at random times): synthetic 16.1 false cases per shift and
10/10; LANL 20.0 and 3.0/9 (all flies), 1.2 and 3.0/9 (without endpoint, DNS). Timing buys fewer
false cases, but recall is no better than chance timing on either network: it comes from
which entity is named. Recall as defined in O40 is therefore weak evidence by itself.
**Runs left out**: 352 jobs at x2 and x3 were dropped, because every row but one was within the budget
by x1.5 (rewire 3, all flies, needed x2).
**Open**: no model has changed. Removing the endpoint and DNS flies waits for a decision, and for
the pre-registered red-free days (O40).
**Where**: `tools/null_fly.py`, `build` in `src/cluster.rs`, `data/runs/o41/` (`run.sh`, `table.py`).
**Lesson**: compare which incidents are caught, not how many; and put a chance row beside recall.

### O42. LANL without the endpoint and DNS flies: false cases on red-free days (P8, done)
**Why**: O41's removal rule drops both flies on LANL (13 false eval cases to 0, same incidents), but
that was seen on the eval slices. The days pre-registered in O40 say what it costs on days no fly has met.
**Setup, written before any of these days is played**: roster `network,identity,single fly`,
otherwise O40's LANL setup (`train.jsonl`, `calib_wd.jsonl`, threshold scale 1, rules D + G).
Days 10, 11, 17, 18, 19, 23, 24, 25 and 30-35: 14 days, 42 shifts, none on a red-team day
(checked against `redteam.txt`), so every case is false and recall is not measured.
**Compared with, on the same shifts**: the identity fly's own alarms, which is README's LANL recipe
until now (`FLYSOC_ROSTER=identity`), and the plain failed-users count.
**Change from O40's plan**: each day is still scored whole, but cut into its three 8-hour shifts
(a whole day needs about 8 GB of memory per run). Each shift starts with empty 15-minute histories,
and a case or episode spanning a boundary is split.
**Reading**, pooled over the 42 shifts, with weekdays and weekends also given apart: the budget (at
most 1 false case per shift) is *met* if the 95% interval lies at or below 1, *not settled* if the
rate is at or below 1 but the interval reaches past it, *missed* if the rate is above 1. The roster
replaces `identity` in the LANL recipe if it has no more false cases: on eval both catch the same
two incidents. Nothing is tuned on these days.
**Correction, before any shift had finished** (counted over `flows.txt` and `dns.txt`): O40 said
these days hold all four sources. They do not. Flows run at 1.7-5.3 million per 8-hour shift through
day 14, at 0.3-0.6 million on days 15-22, and stop on day 23 before 08:00 (a few thousand on days
26-29). DNS stops with them and comes back on day 26 at about 15 times its old volume. A fly cannot
raise a false alarm on telemetry that is missing, so the pooled rate flatters the network and single
flies. Results are therefore also given by flow coverage: *full* (days 10, 11: 6 shifts, both weekend
days), *thin* (17, 18, 19 and day 23 00-08: 10 shifts), *none* (26 shifts). Only *full* tests the
three-fly roster on the telemetry it was trained on, and no red-free weekday with full flows is left.
The same gap touches earlier results: eval_3-6 (days 15-22) had thin flows and the finals of days
26-29 almost none, so the network and single flies were short of input there. The identity fly and
the failed-users count read logons only and are not affected.
**Results** (once, 2026-12-21, `data/runs/o42/table.md`; every case is false):

| detector | all 42 shifts | weekdays (18) | weekends (24) | full flows (6) | thin (10) | none (26) |
|---|---|---|---|---|---|---|
| rule D (incidents) | 0, 0.00 (0.00-0.09) | 0 | 0 | 0 | 0 | 0 |
| D + G without endpoint, DNS | **2, 0.05 (0.01-0.17)** | 2, 0.11 | 0 | 0 | 0 | 2 |
| identity fly alone (old recipe) | 52, 1.24 (0.92-1.62) | 47, 2.61 | 5, 0.21 | 1 | 2 | 49 |
| plain count: failed users | 13, 0.31 (0.16-0.53) | 13, 0.72 | 0 | 0 | 0 | 13 |

**Reading**:
- **Budget**: *met*. The roster's interval lies below 1. Both false cases are on day 35, 08:00-16:00
  (C2521, C1503), the shift where the identity fly alone raised 14.
- **Recipe**: the roster has fewer false cases than `identity` alone, so it is now README's LANL recipe.
- **Caveats**: 36 of the 42 shifts had thin or no flows, so the network and single flies had little
  to fire on. The few false cases come from rule G's persistence and escalation over the identity
  fly, not from the extra flies. On weekdays the identity fly alone and the count are noisier:
  busier days.
- **Not measured**: held-out recall with this roster. The finals were reported once under the old
  setups (O21, O39), and rerunning them now would reuse them.
**Where**: `data/runs/o42/` (`run.sh`, `table.py`), days cut to `data/telemetry/lanl/quiet/`.
**Lesson**: check that every source is present in the data before pre-registering on it.

### O43. Endpoint features rebuilt: fleet prevalence, new to host or peers, recent new logon (P8, done: the count passes, the fly fails)
**Why**: the endpoint fly raises 215 false cases per shift on the LANL eval slices and 142 on
synthetic eval (O40), and counting processes instead of naming them did not fix it (O37).
**Design, written before any result** (`tools/endpoint.py`). Each feature is tested as a plain
count first; a fly is trained only on one that passes. The count is the distinct processes started
on a host in the last 60 s that are:
- *new*: first seen on this host less than a day ago;
- *rare*: new, and seen on at most 1% of the hosts (at least 1) up to a day ago;
- *peer*: new, and not seen up to a day ago on any host of its peer group (hosts that receive
  human remote logons, or hosts that do not);
- each of these again *+logon*: only if, in the 300 s before, the host received a remote logon from
  a source first seen logging on to it less than a day ago.

"First seen" comes from all LANL days before the event, not from the slice. On synthetic, what
the benign events of `cluster_train` and `cluster_calib` hold is known, the rest is new. The one-day
delay keeps an attack from making its own tools look common.
**Threshold**: the flies' rule, the 99.5% quantile of the calibration file's per-second highest
count, and at least 2 (the coordinator's fan-out gate). Scored as O40 on the eval sets.
**Pre-registered choice**: a feature passes if it catches 10/10 on synthetic eval with no more false
cases than the plain process count (0), and stays at or below 1 false case per shift on LANL eval.
Of those that pass, the one with the fewest false LANL cases goes to a fly; ties go to the simpler.
LANL labels no processes, so there it measures volume only.

**Eval result** (`data/runs/o43/table.md`): every feature, and the plain process count, catches 10/10
on synthetic with 0 false cases, so synthetic does not separate them. LANL eval, false cases per
shift, with the number of processes a minute needed to alarm there:

| count | false cases per shift (95%) | alarms from |
|---|---|---|
| new | 4.0 (2.1-7.0), 12 | 80 |
| rare | 1.0 (0.2-2.9), 3 | 33 |
| peer | 2.0 (0.7-4.4), 6 | 13 |
| new + logon | 13.7 (9.8-18.5), 41 | 5 |
| rare + logon | 7.7 (4.9-11.5), 23 | 3 |
| peer + logon | 1.0 (0.2-2.9), 3 | 2 |
| plain process count | 14.3 (10.4-19.3), 43 | - |

**Flaw in the pre-registered choice**: *rare* and *peer + logon* tie at 3 cases and the rule takes
the simpler, *rare*. But *rare* is quiet because calibration puts its line at 33 processes a
minute; the synthetic attacker starts 4 on a host, so on LANL it could never fire on one like it.
Volume without recall rewards blindness. *peer + logon* fires from 2.
**Held-out step, written before it is run**: both are played once on O42's 42 red-free shifts, which no
endpoint feature has touched. *peer + logon* goes to a fly, against the letter of the rule above, only
if it stays at or below 1 false case per shift there.

**Held-out volume** (`data/runs/o43/quiet.md`, 42 red-free shifts, once): *peer + logon* 10 false cases,
0.24 per shift (0.11-0.44), all on weekdays; *rare* 19, 0.45 (0.27-0.71). *peer + logon* goes to a fly.
**The fly, written before it is trained**: `tools/endpoint.py annotate` writes the count into each
process event (`new_processes`), and the endpoint fly smells only that count, on the fine scale
(`FLYSOC_HISTORY_ONLY=identity,endpoint`); the single fly smells it beside the names. Retrained on
O40's sets, with `annotate` applied to training, calibration and eval alike. It is adopted if the
endpoint fly names 10/10 on synthetic eval with at most 1 false case there and at most 1 per shift on
LANL, and D + G with all five flies keeps every incident it has now with no more false cases than
without the endpoint fly (O41: 0 on synthetic, 0 on LANL). Otherwise the plain count is the better part.

**Result of the fly** (`data/runs/o43/fly_table.md`, eval sets; false cases per shift, recall):

| | synthetic, today | synthetic, rebuilt | LANL, today | LANL, rebuilt |
|---|---|---|---|---|
| endpoint fly | 141.6, 2/10 | 0.0, **0/10** | 215.3 | 0.7 (0.1-2.4), 2 cases |
| single fly | 43.2, 10/10 | 45.6, 10/10 | 0.0, 0/9 | 0.0, 0/9 |
| rule D + G, five flies | 0.0, 10/10 | 2.4 (1 case), 10/10 | 4.3, 2/9 | 0.0, 2/9 |

**Decision**: not adopted. The fly is quiet but names no synthetic intrusion, and the team gains one
false case there; the pre-registered condition asked for 10/10 and none. The plain *peer + logon*
count has 10/10 and 0 on the same files, so by O40's removal rule the count is the better part.
**Likely cause** (not tested): the attack's signal is two or three events with a count of 1 or 2,
among about 8 process events a second with a count of 0. Count 2 shares half its glomeruli with
count 0, which training teaches is safe, and the 20 s average dilutes the rest. The fly's threshold
calibrated to 0.0 spikes/s and still nothing crossed it on synthetic.
**What stands**: *peer + logon* as a plain count is the first endpoint signal within the alert budget
on LANL (0.24 per shift held out, against 14.3 on eval for the plain process count). It is not wired
into the coordinator. Whether it catches real attacks is unknown: LANL labels no processes.
**Regression**: without annotated telemetry the default is unchanged (`cluster_eval_21` byte for
byte as in O41).
**Where**: `tools/endpoint.py`; `Event::new_processes` and `History::observe` in `src/detect.rs`
(only used by annotated files); `data/runs/o43/`.
**Lesson**: when a rule sees the signal in one event, averaging spikes over 20 s can only lose it.
And a detector's false-alarm rate says nothing until you know what count it would need to fire.

### O34. A blind second dataset: DARPA OpTC under Larroche's fair protocol (P8, done: beats the published AP on all red flows, fails on lateral movement)
**Why**: everything the relationship detector does was chosen on LANL (O25-O27), and LANL holds one
intrusion. AP 41% (O32) is one success on the data it was designed on. OpTC (DARPA, 2019: 500
Windows hosts, 6 benign days 17-22 Sep, red team 23-25 Sep) is the other dataset in Larroche
(arXiv 2607.29390), with published fair numbers: on 1,354 malicious flows (244 lateral movement)
out of 36.2 million, Pikachu / Euler / Argus score AP 0.01% / 0.00% / 0.01% on lateral movement only
(AUC 50.7 / 52.9 / 43.2) and 0.52% / 0.51% / 3.36% on all red-team flows (AUC 86.0 / 84.3 / 79.8).
**Found so far**: OpTC's `ecar-bro/` folder (156 files, ~83 MB each) is the cheap one, but it holds
the flows Bro saw, which are internal-to-external: on SysClient0201's red day 218,505 events, all
from 142.x to outside addresses, none of them labelled. The protocol needs internal FLOW START events
from the endpoint data in `ecar/`: 366 files of 0.1-4.1 GB, about 1 TB compressed (970.5 GiB,
measured below). `tools/optc.py` streams it: one file at a time, keeps internal FLOW START events
exactly as LMDEval's `extract_optc.py` filters them, deletes the raw file unless told to keep it
("Raw kept" below), resumes. On
one 110 MB red-day file it kept 3,716 of 1,759,566 events. Labels: LMDEval's `optc_redteam.csv`
(event ids), addresses: `optc_known_addresses.json`, both in `data/optc/`.
**Drive refuses anonymous downloads**: the first run stopped at file 1 with "Too many users have
viewed or downloaded this file recently" (gdown raises instead of returning, so the loop died); after
catching it, 3 of 3 files were refused. No mirror exists (only Drive and IEEE DataPort, DOI
10.21227/edq8-nk52, sign-in needed). `tools/optc.py` now takes an rclone remote and downloads signed
in, from the same folder (`root_folder_id`).
**Signing in** (2026-12-15): rclone's shared Google client ID is being retired and Google refused it
("Error 403: rate_limit_exceeded"). A client ID of one's own works: a Google Cloud project with the
Drive API enabled and a Desktop OAuth client, on the free Standard tier (no billing account; Drive
downloads at this volume are far under its quotas), scope `drive.readonly`. The `ecar/` folder is
970.5 GiB in 366 files; downloads ran at about 14 MB/s. The first file (17-18 Sep, AIA-101-125)
kept 238,778 internal flow starts of 75,844,927 events, 7.6 MB from 2.7 GB.
**Raw kept**: `FLYSOC_OPTC_RAW=<dir>` keeps each raw file under its Drive path instead of deleting
it, so a different extraction never needs the download again. Here on a second drive
(`/mnt/vmstore/optc-raw`), since the 1.04 TB does not fit beside the repo.
**Built**: `flysoc optc <redteam.csv> <addresses.json> < flows` (`relations.rs` `optc`): LMDEval's
deduplication (`dedup`) and address-to-host mapping, the time parser (`optc_time`), the two passes
and scores below; test `optc_preprocessing`. In the detector a flow is a logon whose user is the
destination port (`Relations::flow`), and signal 1 counts new ports instead of failing users.
**Design, fixed before any OpTC flow is read**: flows carry no user and no failure, so the LANL
detector's signals cannot all exist; the flow version keeps its form. Per source, distinct values in
the last hour of: *new3*, flows whose (source, destination), (source, port) and (destination, port)
were all never seen; *newdst*, destinations never reached from it; *newport*, destination ports it
never used. Lines are each signal's highest count on the last two benign days (20-22 Sep), after
17-19 Sep as warm-up, as O25 took them from LANL's red-free days 3-4. Two signals above line and own
peak within the hour list the source; score per flow is `suspicion` as on LANL; learning from every
flow. Scored on 23-25 Sep, per flow, AP and AUC for lateral movement only and for all labels, with
LMDEval's deduplication and address-to-host mapping, beside a never-seen (source, destination)
baseline. Nothing is tuned on the test days; if it fails, it is reported as failed.
**Dry run on the benign files** (2026-12-19, `data/runs/o34/benign_dryrun.txt`, 33 s): all 214 benign
files parse, giving 28,528,691 flows after deduplication across 2,192 hosts or addresses. The lines
are now fixed: new3 43, newport 241, newdst 132. Disclosure: the benign folder `20-23Sep19` runs
into 23 Sep, so 2,016,555 benign flows of the test window were scored with no labels. The
flow-relations detector listed none of them, and the never-seen (src, dst) baseline flagged 39.
Nothing was changed after seeing this.
**Download complete** (2026-12-20 17:51): all 366 files are in, 971 GiB raw on the second drive:
214 benign, 139 evaluation and 13 in `ecar/short/`. The `short` files are not copies. They hold
17-18 Sep for the five host groups that `benign/17-18Sep19` lacks (AIA-26-50, 76-100, 126-150,
176-200, 226-250). The dry run above left them out, so those hosts' warm-up was missing. **The
`short` files belong in** (2026-12-30): LMDEval's `extract_optc.py` documents its input as `ecar/`
with `benign/`, `short/` and `evaluation/` and walks all of it, so the published numbers include
them. The dry run was repeated with them, again without labels
(`data/runs/o34/benign_short_dryrun.txt`): 30,959,140 flows after deduplication, 2,509 hosts or
addresses, and the lines are fixed again at **new3 29, newport 241, newdst 104** (were 43, 241, 132).
The benign flows of 23 Sep score as before: none listed, 39 flagged by the never-seen baseline.
**Lesson**: a warm-up with hosts missing gives lines that are too high (hosts first seen late look new).
**Blind run** (2026-12-30, once, rules committed first in a48145a; `data/runs/o44/blind/`):
36,227,823 flows after deduplication, 1,354 red-team and 244 lateral movement, the published counts.

| per flow, 23-25 Sep | all red: AP | AUC | lateral movement: AP | AUC |
|---|---|---|---|---|
| flow relations (ours) | **9.05%** | 74.0 | 0.04% | 53.5 |
| never-seen (source, destination) | 2.27% | 64.4 | 0.05% | 55.1 |
| Argus (published) | 3.36% | 79.8 | 0.01% | 43.2 |
| Pikachu (published) | 0.52% | 86.0 | 0.01% | 50.7 |
| Euler (published) | 0.51% | 84.3 | 0.00% | 52.9 |

**What it means**: on all red-team flows AP is 2.7 times the best published, with a lower AUC than all
three. On lateral movement it fails: AUC near chance, and no better than the never-seen baseline. It
marks 650 of the 1,354 red flows, all from 3 sources: SysClient0201 and 0402 (the two ping sweeps of
23 Sep) and 0501 (24 Sep). It finds sweeps, not logons. The two-signal rule listed **no** source, so
as an alerting detector it would have raised nothing: the AP comes from single signals.
**Deviation: the lines moved.** The run printed new3 1 where 29 was pre-registered. Cause: the code
recomputes the lines from the files it gets, and LMDEval's address-to-host map is built from all of
them (last name wins), so test-day files rename addresses on benign days. Adding only the test files'
names to the benign files gives new3 2. Scored again with the written lines (29, 241, 104): AP
9.15%, AUC 74.0, lateral movement 0.04%; then all 3 marked sources are red-team machines (as run, a
4th, SysClient0054, is not). It was decided before that second score to headline the lower number.
**Not deterministic**: new3 came out 1, 2 and 3 on the same files, since flows with equal times were
sorted in hash-map order. Fixed: ties sort by source, destination, port and label; two runs are now
identical, at 9.05%.
**Where**: `src/relations.rs` `optc` (tie order, `FLYSOC_OPTC_LINES`, marked sources on stderr).
**Lesson**: writing a threshold down does not freeze it if the program derives it again. Pass the
frozen value in, and run a blind test's program twice on dev data before the real run.

### O44. The endpoint count on OpTC: a second detector for the blind run (P8, done: over budget by the rule, first alarm within minutes of the intrusion on two of three days)
**Why**: O43's *peer+logon* count passes on synthetic data and is quiet on LANL, but LANL labels no
processes, so whether it catches a real intrusion is unknown. OpTC has process starts, logons and a
labelled red team. It joins the flow-relations detector (O34) in the one blind run.
**Extraction**: `tools/optc_proc.sh` keeps process CREATE and USER_SESSION REMOTE/LOGIN/INTERACTIVE
events from the kept raw files (about 4 s per 360 MB file, 12 at a time). Only `benign/` and `short/`
are extracted until everything below is frozen; `evaluation/` is not.
**The count cannot be carried over unchanged**: it needs a logon from a new *source*, and in the first
benign files read, all 1,057 remote logons by a real account have no source address (only anonymous
and system logons carry one). The replacement is fixed before any alarm was counted: the logon half
is *an account that never logged on remotely to this host before the last 24 h* in place of a new
(source, host) pair. Not chosen: new inbound flows as the source, since that is what the
flow-relations detector already watches.
**Pre-registered**, the rest as in O43 (`tools/endpoint.py` constants): a process is the lower-case
file name of its image; new means first seen on the host less than a day ago; counted over 60 s;
only within 300 s after such a logon; peers are the hosts that received a remote account logon
(servers) or did not; alarm at 2 or more and above the 99.5% calm quantile. Calm is 20-22 Sep, as for
the flow lines, with 17-19 Sep as history; the test is 23-25 Sep. Rows: *peer+logon* (the detector),
*peer* and *new* without the logon, for comparison only.
**Scoring, fixed now**: alarms are linked into cases as in O40 (same host within 600 s). A case is
true if its host is an end of a labelled red-team flow within 600 s of it, else false. Recall is over
(host, day) pairs with a labelled flow; false cases per 8-h shift with exact Poisson intervals. The
labels are flows, not processes, so an alarm on red activity that made no labelled flow counts as
false. If it fails, it is reported as failed.
**Gate before the blind run**: at most 1 false case per shift on 20-22 Sep. If it is louder, it is
reported as too loud and still run unchanged, not tuned on what the test shows.

**Benign gate** (2026-12-30, `data/runs/o44/benign.txt`; 227 files extracted in 15 min, 1.6 GB kept,
0 unreadable lines; 20-22 Sep, 9 shifts): *peer+logon* 1 false case, 0.11 per shift (95% 0.00-0.62);
*peer* 4, 0.44 (0.12-1.14); *new* 735, 81.67 (75.87-87.79). The alarm line is the gate of 2 for all
three. The calm quantile comes from the same days, so it could not have failed there on its own.
**The pass is nearly empty** (`data/runs/o44/opportunity.txt`): on those days only 2 hosts had a
logon by an account new to them, and 5 starts of a process new to its host followed one within 300 s.
Of the 709 (account, host) pairs, 705 are one admin account. An intruder using that account on a host
it already reached could never satisfy the logon half.
**Amendment, before any test-day process or logon was extracted**: *peer* (no logon needed) is the
primary endpoint detector on OpTC; *peer+logon* is still reported beside it, and *new* for
comparison. The reason is the missing field, not a result: the choice uses benign days only. Its rate
meets the budget, but the interval reaches just over 1. Two endpoint rows are two chances, so *peer*
is the one that counts.
**Lesson**: a low false-alarm count means little until you know how often the detector could have
fired. Count the opportunities beside the alarms.
**Frozen**: `tools/optc_endpoint.py` (check in the file, including the label matching). The blind run:
`tools/optc_proc.sh <raw> data/optc/proc evaluation`, then `run data/optc/proc 23 25
data/optc/optc_redteam.csv`, beside `flysoc optc` on all flows (O34).
**Blind run** (2026-12-30, once; test days extracted in 6 min; `data/runs/o44/blind/endpoint.txt`),
23-25 Sep, 9 shifts, by the pre-registered rule:

| detector | cases | false | false per shift (95%) | (host, day) caught |
|---|---|---|---|---|
| *peer* (the one that counts) | 24 | 15 | **1.67** (0.93-2.75) | 6/699 |
| *peer+logon* | 3 | 0 | 0.00 (0.00-0.41) | 3/699 |
| *new* | 1,243 | 1,205 | 133.89 (126.44-141.67) | 31/699 |

**Verdict by the rule**: *peer* misses the budget of 1. *peer+logon* meets it, against the
expectation above that it could hardly fire: its 3 cases are the red team's remote desktop logons to
SysClient0501, 0005 and 0051. It stays the secondary row; it is not promoted on test results.
**The recall rule was badly chosen**: "an end of a labelled flow" includes every address the red team
pinged, so 699 host-days is mostly machines where nothing ran. 6/699 is reported as registered and
says little.
**After the fact, against DARPA's red-team log** (`OpTCRedTeamGroundTruth.pdf`; read only after the
scores, so this is analysis, not the blind result; `why.txt`):
- 7 of the 15 false cases are the red team on that machine at that time, with no labelled flow:
  SysClient0201 at 11:23 on 23 Sep (the attack's first minute), 0005 three times on 24 Sep (the
  exfiltration), 0051 twice and 0351 once on 25 Sep (the trojaned Notepad++ update). That leaves 8, or
  0.89 per shift (0.38-1.75): 5 on SysClient0001 (netstat, findstr, mstsc) and one each on 0019, 0023
  and 0024 (ipconfig, route).
- First alarm against the log's first entry on a machine: 23 Sep 11:23 (same minute), 24 Sep 11:09
  (33 min after the document was opened), 25 Sep 10:28 (a minute before the logged time).
- Of the 9 machines the red team worked on directly it names 7 (0201, 0660, 0501, 0974, 0005, 0051,
  0351) and misses 0402 and 0811. Of the 20 machines reached by WMI from the domain controller it
  names **none**: in the 40 minutes after each spread, 18 of them started no process new to them, and
  the other two only everyday ones their peers already ran (`wmi_hosts.txt`). A count of new process
  names cannot see that step at any threshold. The domain controller itself sent no endpoint data.
**Limits**: OpTC's users are scripted, so tools a person uses now and then (remote desktop, netstat)
are new there and would not be in a real office. Three days, one red team.
**Lesson**: check what a label can and cannot mark before making it the scoring rule. Flow labels
call a process alarm false when the attack is local, and call a pinged host an incident.

### O45. Four questions a reviewer will ask: random wiring, boring models, later data, misses (P8, done)
**Why**: O41 compared the real wiring with shuffles on 3 seeds each and never with a plain random
network; no supervised model was ever tried; precision and what is missed are spread over many tables.
**Written before any run below.** Known already: O41's rewire and shuffle seeds 1-3, every fly and
count row on eval, and the flies' older results on the LANL final slices. New: *random*, seeds 4-10,
logistic regression and gradient boosting.
**1. Wiring.** `tools/null_fly.py random`: every synapse inside the circuit (`detect.rs` LAYERS) gets a
presynaptic and a postsynaptic neuron drawn uniformly from it; the weights are kept as a pool and dealt
out at random. Same neurons, synapse count and weights; no degrees, no layers. With O41's *shuffle*
(degrees kept, layers gone) and *rewire* (degrees and layers kept), 10 seeds each. O41's setup, scale
1: synthetic eval with all flies, LANL eval with `network,identity,single fly` (the recipe since O42).
Rule D + G.
A null network is **as good as the real one** on LANL if it catches at least as many incidents (2 of
9) with at most 3 false cases in the 3 shifts. Reported per kind: how many of 10 are as good, with the
exact 95% interval, and which incidents. Reading: 0 of 10, the property that kind destroys is needed;
5 or more, it is not shown to do any work; between, not settled. Synthetic eval is reported, but O41
showed it separates nothing.
**Correction to O41's budget**: the six slices span a few seconds less than 24 h, so 3 false cases gave
1.0003 per shift and missed "at most 1". That took rewire seeds 1 and 2 from 4/9 to 1/9 at the budget.
Here the budget is counted in cases: at most 3 on LANL eval.
**2. Boring models.** `tools/supervised.py`: logistic regression and gradient boosting (scikit-learn,
default settings, balanced classes, nothing tuned) on one row per source and minute: the isolation
forest's 9 activity counts plus the highest of each of the 5 sliding counts in `tools/baselines.py`. A
row is positive if the source starts a labelled event in that minute. They see attack labels in
training, which the flies never do, so the comparison favours them. Threshold as everywhere: the 99.5%
calm quantile, on the calibration file's per-minute maximum; every source above it alarms.
*Changed before either model saw real telemetry*: gradient boosting's `min_samples_leaf` is 5, not the
default 20. In the tool's own check, on toy data with 6 attack minutes, the default could not split at
all and never alarmed. The training files have few attack minutes too.
**3. Later data.** Synthetic: train and calibration files, then other files. LANL: the models train on
the four red-team windows before day 6 (starting at 149400, 225900, 457200 and 482400 s), calibrate on
day 7, and are tested on eval (days 8-22) and final (days 12-29). The flies train on day 5 and calibrate
on day 7. The tool refuses a test file that starts before its training or calibration ends. Results
are listed by day. The final slices are new to these two models, not to the flies.
**4. Misses.** For every detector: precision (true cases of all cases) and recall with exact 95%
intervals, at the default threshold and at the budget; the share of single red-team logons whose
source is named; and a table of which incident each detector misses. Accuracy is shown once, beside the base
rate, to show why it is not used.

**Results, parts 2-4** (2026-12-30, `data/runs/o45/table.md`; precision = true cases of all cases,
exact 95% intervals; default thresholds; synthetic eval has 10 incidents in 0.42 shifts, LANL eval 9
in 3.0, LANL final 16 in 3.5):

| detector | synthetic: false, caught | eval precision | eval recall | eval false | final precision | final recall | final false |
|---|---|---|---|---|---|---|---|
| fly team (D + G) | 0, 10/10 | 4/4 (40-100%) | 2/9 (3-60%) | **0** | 5/9 (21-86%) | 2/16 (2-38%) | **4** |
| identity fly alone | 1, 10/10 | 4/14 (8-58%) | 2/9 (3-60%) | 10 | 7/35 (8-37%) | 4/16 (7-52%) | 28 |
| count: failed users | 0, 10/10 | 7/12 (28-85%) | **3/9** (7-70%) | 5 | 6/17 (14-62%) | **4/16** (7-52%) | 11 |
| same, threshold x1.67 chosen on eval | - | 6/9 (30-93%) | 2/9 | 3 | 6/10 (26-88%) | **4/16** | **4** |
| count: users | 0, 10/10 | 1/7 | 1/9 | 6 | 1/20 | 1/16 | 19 |
| count: destinations | 3, 0/10 | 1/11 | 1/9 | 10 | 0/12 | 0/16 | 12 |
| count: processes | 0, 10/10 | 0/43 | 0/9 | 43 | 2/103 | 2/16 | 101 |
| isolation forest | 2, 0/10 | 0/2 | 0/9 | 2 | 0/9 | 0/16 | 9 |
| logistic regression | 0, 10/10 | 1/3 (1-91%) | 1/9 (0-48%) | 2 | 2/7 (4-71%) | 1/16 (0-30%) | 5 |
| gradient boosting | 0, 10/10 | 0/8 | 0/9 | 8 | 0/20 | 0/16 | 20 |

- **Boring supervised models**: tie with the flies on synthetic data and score below them on LANL (recall
  intervals overlap), with labels the flies never see. They had 34 positive source-minutes to learn from.
- **A boring count does not lose.** Failed users per source catches more than the fly team on both LANL
  sets. With one threshold chosen on eval it has the team's 4 false cases on the final slices and
  twice its incidents (4 against 2 of 16; the intervals overlap).
- **Later data: the fly team's clean eval does not hold.** 0 false cases in 3.0 shifts became 4 in 3.5,
  1.1 per shift (0.3-2.9), just over the budget (final_2 C1382, final_5 C22673, final_7 C2254 twice;
  none is a red-team source). O42 found 0.05 on red-free days, most without flows. Nothing was chosen on the
  final slices, but the flies had been scored there before under older setups.
- **Misses**: of 25 LANL incidents, 16 are caught by none of these ten detectors. (The relationship
  detector of O25, not in this table and scored per entity-hour, names 21 of 25, by listing one computer, C17693, once.) All 5 with more than 20
  logons are caught by the failed-users count; of the 20 with 12 or fewer, 4 are caught by anything, 2 of
  those only by the process count, which raises 144 false cases in the same 6.5 shifts. The team catches 4 of 25:
  after day 13 it catches nothing.
- **Accuracy is useless here**: 310 of 10.4 million source-minutes are positive. Never alarming scores
  99.997%, and so does logistic regression.

**Results, part 1** (2027-01-01, all 10 seeds; LANL eval, rule D + G, 9 incidents, 3 shifts):

| connectome | as good as the real one | false cases | caught | catches the real one's two incidents (@12982, @475) | catches eval_3's two |
|---|---|---|---|---|---|
| real | - | 0 | 2/9 | both | neither |
| rewire | 6 of 10 (26-88%) | 3-4, but 27 and 11 for seeds 4, 7 | 1-4 | 4, 9 of 10 | 8, 6 of 10 |
| shuffle | 7 of 10 (35-93%) | 2-4 | 2-4 | 2, 1 of 10 | 10, 10 of 10 |
| random | 9 of 10 (55-100%) | 2-4 | 2-4 | 1, 4 of 10 | 10, 9 of 10 |

- **Reading, as registered: none of the three properties is shown to do any work** (each kind has 5 or
  more). Not the exact partners, not the layers, not the degrees: uniform random wiring with the same
  neurons, synapse count and weights does as well on this test.
- **What differs**: the wiring decides *which* incidents are caught, not how many. The real one is also the
  only one of 31 networks with no false case. That was noticed afterwards, the roster was chosen on these
  slices with the real wiring, and the real one raises 4 on the final slices, so it is not claimed.
- **Against O41**: its shuffle verdict ("the class-to-class structure matters here") was for all five flies,
  where the extra false cases came with the endpoint and DNS flies. With the LANL recipe it does not hold.
- **Synthetic eval** separates nothing again: 10/10 for all 31, 0-3 false cases.
- **Limits**: 9 incidents, one red team, one threshold rule. This shows no benefit of the wiring here; it does
  not show that there is none. The nulls were not played on the final slices.
- `real_eval_1` is byte-identical to O41's run.

**Run notes**: the first launch of seeds 4-10 was typed into zsh, which does not split `$s` into words, so
it asked for networks named `5` and `6`; stopped after a minute, now a bash script that checks that each
network exists. Later the system ran out of memory: a LANL run needs up to 4.3 GB and nine ran at once beside a 7 GB
virtual machine, with no swap. Finished runs were kept and the rest ran five at a time (`P=5`).
**Where**: `tools/null_fly.py` (`random`), `tools/supervised.py`, `tools/lanl_slices.sh` (`train_sup.jsonl`),
`data/runs/o45/` (`run.sh`, `rest.sh`, `table.py`, `table.md`).
**Lesson**: run the plain random network and the dumb count first. Both would have said in an evening what
the biology does not add.

## Solved: simulation and GPU

### S1. Pull-based simulation was too slow (P0)
**Symptom**: 1 s of fly time took 18 s: 0.06x real time on an RTX 4090.
**Cause**: every neuron read every one of its incoming synapses every 0.1 ms step, which is 15M
random reads per step. But only about 176 of 138,639 neurons spike per step.
**Fix**: event-driven push (`src/sim.wgsl`). Neurons that spike append themselves to a list, and an
indirect dispatch (one workgroup per spike) pushes their outgoing weights into a delay ring. This
gave 5.5x real time, and 9x after adaptation lowered background activity. Spike counts matched the
old version to within 0.01%, which is how we knew the rewrite was correct.
**Lesson**: spiking networks are sparse in time. Do work per spike, not per synapse.

### S2. WGSL has no float atomics (P0)
**Symptom**: the push design needs many threads adding into the same neuron's input at once.
**Fix**: weights are signed synapse counts, which are integers, so the ring uses `atomic<i32>`.
Later the ring counts 1/16 synapses (`FIX`), so learned float weights still fit (see L4, L5).

### S3. wgpu 30 and glam 0.34 API changes (P0)
**Symptom**: code written from memory of older versions did not compile.
**Fix**:
- Camera functions moved from `Mat4::perspective_rh` / `look_at_rh` to
  `glam::camera::rh::{proj::directx::perspective, view::look_at_mat4}`.
- `RequestAdapterOptions` needs `apply_limit_buckets`.
- Frames are presented with `queue.present(frame)`.
- `get_default_config` takes the adapter.
- Surfaces need the display handle passed into the `Instance`.

We checked each against Crowmation and the crate sources in `~/.cargo/registry`.
**Lesson**: read the installed crate's source instead of trusting memory.

### S4. WGSL details (P0, P2)
**Symptom and fix**:
- Indexing a `let` or `const` array with a runtime index is rejected. Copy it into a `var` first
  (`src/view.wgsl`).
- Auto-generated pipeline layouts only contain the bindings an entry point uses. Each entry point
  (`step`, `deliver`, `tick`) therefore gets its own bind group (`Sim::new`).
- Storage bindings may not be empty. The plastic synapse buffers get one padding element when a
  fly has no plastic synapses (the viewer and bench).

### S5. Zeroed buffers, but zero was not silence (memory work)
**Symptom**: GPU buffers can be created already zeroed for free, but a zeroed membrane potential
meant 0 mV, far above the -45 mV threshold.
**Fix**: store potentials relative to rest (-52 mV), so a zero is a silent neuron (`VRESET = 0`,
`VTH = 7`). `reset` clears buffers on the GPU instead of uploading zeros from host memory.

### S6. Memory use (P0 to P3)
**Symptom**: 534 MiB of GPU memory and a 607 MiB peak in host RAM for one brain.
**Causes and fixes**:
- Connections were stored as a 32-bit target plus a 32-bit weight. Neuron IDs fit in 18 bits and
  the largest weight is 2,405 synapses, so both now share one 32-bit word (`tools/convert.py`,
  `deliver` in `sim.wgsl`). Connections went from 121 MB to 60 MB, and `fly.bin` from 125 MB to 64 MB.
- The delay ring had 32 slots. A 1.8 ms delay needs only DELAY + 1 = 19.
- Loading kept three copies of the file in RAM. It now reads each section straight into its own
  vector, and the connections are dropped once they are on the GPU (`Fly::load`, `Sim::new`).
- All-zero buffers were uploaded from host memory. They are now created zeroed on the GPU.
- wgpu enabled every backend, which loaded OpenGL, EGL and Mesa (with LLVM) into the process. It is
  now restricted to primary backends (`sim::instance`). `WGPU_BACKEND` still overrides.

**Result**: whole-brain data went from about 145 MB to about 78 MB. The detection circuit is about
3 MB per fly (see S10 for why each cluster fly is a full copy).
**Not fixable from our code**: the ~207 MiB per process on the GPU is mostly NVIDIA's Vulkan context,
paid once per process. Host RSS also counts shared driver libraries, so read
`Private_Dirty` / `Pss_Anon` in `/proc/<pid>/smaps_rollup`, not RSS.
**Known leftover**: host RAM does not drop after the full connectome is pruned to the circuit,
because the allocator keeps freed memory. Saving the pruned circuit to its own file would fix it.

### S7. The whole brain locks into endless firing (P1)
**Symptom**: about 2 s of sparse input pushed the brain to about 74,000 spikes per 50 ms window, and it
kept firing at that rate for 15+ s after the input stopped. The readout was saturated and identical
for scans, bursts and idle traffic.
**Cause**: about 9,000 central brain neurons excite each other, and 654 of them fire near their maximum
rate. The Shiu et al. model was validated on brief stimulation of a few neurons, where this never
shows up.
**Fix**: spike-frequency adaptation (+10 mV per spike, 1 s decay), a parameter of `Sim::new`. The
whole brain uses `BRAIN_ADAPT`, and the circuits use 0. This is a documented departure from Shiu et al.

### S8. Adaptation turned the brain into an oscillator (P1)
**Symptom**: with adaptation, plain benign traffic still triggered "ignitions" every 20 to 90 s (the
interval depended on the setting). Thousands of Kenyon cells fired at once, the same size as the
response to a scan.
**Cause**: adaptation builds up and wears off, so steady input slowly recharges the brain until it
fires all at once.
**Fix**: we tried several settings, and none removed it. Solved for detection by not using the whole
brain (L1, L2). Still present in the viewer (O5).

### S9. A WGSL uniform larger than its buffer (P3 viewer)
**Symptom**: the viewer's camera uniform gained two `u32` fields (neurons per fly, alarm bits), padded
with `_pad: vec3<u32>` to make 96 bytes.
**Cause**: a `vec3` member is 16-byte aligned, so the struct became 112 bytes, larger than the 96-byte
buffer. We caught it while reviewing the struct, before running.
**Fix**: pad with three scalar `u32`s (`src/view.wgsl`).
**Lesson**: in WGSL uniforms, vec3 behaves like vec4 for alignment; pad with scalars.

### S10. Cluster flies ran one after another (P3)
**Symptom**: a `cluster` run took about 4 minutes. The 5 flies shared one circuit on the GPU and each
played the telemetry in turn, with its weights swapped in.
**Cause**: the simulation is bound by dispatches (3 per 0.1 ms step), not by neuron count, so 5 runs
cost 5x.
**Fix**: one simulation holding 5 disjoint copies of the circuit (`Synapses::replicate`,
`Plastic::replicate`). The shared `Player` (`src/detect.rs`) feeds each fly's events into its own
copy, and every fly learns only from its own labels (`MushroomBody::of_fly`). A run now takes 56 s,
with identical held-out results. Cost: each fly is a full copy (about 3 MB of GPU memory, not
250 KB), and 18-bit neuron ids limited one simulation to 28 circuit flies (raised to 56 in S16).
**Bonus**: this made the live cluster viewer (`watch`) possible, since all flies advance together.

### S11. Driving the viewer step by step (P3 viewer)
**Symptom**: playback was a single function that ran to the end, and the viewer needs one frame at
a time.
**Fix**: the `Player` advances one 1 ms bin per call and reports when a telemetry second ends, and
the `Coordinator` takes one second at a time. `detect`, `cluster` and `watch` all use them, so the
viewer shows exactly what the batch commands compute. The viewer is now generic over a `Driver`:
the whole brain (`view::Brain`) or the cluster (`cluster::Watch`).
**Shortcut**: `Watch` leaks the telemetry and the trained cluster (`Box::leak`) so the `Player` can
borrow them for the life of the window. That is fine for a process that exits when the window
closes.

### S12. Every launch retrained the cluster (P3, was open issue O6)
**Symptom**: `watch` showed a blank window for about 40 s on every launch, and `cluster` spent the
same time before playing anything. Every run retrained all five flies from scratch.
**Cause**: training plays the 2400 s training file twice: once learning (19.5 s), once replaying
without learning to calibrate thresholds (16.9 s).
**Fix**: the trained weights and thresholds are cached in `data/cache/cluster-<key>.bin` (now `cluster<k>-<key>.bin`, S17; 1.2 MB,
`cluster::build`). The key hashes the training file and the FlySOC binary, so new training data or
any rebuild retrains, and every other launch loads instantly. Results are identical with and
without the cache. Startup now prints how long each step takes, and `watch` prints how long each
playback loop took.
**Leftover**: `detect --train` (one fly, a few seconds) is not cached.

### S13. The cluster flies looked like blobs (P3 viewer)
**Symptom**: in `watch`, each fly was just its 9,262-neuron circuit: two antennal lobes, two
mushroom body cups and the lateral horns. Floating alone, the round clumps did not read as brains, and the
whole-brain viewer looked far more detailed.
**Fix**: each fly is drawn inside its whole brain: all 138,639 neurons as a dim outline coloured by
super class (optic lobes blue, central brain orange and so on), with the simulated circuit lit in its
real position. Context points are marked `GHOST | fly` in the scene's index buffer, never flash, and
turn red with their fly's alarm (`src/view.wgsl`). That is about 740,000 points per frame, which
the GPU draws easily.

### S14. Checking what the viewer looks like without a window (P3 viewer)
**Symptom**: there was no way to check the viewer's look without opening a window, and desktop
screenshots capture far more than the FlySOC window.
**Fix**: `snapshot` renders the `watch` view at a chosen telemetry second into an offscreen texture
and writes a PPM image (`view::snapshot`). The drawing code moved into a `Renderer` that draws into
either the window or the offscreen texture, so the image matches the live view. PPM avoids a PNG
dependency; convert it with any image tool.
**Found with it, right away**:
- At the first brightness, the whole-brain outlines were nearly invisible (optic lobes barely
  showed). Context points are now at 0.03 glow instead of 0.012.
- A row of four brains is too wide for 16:9. The outer brains were cut off, or everything was tiny
  when zoomed out. The layout is now the team as a 2x2 grid on the left and the single fly on the
  right.

### M8. Unrelated look-alikes made the cluster quorum (P3)
**Symptom**: with history components, the cluster alerted on 9/10 look-alikes on the test file
(the single fly on 6/10).
**Cause**: the coordinator only asked "did 2 specialists fire within 300 s?". The test file's
look-alikes come about 70 s apart, so two flies firing on two unrelated benign oddities made the
quorum.
**Fix**: entity correlation (`cluster::Coordinator`). Each fly names suspects: the entities behind
its most extreme history count among its events of the last 20 s (`Player::suspects`), and the
quorum must agree about the same entity. Look-alike alerts went 9/10 → 3/10 on test and 6/10 → 2/10
on the holdout, and incidents now say which host or user they are about. Both holdout incidents
named the right one.

### S15. Making the cluster faster (P3)
**Symptom**: a cluster run took about 55 s: training 20 s, calibration 18 s, playback 17 s.
**Measured, not guessed**: `perf` had no access to hardware events, so we timed the three
phases with temporary instrumentation (removed afterwards). Playback of 2417 s: turning events into
input 0.8 s (CPU), recording GPU commands 6.0 s (CPU, the same with no events), waiting for the GPU
10.7 s (3.3 s with no events). The GPU is the bottleneck: about 14 µs per 0.1 ms step for 5 flies,
mostly launch latency of 3 dependent dispatches per step.
**What we did**:
- Input was uploaded as a full array (185 KB for 5 flies) for every 1 ms bin with an event, with
  one submit per bin. It is now a list of the neurons to fire, applied on the GPU by `inject`, sent in
  batches of 5 bins. A first version batched a whole second per submit and was *slower* (71 s vs
  55 s): it removed the overlap between the CPU recording one bin and the GPU running the previous one.
- The `tick` dispatch is gone (3 → 2 dispatches per step). Workgroup 0 of `deliver` advances the clock
  and resets the next step's spike counter. Two counters alternate, because the current one is
  `deliver`'s indirect argument. The other workgroups take the step's time from the spiking
  neuron's `last` instead of the clock, which may already have moved on.

**Result**: cached playback 18.1 → 16.1 s, a full run about 55 → 52 s, the whole-brain bench 9.2x →
9.6x real time. Scorecards and the whole-brain spike count (66,129) are identical.
**Not done**: going further needs fewer steps (a larger time step changes the model) or fewer
dependent dispatches, which wgpu cannot do without global barriers.
**Lesson**: we assumed the input upload was the cost, and it was not. Measure the phases first.

### S16. Only 28 flies fit in one simulation (P3 ensemble)
**Symptom**: `FLYSOC_REPLICAS=6` (30 flies) panicked at once with "packed post ids have 18 bits".
**Cause**: each synapse is one u32: target neuron in the low 18 bits, signed count in the high 14.
18 bits address 262,144 neurons, enough for the whole brain (138,639) but only 28 copies of the
9,262-neuron circuit.
**Fix**: 19 bits for the target, 13 for the count (`sim::POST_BITS`, mask and shift in
`sim.wgsl`'s `deliver`). The largest |count| in FlyWire 783 is 2405, which fits 13 signed bits
(±4095). The limit is now 2^19 = 524,288 neurons, 56 circuits. `data/fly.bin` keeps the 18-bit
packing, and `Fly::load` repacks, so an old file cannot be misread silently. Scorecards for 5 flies
are identical before and after.

### S17. Fly counts overwrote each other's training cache (P3 ensemble)
**Symptom**: while comparing fly counts, every run retrained, and the 50-fly viewer would have
lost its training to the next 30-fly run.
**Cause**: the cache name (S12) hashed the training file and binary but not the number of flies.
A different count failed the size check, retrained, and saved over the same file.
**Fix**: the name includes the fly count, `data/cache/cluster<k>-<key>.bin` (`cluster::build`).

---

## Solved: data and encoding

### E1. FlyWire data access (P0)
**Symptom**: FlyWire Codex downloads need a login.
**Fix**: we use the public export from Shiu et al. 2024 (`Connectivity_783.parquet`,
`Completeness_783.csv`) and the `flywire_annotations` supplemental file for positions and cell
types. 99.5% of IDs matched, and only 14 neurons had no position (they are placed at the centroid).
**Lesson**: check ID overlap before trusting a join across sources.

### E2. Input never left the first layer (P1)
**Symptom**: events were hashed into random sensory neurons. Descending neurons stayed silent and
nothing propagated.
**Cause**: two thirds of "sensory" neurons are photoreceptors, and each event touched a few unrelated
neurons from mixed senses.
**Fix**: use the olfactory pathway. Each value is an "odour" that fires the receptor neurons of
whole glomeruli. About 43 receptors converge on a few projection neurons, so the signal carries on to
the Kenyon cells.

### E3. One receptor spike per event barely reached Kenyon cells (P3)
**Symptom**: one isolated event gave about 25 projection neuron spikes but only 0 to 5 Kenyon cell
spikes. Quiet intrusion stages (0.25 to 2 events/s) produced no response at all.
**Cause**: Kenyon cells only fire when several inputs arrive together, and one synchronous spike is
a single brief pulse. Using more glomeruli per event helped only a little (about 2.4 Kenyon spikes).
**Fix**: puffs. Each event makes its receptors fire 5 spikes 4 ms apart (`PUFF_SPIKES`,
`PUFF_GAP_MS`), like a real odour response. This gives about 170 Kenyon spikes per event, still a
small fraction of 5,177 cells.

### E4. Hashing a whole event key prevented generalisation (P3)
**Symptom**: the authorised scanner could never become familiar.
**Cause**: "scanner, port 123" and "scanner, port 456" hashed to unrelated odours.
**Fix**: odours are built from components, one per field (`Event::features`). Each component gets 2
glomeruli, so the scanner's source becomes a familiar component. For DNS, the components are the base
domain and the first label's length bucket, so exfiltration through random subdomains still looks
alike even though every name is new.

### E5. Only 53 input channels (P3)
**Symptom**: with one glomerulus per key, hundreds of benign keys covered all 53 glomeruli, so
everything looked familiar.
**Fix**: combinations of glomeruli per event (E4), as real odours use. 3 of 53 already allows about
23,000 combinations.

### E6. Rust's standard hasher is not stable
**Symptom**: none yet, but trained flies depend on the same value always mapping to the same
glomeruli.
**Fix**: FNV-1a (`detect::fnv`), which is fixed forever, unlike `DefaultHasher`, which may change
between Rust releases.

### E7. Per-event novelty could not see scans and sprays (P3, was open issues O2 and O3)
**Symptom**: the identity fly missed the password spray (0/2), rating it below a user mistyping
(68 vs 83 output spikes/s). The network fly missed the slow scan (0/2): 12 spikes/s during the scan,
12 during the authorised scanner, 9 during plain traffic.
**Cause**: both attacks are patterns across events. Each failed login of a spray looks like a typo,
and one scan connection every 3 s drowns in 20 normal ones per second.
**Fix**: `History` (`src/detect.rs`) adds one component per event: how many distinct ports this
source touched, users failing from this source, processes on this host, or names under this base
domain in the last 60 s, bucketed by powers of two. On the holdout, identity catches 2/2 sprays and
network 1/2 slow scans.

### E8. History components were drowned out (P3)
**Symptom**: with 2 glomeruli per history component, like every other component, spray and typo
still looked alike (80 vs 76 identity output spikes/s on the test file).
**Cause**: an auth event has 4 field components (8 glomeruli) against 1 history component
(2 glomeruli), and a failed login of any kind is rare, so "fail" dominated the odour.
**Fix**: history components get 4 glomeruli (`GLOMERULI_PER_HISTORY`). Spray vs typo became 95 vs 71,
slow scan vs authorised scanner 23 vs 16, and exfiltration vs new sites 190 vs 39.

### E9. Results depended on a lucky glomerulus hashing (P3 ensemble, was open issue O7)
**Symptom**: summing R individuals per role (`FLYSOC_REPLICAS`, README "More flies") should average
away noise. Instead, on cluster_eval_21-25 rule D's false-alert seconds go 0 (5 flies) → 4 (10) →
111 (15) → 189 (30) → 115 (50), and the single-fly role's go 3 → 25 → 211 → 229 → 178. Detection gets
~30 s faster and look-alikes stay flat (23-27/50). It is not one bad file: with 15 flies every eval
file has 10-46 false seconds under D.
**What we know**: each role's threshold is the highest calm-training evidence. With 3 individuals the
single fly's threshold is 2.6x the 1-individual one (118.9 vs 45.9 spikes/s), not 3x. So the new
individuals are quieter on training data than individual 0, yet fire on new benign test traffic.
**Hypothesis (untested)**: the encoding was tuned with individual 0's glomerulus hashing (E3-E8 were
tuned on test files), so other hashings put features on colliding glomeruli and generalise worse.
**Tested**: each individual alone (`FLYSOC_SALT`, 5 flies, eval set, rule D / single-fly role):

| individual | D caught | D look-alikes | D false s | single false s |
|---|---|---|---|---|
| 0 (the original) | 10/10 | 25/50 | 0 | 3 |
| 1 | 10/10 | 18/50 | 8 | 39 |
| 2 | 10/10 | 15/50 | 229 | 261 |
| 3 | 10/10 | 20/50 | 106 | 110 |
| 4 | 9/10 | 13/50 | 127 | 182 |

So the hypothesis holds: individual 0 is the outlier, not the norm. Results depend on which
features happen to share glomeruli, and the encoding was tuned on individual 0's draw. Summing
individuals mixes in the worse ones. Every earlier result is one lucky draw of the hashing.
**Cause**: 53 glomeruli, and an event lights about 12 of them (E5, E8). History components carry the
detection signal, but they hash into the same glomeruli as very common fields (`result=ok`,
`dport=443`), which training teaches the fly to ignore.
**Fix**: the last 13 of the 53 glomeruli are reserved for history components, and no field hashes
into them (`HISTORY_GLOMERULI`, `Encoder::neurons`). A first try hashed history into the 13 reserved
glomeruli: false alarms vanished for every individual, but individuals 1 and 2 caught only 5/10,
because "6 ports" and "1 port" now collided with each other. History values are magnitudes, so they
are not hashed at all: bucket b lights reserved glomeruli b to b+3 (an ordinal code, the same in
every individual). Eval set, rule D, each individual alone:

| individual | caught | median first alert | look-alikes | false s (before → after) |
|---|---|---|---|---|
| 0 | 10/10 | +82 s (was +70) | 23/50 | 0 → 0 |
| 1 | 10/10 | +626 s | 11/50 | 8 → 0 |
| 2 | 10/10 | +625 s | 18/50 | 229 → 0 |
| 3 | 10/10 | +105 s | 22/50 | 106 → 0 |
| 4 | 10/10 (was 9) | +448 s | 19/50 | 127 → 0 |

Every individual now catches everything without false alarms. The remaining lottery is speed,
from the hashed fields. Chosen on the eval set; the final-set numbers in README are after this fix,
and the single fly's slowness there was fixed by L7. Phase 2 moved from 1/502 to 2/502 false windows.
**Lesson**: tuning on one random draw of a hash tunes on that draw. Vary the seed before trusting a
result.

### E10. History over one minute could not see low-and-slow attacks (P4, was open issue O11)
**Symptom**: blue retrained on red's 3 best intrusions (`red.py harden`) did no better against
them than the original blue (8/12 caught each, L8). Red's #2 and #3 scan 37 ports over 900 s and
spread exfiltration over 1600 s.
**First guess, wrong**: learning only depresses Kenyon cell → MBON synapses in safe windows, and
attack windows only restore weights toward their start (L5), so already-novel smells teach blue
nothing. Letting attack windows potentiate up to a cap changed nothing beyond noise. Rule D on the
eval set and the harden duel (original vs retrained blue, replays caught of 12):

| attack windows | eval D first alert, look-alikes, false s | duel |
|---|---|---|
| restore to start (current) | +88 s, 22/50, 0 | 8 vs 8 |
| potentiate to 1.5x | +86 s, 22/50, 0 | - |
| potentiate to 2x | +86 s, 23/50, 0 | 7 vs 7 |
| potentiate to 4x | +74 s, 24/50, 0 | 8 vs 7 |
| only synapses not depressed, to 1x | +88 s, 22/50, 0 | 7 vs 7 |
| only synapses not depressed, to 4x | +86 s, 22/50, 0 | 8 vs 7 |

Raw scorecards in `data/runs/cap/`.
**Cause**: every history count looked back 60 s. One port every 24 s is 2-3 distinct ports a
minute, like any workstation; ~8 exfiltration names a minute is below what benign CDN traffic
shows (21). The smells were the same as benign ones, so no learning rule could separate them.
Over 15 minutes benign counts barely grow (at most 6 ports per workstation, 1 failed user per
source, 30 names per domain, in `cluster_calib.jsonl`), while the slow stages pile up (37 ports,
~114 names).
**Tried**: one longer window for ports, failed users and DNS names. 300 s: eval rule D +210 s, 2
false seconds; 900 s: +443 s, 4 false seconds (from +88 s, 0). Slow genomes improved (0.84 → 0.70
at 900 s on 5 backgrounds), fast intrusions got slower: one window cannot serve both.
**Fix**: both windows. Ports, failed users and DNS names get a 60 s and a 15-minute component
(`LONG_HISTORY_S` in `detect.rs`, `name_long=bucket`), each in its own ordinal code of 10 reserved
glomeruli (`HISTORY_GLOMERULI_TWO_CODES`). Processes keep only 60 s: benign hosts cycle through
all their processes within minutes. The first version gave every fly 20 reserved glomeruli, which
cost the processes-only endpoint fly field glomeruli for nothing (3/10 caught, 117 false seconds
on the eval set); it now keeps one code of 13 and is back to exactly 5/10, 20. Suspects use the
15-minute count.
**Result**: eval set, rule D: +87 s, 23/50, 0 false seconds (was +88 s, 22/50, 0). Final set: +89 s
(was +360 s), 8 of 10 caught during the scan (was 5), 20/50 look-alikes (was 19), 2 false seconds
(was 0). Against red on 20 fresh backgrounds, mean progress 0.58, 0.79, 0.79, 0.33 instead of 0.60,
0.83, 0.83, 0.53: the baseline-paced intrusion is caught much earlier, but red's slow scan still
gets through (O12). The harden duel stays even (O11's symptom remains: 4 vs 5 of 12 on 7001-7003,
15 vs 15 of 20 on 8001-8005), which is expected while O12 hides the slow scan from rule D.
**Cost**: Phase 2's port-scan test lost its learning gain. Trained, the fly now catches 36/40 scan
windows 1 s in with 3/502 false alerts, like the untrained fly (was 40/40, 0 s, 2/502). That test is
saturated: the untrained fly already catches every scan within 1 s.
**Lesson**: when learning cannot separate two things, check whether the input can. Also, 5
backgrounds were not enough to judge red: they said this fixed the slow scan, 20 said it did not.

---

## Solved: circuit and learning

### O17. Sleep that overwrites the day's weights destroys what attacks taught (P10, fixed; no gain yet)
**Symptom**: `MushroomBody::sleep` as first built set every output weight to
$w^0 e^{-f/r}$ from its safe-second frequency $f$, replacing the day's weight. Eval sets
(`data/runs/p10/z*`):

| | LANL eval, identity episodes attack / false | synthetic eval, rule D | synthetic network fly |
|---|---|---|---|
| no sleep (default) | 10 / 0 | +87 s, 23/50, 0 false s | 10/10, +34 s |
| sleep, r = 0.005 | 10 / 0 | +624 s, 12/50, 0 | 6/10, +324 s |
| sleep, r = 0.02 | 12 / 1 | +633 s, 10/50, 0 | 10/10, +53 s |

The probe (README "Phase 9") still showed no readout response rising with the failed-users count.
**Cause**: sleep ignored attack seconds and threw away the day's weights, including what attack
seconds restored. Kenyon cells are shared between odours: a cell that signals a scan also fires in
ordinary traffic, so its frequency is high and sleep silenced it. The Lean theorem
`night_forgets_the_weight` states the overwrite exactly; it holds, and it is the flaw.
**Fix**: sleep only gives weight back, $w \leftarrow \max(w, w^0 e^{-f/r})$ (`MushroomBody::sleep`,
`floor`): what attacks and common patterns taught by day stays, a pattern met harmlessly once or
twice is restored. Lean: `sleep_never_lowers`, `sleep_keeps_day_learning`,
`days_and_nights_bounded` replace the overwrite theorem; the Rust tests fail on the overwrite
version (4 tests) and on min for max (9).

| restore-only sleep | LANL eval, identity attack / false | synthetic eval, rule D | rule E | network fly |
|---|---|---|---|---|
| r = 0.005 | 11 / 0 | +87 s, 23/50, 0 false s | +74 s, 34/50, 5 | 10/10, +34 s |
| r = 0.02 | 10 / 1 | +88 s, 23/50, 0 | +78 s, 34/50, 5 | 10/10, +34 s |

Safe: synthetic results are the default's to the second. But it changes nothing that matters, and
the probe is still flat (readout added per logon at counts 1..16: 0, 0, 1, 1, 0, 16, 5, 0, ...,
7; count 6 responds in every variant, so that is the background, not the count). Sleep stays
opt-in (`FLYSOC_SLEEP=1`), off by default.
**Lesson**: the hypothesis behind it, that one harmless sighting over-depresses a rare count's
synapses, is mostly wrong. With one failure a minute the 60-second code always reads 1, and
neighbouring 15-minute buckets share 3 of 4 glomeruli (ordinal code, O7), so a count of 16 lights
nearly the same Kenyon cells as a count of 2. No learning rule can separate cells the encoding has
merged: the next step is the encoding (Phase 9).

### L1. In the whole brain, every input looked the same to the mushroom body (P2)
**Symptom**: scan, burst and spontaneous ignitions each fired about 3,200 of 5,177 Kenyon cells (60%),
with 88 to 97% identical patterns. No learning rule could separate them. Real flies use 5 to 10%.
**Cause**: the brain-wide ignition (S8) drowned out the odour's identity.
**Fix**: see L2 and L3.

### L2. The smell circuit alone still ran away (P2)
**Symptom**: the extracted olfactory to mushroom body circuit (9,262 neurons) still fired forever
without adaptation. Even with adaptation it ignited 27 times in 600 s.
**Cause**: excitatory loops a point-neuron model cannot handle. Kenyon cell → Kenyon cell connections
are 40% of the circuit's connections, all excitatory and axon-to-axon. After cutting them, receptor
neurons kept firing from synapses onto their axon terminals, and then projection, local and lateral
horn neurons kept each other going. In a real fly these synapses modulate release; in a point
neuron they trigger spikes.
**Fix**: a layered rule (`detect::circuit`). Keep every inhibitory connection and only excitatory
connections that go forward a layer (receptors → antennal lobe → Kenyon cells and lateral horn →
output neurons). The circuit is then stable with no adaptation (the Shiu model unchanged), Kenyon
coding is sparse (about 1%), and scan and burst patterns have a cosine similarity of 0.13 (from 0.93).
Standard mushroom body models are feedforward with APL inhibition, too.
**Lesson**: we chased loops one at a time twice before switching to a rule. Look for the principle
sooner.

### L3. Dopamine neurons as fast excitation (P2)
**Symptom**: the connectome includes dopamine neurons, and the model would treat their synapses as
ordinary excitation.
**Fix**: dopamine neurons (DAN, DPM) are not simulated. In flies they modulate learning, so they
became the learning signal instead (L5). APL, the inhibitory feedback neuron that keeps Kenyon cells
sparse, stays in.

### L4. Output neurons were silent before training (P2)
**Symptom**: with sparse Kenyon coding, MBONs never fired.
**Cause**: raw synapse counts are not enough at about 1% Kenyon activity.
**Fix**: plastic Kenyon cell → MBON weights start at `INIT_GAIN` (16x) their synapse count. Learning
only lowers them from there.

### L5. Learning that only forgets (P2, P3)
**Symptom**: first it over-depressed (trained scans averaged 3.4 MBON spikes; only 13 of 50 scan windows
alerted). In P3 every fly became nearly silent after training, attacks included.
**Cause**: every Kenyon cell that fired in a safe window lost its output, permanently. With busy
traffic, that is nearly every Kenyon cell.
**Fix**: tuned the gain and rate (`INIT_GAIN` 16, `LR_SAFE` 0.1), then added `RECOVERY`: every weight
drifts 0.2% back toward its start each window. "Familiar" now means "seen often", not "seen once".

### L6. One-sided thresholds (P1, P2)
**Symptom**: after training, benign traffic gave exactly 0 output spikes, so mean + 4σ came out as
0. A few stray spikes then raised alerts.
**Fix**: a minimum (`MIN_ALERT`, 20 MBON spikes; scans drive hundreds). In P3 thresholds come from
replaying training data (M4).

### L7. Thresholds hung on the single highest calm second (P3, P4; was open issue O8)
**Symptom**: on the final set the single fly, and so rule D, caught 5 of 10 intrusions only when
exfiltration began (+610 s; D median +354 s), although the network fly saw each scan within 70 s.
**Cause**: each fly fired only above the highest evidence on any calm training second. One unusual
calm second set the bar for the whole run, and the bar grows with the length of training.
**Fix**: the 99.9th percentile of calm evidence (`CALM_QUANTILE` in `cluster.rs`). Eval set, rule D:

| calm threshold | median first alert | look-alikes | false s |
|---|---|---|---|
| maximum | +82 s | 23/50 | 0 |
| 99.9th percentile | +64 s | 24/50 | 0 |
| 99.5th | +56 s | 28/50 | 5 |
| 99th | +55 s | 30/50 | 7 |

Chosen on the eval set. On the final set D went from +354 s to +94 s, still with 0 false seconds.
It did not fix O9 (now L8), which it was meant for.

### L8. Thresholds depended on which benign bursts the training file contained (P3, P4; was open issue O9)
**Symptom**: blue retrained on the training file plus red's 3 best intrusions (`red.py harden`,
2400 s → 11,600 s of training) caught fewer of red's intrusions than the original blue: 7/12
against 10/12, replayed into 3 backgrounds neither had seen. The first guess, that the maximum
grows with file length, was wrong: the 99.9th percentile (L7) gave the same result.
**Cause**: found with `tools/o9.py`, which prints every fly's threshold and its peak evidence per
stage (raw output in `data/runs/o9_peaks.txt`). The identity fly's threshold rose from 28.2 to
47.5, and with it spray detection fell from 10/12 to 6/12, while its evidence on red's stages
barely moved. The new threshold came from seconds 8259-8270 of the hardened file: a random cluster
of 9 ordinary logins in 3 s, which drove the identity fly to 300 MBON spikes/s. The original blue
responds to that same burst just as strongly (evidence 49.3 vs 51.8), so this was calibration, not
learning. Only 2,855 of the hardened file's seconds were calm (red's slow stages make most of it
unsafe), and the original file had ~1,700: the 99.9th percentile was the 2nd or 3rd highest second,
and so depended on which rare bursts a file happened to contain. The original blue's low threshold
was luck; it would false-alarm on such a burst.
**Tried, no help**: divisive gain control, scoring MBON spikes per Kenyon cell spike instead of per
second (MBON output scales with Kenyon input at a near-constant ~0.25 for one login and for the
burst). Offline on the eval set, false-alarm seconds stayed the same or rose for every fly at every
offset tried, and endpoint caught 6-7/10 either way: dividing removes signal along with volume.
**Fix**: thresholds are set on the calm seconds of the training replay plus a calibration replay
of `data/telemetry/cluster_calib.jsonl` (12,000 s of benign traffic with every look-alike 6 times,
written by `tools/gen_intrusion.py`): ~14,000 calm seconds (`CALIBRATION` in `cluster.rs`, part of
the cache key). With more calm seconds the quantile was chosen again on the eval set, rule D:

| calm quantile | median first alert | look-alikes | false s |
|---|---|---|---|
| 99th | +64 s | 26/50 | 0 |
| **99.5th (chosen)** | +88 s | 22/50 | 0 |
| 99.8th | +107 s | 20/50 | 0 |
| 99.9th | +372 s | 19/50 | 0 |
| 99.95th | +612 s | 17/50 | 0 |

99.5th is clear of the cliff between 99.8th and 99.9th, and about 70 calm seconds lie above it, so
no single burst moves it. Raw scorecards in `data/runs/calib/`.
**Result**: the harden duel now comes out equal (8/12 both; then E10). Final set, rule D: 10/10, 19/50
look-alikes (was 22), 0 false seconds, median first alert +360 s (was +94 s). The medians are
bimodal: each intrusion is caught during the scan (+20 to +117 s) or at exfiltration (~+610 s);
D catches 5/10 early on the final set and 9/10 on the eval set. Calibration adds ~77 s to the
first run of a training file.
**Lesson**: a high quantile of a small sample is just one of its largest values. Count how many
samples lie above a threshold before trusting it.

---

## Solved: measurement and evaluation

### M1. A lucky test result (P1)
**Symptom**: "detected 0 s after start, no false alerts".
**Cause**: the whole brain ignited about every 80 s, and the single test scan started at t = 80. The
detection may have been a scheduled ignition.
**Fix**: test files with several incidents at different times. A 600 s benign-only file gives an
honest false-alert rate, because incidents every minute were resetting the oscillator and hiding its
false alerts.
**Lesson**: one incident is an anecdote. Use several, at varied times.

### M2. Tuning on the test set (P2, P3)
**Symptom**: settings chosen by sweeping against `test.jsonl` flatter results on that file.
**Fix**: a third seed, `holdout.jsonl` / `cluster_holdout.jsonl`, never used for tuning. README numbers
come from it.

### M3. Responses outlast the incident (P2, P3)
**Symptom**: the second after a scan ends, labelled plain benign, alerted and counted as a false
alert.
**Cause**: 1 s of telemetry is only 50 ms of fly time, so the response spills into the next window.
In P3 the 20 s evidence average remembers about 60 s.
**Fix**: alerts within `TAIL_S` after an incident count as part of it (2 s in `detect`, 60 s in
`cluster`). This applies equally to every fly, so comparisons stay fair.

### M4. Thresholds from a baseline without look-alikes (P3)
**Symptom**: the DNS fly raised 29 false alert seconds. Its threshold came from a 300 s benign
baseline that contains no look-alikes.
**Fix**: after training, each fly replays its training data without learning and fires only above the
highest evidence it showed on safe training seconds, look-alikes included (`cluster::run`). The
separate baseline file is no longer needed for `cluster`.

### M5. Noisy single seconds (P3)
**Symptom**: ordinary benign seconds reached 170 to 420 MBON spikes at their peaks.
**Fix**: the coordinator uses evidence averaged over about 20 s (`cluster::evidence`). Intrusion stages
last minutes anyway.

### M6. Measuring memory
**Symptom**: the first attempts measured nothing. GNU `time` is not installed, and `nvidia-smi`
sampled after a short run had already ended.
**Fix**: sample a longer run (`detect` or `cluster`) while it is still running. For host memory,
use Python's `resource.getrusage` or `/proc/<pid>/smaps_rollup`, and `nvidia-smi
--query-compute-apps` for GPU.

### M7. Offline analysis disagreed with FlySOC about when a fly alarms
**Symptom**: recomputing the flies' alarms in pandas from a `FLYSOC_TRACE` file showed the single
fly red for 14 s at the start of the holdout file. FlySOC's own scorecard and viewer showed no such
thing.
**Cause**: `ewm(adjust=False)` starts the moving average at the first value. FlySOC starts it at 0
(`Coordinator::second`), so the first seconds differ.
**Fix**: prepend a 0 before computing the average in pandas. The two then agree.
**Lesson**: when re-deriving a result outside the code, match its initial conditions, and check
against the code's own output before drawing conclusions.

### M9. Two intrusions and ten look-alikes are too few to compare rules (P3)
**Symptom**: on `cluster_test`, coordinator rule C (all five flies vote) beat the single fly on
speed and look-alikes. On `cluster_holdout` it lost on both, and the single fly's 0/10 look-alikes
looked perfect.
**Cause**: one incident more or less flips the comparison. The single fly's perfect holdout score was
luck: over 50 look-alikes it alerts on 23 to 29.
**Fix**: two sets of 5 files with random timings, each with 10 intrusions and 50 look-alikes
(`gen_intrusion.py`). `cluster_eval_*` is for choosing (it chose rule D), and `cluster_final_*` is
never used for a choice; the README reports it.
**Lesson**: size the evaluation to the size of the differences you want to see, and keep the set
you report separate from the one you choose with. Differences of a few alerts out of 50 are still
noise.

---

### M10. "Look-alikes alerted" counted coincidences, not false alarms (P3, P4)
**Symptom**: the scorecard said rule D alerts on 20 of 50 look-alikes on the final set (E: 24), which
reads as a false-positive rate near 50%.
**Cause**: the scorecard counts an episode as alerted when any alert fires during it, about any
entity. The eval and final files overlay 10 look-alikes on 2 intrusions in 40 minutes, on a network
of 5 servers: a scan or an admin session usually shares a server with an intrusion running at the
same time, and the alert about that server is about the intrusion. Of the 8 look-alike episodes
that rule D's alerts named an entity of on the eval set, 7 had an intrusion on the same server at
that moment.
**Fix**: `tools/attribution.py` scores `flysoc cluster`'s JSON alerts as an analyst's queue:
alerts about one entity less than 60 s apart are one alert, attributed to an intrusion if the entity
takes part in one at that time, else to a look-alike, else to nothing.

| alert queue | eval: alerts, precision | final: alerts, precision | final: first alert naming the intrusion |
|---|---|---|---|
| D, incidents | 44, 91% (1 scanner, 3 nothing) | 43, **79%** (5 scanner, 4 nothing) | +102 s |
| E, incidents + leads | 55, 91% (1 scanner, 4 nothing) | 55, 76% (5 scanner, 8 nothing) | +90 s |

Holdout: 5 alerts (D), 6 (E), all about the 2 intrusions. The scorecard's time-only first alert was
also generous: on the final set, D's first alert *naming one of the intrusion's hosts* is +102 s
(scorecard +89 s), E's +90 s (+60 s). Raw alerts in `data/runs/fp/`.
**Lesson**: score what the analyst sees, an alert about an entity, not a second in which something
fired.

### M11. A weekend calibration set thresholds too low for weekdays (LANL)
**Symptom**: calibrated on day 3, 08:00-12:00, the identity fly was alarmed in 1530 of 6946 benign
seconds (22%) of eval_1 (day 8).
**Cause**: days 3, 4, 10 and 11 carry 155 auth lines/s, the others 205-240: weekends. A quiet day's
calm sets the threshold (30.0) below a busy day's calm.
**Fix**: calibrate on a weekday without red-team activity, day 7, 12:00-16:00
(`FLYSOC_CALIB=data/telemetry/lanl/calib_wd.jsonl`): threshold 39.1, 12 false seconds, both incidents
still caught (+403 s, +38 s by the scorecard). Also found: `tools/lanl.py` wrote `failure` where the
flies expect `fail`; fixing it changed nothing measurable (0.6% of human logons fail).
**Lesson**: real traffic has a week; calibrate on the kind of day you will watch. The evening miss
(O15) says the same for the time of day.

### O10. Red's undetected intrusions were lucky backgrounds (P4)
**Symptom**: in the first red run (8 generations of 8), 19 of 64 candidates were never caught, from
generation 0 on. Replayed into 3 fresh backgrounds, red's 3 best were caught 11 times out of 12
(mean progress 0.56-0.65 instead of 1.0).
**Cause**: every generation scored each candidate on one background. Whether rule D fires depends
on the single fly crossing its threshold, which background traffic pushes either way, so red was
selecting lucky backgrounds, not evasions (the winner's curse).
**Tried**: each candidate scored on 3 fresh backgrounds per generation, ranked by the mean
(`BACKGROUNDS` in `tools/red.py`; the single-background run is kept in `data/runs/red_1bg/`). Red
again found intrusions uncaught on all 3. Replayed into 5 backgrounds never used in evolution
(seeds 8001-8005), its 3 best reached mean progress 0.43, 0.68 and 0.68, against 0.66 for the
unchanged baseline intrusion. Changing one stage at a time: slow exfiltration 0.65, slow spray 0.42,
slow scan 0.64. Blue caught 28 of the 35.
**What it means**: with this blue, when an intrusion is caught depends more on the background
traffic than on the intrusion's pacing. Red's optimiser cannot beat that noise with 3 samples, and
no pacing change reliably evades. Blue missing 1 in 5 regardless is the real weakness.
**Update**: with thresholds calibrated on 14,000 calm seconds (L8), red's #2 and #3 (scan over
900 s, exfiltration over 1600 s) reach progress 0.94 against both blues on backgrounds 7001-7003:
caught only late in exfiltration. On the earlier thresholds they reached 0.68.
**Update 2**: on 20 fresh backgrounds (9001-9020) the picture is clear. With the 60 s history, red
progress was 0.60, 0.83, 0.83 for red's best three and 0.53 for the baseline (50 of 80 caught);
with E10, 0.58, 0.79, 0.79 and 0.33 (44 of 80). Red's slow scan is a real evasion (O12): 5 seeds
(8001-8005) had suggested E10 fixed it (0.84 → 0.52), and that too was luck.
**Update 3**: red now scores each candidate on 8 backgrounds per generation (`BACKGROUNDS`,
`PARALLEL` = 8). The noise is no longer what it finds: its winners hold up on unseen backgrounds
(O13).
**Lesson**: an optimiser finds the noise in its fitness function. Score on several draws, and
re-check winners on draws they never saw.

## Solved: tooling

### D1. Missing Python packages
**Symptom**: system Python has no numpy, pandas or pyarrow.
**Fix**: `tools/convert.py` declares its dependencies inline and runs with `uv run`. One-off analysis
uses `uv run --with numpy --with pandas`.

### D2. The viewer's status was invisible on Hyprland (P3 viewer)
**Symptom**: `watch` put all its status (telemetry second, what is happening, red flies, incidents)
in the window title. Hyprland draws no title bars, so none of it was visible. It also looped
forever with no visible clock, so there was no way to tell how long was left.
**Fix**: `watch` also prints a terminal line whenever the status changes, plus a marker each time it
restarts from 0 (`Watch::describe`). Labels count as "happening" for 10 s after their last event,
otherwise the slow scan (one event every 3 s) would flicker the log. On Hyprland you can also run
`hyprctl clients` to see titles. A text overlay in the window needs a UI library (egui is planned
for Phase 6).

### D3. Setting up Lean and Mathlib (P5)
**Symptom**: `lake new lean math` failed with "reserved package name". In a project named
`FlySOC`, `lake init` then failed to fetch Mathlib: "couldn't find remote ref v4.36.0".
**Cause**: `lean` is a reserved package name. Lake's math template pins Mathlib to the tag of
the newest Lean release (v4.36.0), which Mathlib had not tagged yet; its newest tag was v4.35.0.
**Fix**: the project lives in `proofs/`, with Mathlib pinned to `v4.35.0` in `lakefile.toml` and
the matching `leanprover/lean4:v4.35.0` in `lean-toolchain`. `lake exe cache get` downloads
Mathlib prebuilt (about 7 GB in `proofs/.lake`, which `proofs/.gitignore` ignores), so nothing of
Mathlib is compiled locally.
**Lesson**: pin Mathlib to a tag that exists, and pin the toolchain to match it.


### D4. An experiment ran on a stale binary (P10, O33)
**Symptom**: the first O33 run (timing-rule dreams) reproduced O31's numbers to the digit: network
fly threshold 736.1, the same duel progress.
**Cause**: `cargo test --release` builds the test harness, not `target/release/flysoc`. The run
scripts call the binary, which still held the O31 rule. The cluster cache did not catch it either:
the key holds the binary, so the stale binary found its own stale cache.
**Fix**: `cargo build --release` before every run; the stale output is kept as
`data/runs/o33/stale_binary.txt` and marked invalid. The new run printed its own weight diagnostic
(`dreamt ... synapses moved`), which differs between the rules, so the binary is visible in the log.
**Lesson**: an experiment whose result equals the old one to the digit has probably not run the new
code. Print something from the new code path.

### D5. Nothing pinned the inputs, and the LANL slices could not be rebuilt (P7)
**Symptom**: the README downloaded the connectome from the `main` branches of two GitHub repos;
`flywire_annotations` last changed its file on 2026-09-29, so a later clone could silently convert a
different brain. The time windows of the 21 LANL slices were written nowhere in the repo (the files'
times start at 0), so no one could rebuild `train`, `eval_*` or `final_*`.
**Fix**: `tools/setup.sh` downloads at pinned commits (Shiu `61555bc`/`fc682c4`, annotations
`a83b277`, the exact bytes behind every result) and checks every input and output against
`tools/data.sha256`. `tools/lanl_slices.sh` holds the windows, recovered from the session logs that
made the slices. `.github/workflows/ci.yml` runs the tests, `setup.sh`, `lake build` with an axiom
audit, and a check that the README's copy of the proofs is `proofs/FlySOC.lean`.
**Checked**: rebuilt in a scratch directory, `fly.bin`, `fly.json` and all 23 synthetic files are
byte-identical; a fresh clone runs `setup.sh` in 22 s and passes 41 tests. 17 of 21 LANL slices
rebuild byte for byte. The other 4 (`calib`, `final_1`-`3`, made first) say `"result": "success"`
where `tools/lanl.py` now writes `"ok"`, and nothing else differs. `train.jsonl` says `"ok"` and the
auth odour hashes `result=...`, so this could have changed the published LANL final numbers. It did
not: on the old and the rebuilt `final_1`-`3` the cluster's alerts and every fly's log are
byte-identical (`data/runs/d5/`), because no cluster fly smells that component. The manifest holds
the rebuilt files' hashes; the old ones are kept as they were.
Training is deterministic too: a cold training in the fresh clone and one in this tree (after a
rebuild, so a new cache key) gave byte-identical holdout alerts (447) and scorecards.
**Also found**: `tools/lanl_score.py` named the first suspect it met in a Python set, whose order
changes per process: the same fly log printed "U66@DOM1" in one run and "C17693" in the next. The
counts never depended on it. It now takes the suspects in sorted order.
**Lesson**: a result is reproducible only if its inputs are pinned by hash and the commands that made
them are in the repo. Recovering them from logs worked this time, by luck.

### D6. A replay script measured rule D twice and called one of them rule E (P4)
**Symptom**: replaying O13's genomes against today's flies gave identical numbers for rules D and E
(0.84 / 0.82 / 0.84 / 0.48, caught 34 of 80 for both), which looked like leads had stopped working.
**Cause**: the one-off script imported `tools/red.py` and then set `red.RULE`, but
`first_alert(train, path, rule=RULE)` binds its default when the module is imported, so every
replay scored rule D. Leads did fire: on backgrounds 9102-9104, where D missed genome #2, E caught
it at about +360 s.
**Fix**: the rule comes from `FLYSOC_RULE`, as `red.py` documents, and the script asserts
`red.RULE` matches the rule it reports. Rule E then gave 0.48 / 0.27 / 0.34 / 0.23, 73 of 80 (O13).
**Lesson**: two rules giving byte-identical results over 80 replays is a measurement to doubt
before it is a finding.
