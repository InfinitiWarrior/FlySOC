# A fruit fly connectome as an intrusion detector: what works, what does not, and what can be proved

*Draft (Phase 14). Every number below is a held-out result from README.md or docs/ISSUES.md, and
the entry it comes from is named. When a number there changes, change it here too.*

## TL;DR

- We ran the real wiring of a fruit fly's smell circuit (9,262 neurons from the FlyWire connectome)
  on a GPU and taught it, the way flies learn odours, which security events are harmless.
- **Synthetic data: it works.** The fly names all 10 held-out intrusions with no false alarm
  episode, at a median of +78 s; the fastest baseline that also names all 10 takes 240 s.
- **Real data (LANL): it does not.** On a big network every host and user name is new, so the fly
  reacts to novelty, not attacks. Even fixed, it only matches a plain counter, and on fresh days
  it names 0 of 6 incidents.
- A simple logon-relationship detector, built while diagnosing the fly, does better than every fly
  on LANL (AP 41% under a published fair protocol, against 0.09% for the best graph learner), but
  that is one discovery in one red-team campaign. In a blind test on a second network (DARPA OpTC) it
  beats the published learners on all red-team flows (AP 9.05% against 3.36%) and fails on lateral
  movement (0.04%).
- **The fly's wiring is not shown to matter.** On LANL, 9 of 10 random networks of the same size do as well as
  the real connectome, and a plain count of failed logons catches more incidents (4 of 16 against 2 on
  later days, with as many false cases).
- Lean 4 proves the learning stays bounded and no single fly can raise an incident. The most
  interesting guarantee covers almost nothing in practice, and a correct alarm takes the same
  path through the network as a false one.

## Abstract

We run a 9,262-neuron slice of the FlyWire 783 *Drosophila* connectome, the olfactory pathway from
receptors to mushroom body output neurons, as a spiking network on a GPU. We use it as an anomaly
detector for security telemetry. Events (connections, logons, process starts, DNS queries) become
odours. A dopamine-like signal from labelled harmless traffic depresses Kenyon cell to output
synapses with the plasticity rule Hige et al. measured in flies. Whatever still drives the output
neurons is "not known to be safe". Five flies (four specialists and a generalist) and a
coordinator raise incidents when two of them name the same host or user.

On synthetic telemetry with ten held-out intrusions, the generalist fly names all ten with no false
alarm episode, at a median of 78 s after the intrusion starts. The best of six baselines needs 240 s.
On the real LANL enterprise data the picture reverses:
- the flies that smell host and process names raise false alarms all day, because on a network of
  17,684 computers names are new everywhere;
- the identity fly only matched a plain count of its own input after we stopped it smelling names
  at all;
- on fresh days it names none of six red-team incidents.

A plain logon-relationship detector, built while diagnosing the fly, does better than every fly on
LANL. Under Larroche's 2026 fair protocol it scores AP 41% against 0.09% for the best published
graph learner. That rests on a single discovery. In a blind test on DARPA OpTC its flow version scores
AP 9.05% on all red-team flows against 3.36%, and fails on lateral movement (0.04%).

We prove in Lean 4 that the learning rule keeps every weight in $(0, w^0]$ over any training run and
that no single fly can raise an incident. We then measure that the most interesting trained-fly
guarantee covers almost nothing in practice. A trace of each alarm back through the connectome
shows that a correct alarm and a false one take the same path.

## 1. Introduction

The fruit fly's olfactory system solves a problem a security operations centre also has: from a
stream of mixed signals, learn which ones are harmless, and react to whatever has not been learned
as harmless. A fly learns this with dopamine at the mushroom body. Kenyon cells code odours
sparsely, and dopamine paired with an odour depresses that odour's Kenyon cell to output neuron
synapses (Hige et al. 2015). The full adult connectome (FlyWire 783: Dorkenwald et al. 2024;
Schlegel et al. 2024) and a leaky integrate-and-fire model of it (Shiu et al. 2024) make it possible
to run that circuit as it is wired instead of as an abstraction.

FlySOC asks three questions:
1. Does the real circuit, trained on labelled harmless traffic, detect intrusions?
2. Where it fails, why?
3. What can be proved about it?

We report the failures as fully as the successes. Most of the project's findings are negative,
and they are the more useful part.

## 2. Model

**Circuit.** From the FlyWire 783 connectome (138,639 neurons, 15.1M connections) we take the
olfactory pathway:
- olfactory receptor neurons (ORNs), grouped into 53 glomeruli by cell type;
- antennal lobe projection neurons, local neurons and other antennal lobe classes;
- Kenyon cells (5,177);
- lateral horn neurons;
- mushroom body output neurons (MBONs) and the APL inhibitory neuron.

That is 9,262 neurons. Neurons follow Shiu et al.'s model unchanged: $\tau_m = 20$ ms, $\tau_s =
5$ ms, 0.275 mV per synapse, 1.8 ms delay, 2.2 ms refractory, weights the signed synapse counts. Two
departures make the slice stable without adding adaptation (README "Model"):
- Dopamine neurons are not simulated; they become the learning signal.
- Excitatory connections are kept only where they go forward a layer. Kenyon cell to Kenyon cell
  alone is 40% of the circuit's synapses, and point neurons turn such loops into endless firing.
  All inhibitory connections are kept.

Kenyon cell coding is sparse, about 1% active (flies show 5-10%). The whole brain also runs (at
9.6x real time on one RTX 4090), but it needs spike-frequency adaptation and still "ignites" every
minute or so (O5, S7, S8). The detector uses only the slice.

**Encoding.** Each event field is hashed (FNV-1a) to two glomeruli; a firing receptor gets 250
synapses' worth of input. Per-event novelty alone cannot see a scan or a password spray, which are
many ordinary events (E7). Each event therefore also carries history counts: the number of
distinct values (ports, failed users, processes, DNS names) seen under its key in the last 60 s
and 15 min. A count's bucket $b(n) = \lfloor \log_2 n \rfloor + 1$ lights four neighbouring
glomeruli in a reserved range, so close magnitudes share glomeruli and distant ones do not. The
identity fly smells only its counts, no fields, on a finer scale: every count up to 12 has its own
bucket (O16, O20).

**Learning.** Kenyon cell to MBON weights start at $w^0_j$ (16 times the synapse count). Each
second, with $\alpha_j$ the spikes of synapse $j$'s Kenyon cell, a slow drift $\rho = 0.002$ pulls
every weight back toward $w^0_j$. A safe second then depresses active synapses, $w_j \leftarrow
w_j (1-0.1)^{\alpha_j}$; an attack second moves them back toward $w^0_j$ at rate 0.05. Every step
is a convex combination toward $w^0_j$ or a shrink toward 0, so learning can only teach what is
safe.

**Alarms.** A fly's evidence is a 20 s exponential average of its MBON spikes. It fires above the
99.5th percentile of its evidence on calm seconds from training and a separate calibration file,
and only if the history count behind its suspects is at least 2 (O18).
Four specialists (network, identity, endpoint, DNS) each smell one kind of event; a generalist
smells everything. The coordinator raises an *incident* (rule D) when the generalist fires naming
an entity that a specialist also named within 300 s. Where rule D is silent, it raises a *lead*
(rule E) when a specialist is at least 1.5 times over its threshold and another fly agrees. The
named entity is FlySOC's bookkeeping, not the fly's choice: the entities behind the most extreme
history count among the fly's recent events.

## 3. Evaluation

**Data.**
- Synthetic: telemetry from our own generators (`tools/gen_traffic.py`, `tools/gen_intrusion.py`).
  Fictional networks with benign bursts, an authorised scanner, look-alikes (benign activity
  shaped like attack stages) and intrusions whose stages are ATT&CK techniques: scan, password
  spray, lateral movement, exfiltration.
- Real: the LANL comprehensive cyber-security events (Kent 2015): 58 days, 17,684 computers, a
  red team whose logons are labelled. We use 4-hour slices for training, calibration, evaluation
  and a final set (days 12-14, 12 hours, 6 red-team incidents).

**Discipline.** Every choice was made on evaluation files and is reported once on final files.
Several times that rule was broken or nearly broken, and each case is logged (M1, M2; O23 passed
eval and failed final). LANL contains one intrusion campaign, so every LANL number is a single
campaign, not a rate.

**Scoring.** An alarm episode counts as about the attack only if a computer or account it names
took part in the attack in the 10 minutes before it (`tools/lanl_score.py`, the same for flies and
baselines). Baselines (`tools/baselines.py`, Phase 8) use the flies' threshold rule on the same
calibration files:
- per-source counts: failed users, users, logon destinations, ports;
- per-host processes;
- an isolation forest on nine per-minute counts.

## 4. Results

### 4.1 Synthetic telemetry

On the final set (10 intrusions, 50 look-alikes; README "Baselines"):

| detector | alarm episodes | false | intrusions named | median first naming |
|---|---|---|---|---|
| single (generalist) fly | 21 | 0 | 10 | +78 s |
| network fly | 27 | 5 | 9 | +36 s |
| identity fly | 18 | 0 | 10 | +248 s |
| count: processes | 10 | 0 | 10 | +428 s |
| count: failed users | 44 | 7 | 10 | +240 s |
| count: ports | 1 | 1 | 0 | |
| isolation forest | 3 | 2 | 1 | +249 s |

The flies win on speed, and on the network fly's one real advantage: it learned from labels that
the authorised scanner is harmless and the attacker is not. The scanner sets the port count's
threshold above every real scan, so the count names no intrusion. No unsupervised count can do
that. Scored as an analyst's queue, the default coordinator rule catches all 10 intrusions at a
median of +89 s; 87% of its 45 alerts are about an intrusion (README "Phase 3").

An evolutionary attacker (`tools/red.py`) plays candidate intrusions against the real cluster on
fresh backgrounds. It found a low-and-slow scan that evaded the 60 s history. That led to the
15-minute counts (E10) and to leads (O12). Red then slowed every stage at once and still reached
0.84 of the kill chain on unseen backgrounds (O13). Replayed against the flies after Phases 9-11
on the same backgrounds, leads hold that genome to 0.48 and catch 73 of 80 replays instead of 53.
Red then evolved against these flies and found a smaller spray: failing with only 6 accounts, its
best reaches 0.67 under leads (66 of 80 caught; rule D alone 0.90). Blue's answer is a third lead
rule, F: a specialist naming the same source in a second alarm episode within 600 s, which is what
a slow stage does to a fly. On 20 new backgrounds red's best then reach 0.10-0.12 and all 80
replays are caught. The cost: on the final set the lead queue falls from 85% to 65% precision
(O38). Red then evolved against rule F for 6 generations and found nothing better than a plain fast
intrusion: on 20 new backgrounds its best reach 0.15-0.18, the unchanged intrusion 0.17, and all
80 replays are caught. One search of 48 genomes is not a proof that no gap is left. Most of F's
extra queue entries had no new evidence behind them: a fly naming the same source with the same
count again, as the attacker's ordinary traffic does after its intrusion ends. Rule G (O39) asks for
a count higher than the previous episode's. It holds red as F did (red's best 0.11-0.12, all 80
replays caught) and brings the final lead queue back to 85% precision (67 alerts), first alert at
+44 s. Red has not yet evolved against G.

The synthetic data comes from our own generator. Flies and baselines alike see its assumptions,
and the flies' advantage there says little about real networks. LANL says more.

### 4.2 LANL

On the final slices (README "Baselines"):

| detector | alarm episodes | about the attack | false | incidents named |
|---|---|---|---|---|
| identity fly, final version (counts only, fine scale) | 26 | 19 | 7 | 2 |
| identity fly, first version (names and counts) | 41 | 6 | 35 | 3 |
| endpoint fly | 44 | 0 | 44 | 0 |
| single fly | 33 | 0 | 33 | 0 |
| count: failed users | 45 | 33 | 12 | 2 |
| isolation forest | 9 | 0 | 9 | 0 |

The first identity fly was far less precise than a plain count of its own input. A probe showed
why: it reacted to *new names*, not to how many accounts a source failed with. On a big network,
names are new everywhere (O16). Removing names and giving each small count its own glomeruli
brought it to the count's precision (73%), though the count finds more episodes and names the
incidents sooner (O20).

![Flies against plain baselines on both final sets, scored alike](accuracy.png)

*Left: on synthetic data the flies name intrusions with few false episodes. Right: on LANL every
fly but the identity fly raises only false episodes, and the identity fly at best matches the plain
count of its own input. Drawn by `tools/accuracy_plot.py` from README "Baselines".*

That is the fly catching up with a counter, not beating one. And it does not generalise: on four
fresh days the same setup names **0 of 6** incidents (O24). The coordinator needs two flies to
agree, and only one fly can see this red team, which shows only in logons. So the default queue
held 133 alerts, 1 about the red team (O21).

**The relationship detector.** Diagnosing the identity fly led to a plain detector with no fly in
it. The literature's lead was Hopper (Ho et al. 2021), which
detects lateral movement from credential switches. Credential switching alone found 0 of 9 development
incidents, so the detector counts three signals per source over an hour, learning only from human
accounts:
- logons whose (user, source, destination) pairs are all new;
- failed users;
- new destinations.

Two signals above their lines put the source on a watchlist, and each later successful logon from
it is a lead. On LANL it names 21 of 25 incidents with 3 false queue
entries, where the identity fly names 6 of 25 with 39 (O25, O26).

Under Larroche's (2026) fair protocol it scores AP 41.1% per event, against 0.09% for Argus, 0.02%
for Euler and 0.00% for Pikachu (Larroche's table). The protocol scores every remote logon over all
58 days. That 41% is **one discovery**: C17693 is listed on day 8.42, and 616 of its 1,356 later
logons are the red team's. Larroche notes that almost all of LANL's labelled malicious logons come
from that one host, so finding it is most of what the per-event AP can reward. It finds 1 of the
red team's 4 source computers, 6.7 days after that computer's first red logon. Its AUC (0.952) trails the graph learners, and its rules were chosen on
LANL with labels in view (O25-O27, O32).

**Does the wiring matter?** (O41, O45). We replaced the connectome with fake ones that have the same
neurons, synapse count and weights, 10 seeds per kind, and trained and calibrated each the same way. A
fake was called as good as the real one, by a rule fixed before the runs, if it caught at least as many LANL
eval incidents (2 of 9) with at most 3 false cases in 3 shifts.

| wiring | what is kept | as good as the real one (95% interval) | false cases |
|---|---|---|---|
| real | everything | - | 0 |
| rewired | connection counts and layers | 6 of 10 (26-88%) | 3-4, two seeds 11 and 27 |
| shuffled | connection counts | 7 of 10 (35-93%) | 2-4 |
| random | neither | 9 of 10 (55-100%) | 2-4 |

By that rule neither the exact partners, the layers nor the connection counts are shown to do any work.
The wiring changes which incidents are caught, not how many. The real connectome is the only one
without a false case, but we noticed that afterwards, chose its flies on the same slices, and it raises 4 on
later days. Nine incidents cannot rule out a small benefit.

**Boring models, later days and misses** (O45, README "Boring models, later days, misses"). Logistic
regression and gradient boosting were trained on per-minute counts with the red team's labels up to
day 6, which the flies never see. All detectors are trained and calibrated by day 7 and tested on later
days. Precision counts linked alert cases; brackets are exact 95% intervals.

| LANL detector | eval precision | eval recall | final precision | final recall | final false cases |
|---|---|---|---|---|---|
| fly team | 4/4 (40-100%) | 2/9 (3-60%) | 5/9 (21-86%) | 2/16 (2-38%) | 4 |
| count: failed users | 7/12 (28-85%) | 3/9 (7-70%) | 6/17 (14-62%) | 4/16 (7-52%) | 11 |
| same, threshold chosen on eval | 6/9 (30-93%) | 2/9 | 6/10 (26-88%) | 4/16 | 4 |
| logistic regression | 1/3 (1-91%) | 1/9 (0-48%) | 2/7 (4-71%) | 1/16 (0-30%) | 5 |
| gradient boosting | 0/8 | 0/9 | 0/20 | 0/16 | 20 |

The fly team scores above both supervised models, but not above the plain count, which at a threshold
chosen on eval catches twice the incidents with as many false cases. With so few
incidents every recall interval overlaps. The team
catches 4 of the 25 incidents and none after day 13. Sixteen, each of 12 logons or fewer, are caught by none of
the detectors in README's table. Accuracy hides all of this: 310 of 10.4 million source-minutes are
attacks, so never raising an alarm is 99.997% accurate.

**Blind test on DARPA OpTC** (O34, O44). Detectors and scoring were committed before the three test
days were scored, once; no fly takes part. The flow version scores AP 9.05% on all red-team flows,
against 3.36% for the best published learner (Argus), with a lower AUC (0.740 against 0.798-0.860).
On lateral movement alone it fails: AP 0.04%, AUC 0.535. It finds two ping sweeps and one more
red-team machine, and its two-signal rule raised no alert. The run recomputed one line (1 instead
of the registered 29); with the registered lines AP is 9.15%.

A count of processes new to a host and its peers raised 15 false cases in 9 shifts, 1.67 per shift
(95% 0.93-2.75), over the budget of 1. Our recall rule counted every pinged machine (6 of 699) and
says little. Read afterwards against DARPA's red-team log, 7 of the 15 are the red team acting
without a labelled flow. The count names 7 of the 9 machines the red team worked on directly and
none of the 20 it reached by WMI. These last figures are hindsight, not the blind result, and
OpTC's users are scripted.

## 5. What is proved, and how much it covers

`proofs/FlySOC.lean` (Lean 4 with Mathlib, no `sorry`, only the standard axioms) proves the
following about the encoding, learning and coordinator as coded (README "Lean 4"):
- **Learning.** Every learning step, and so every training run of any length, keeps $0 < w_j \le
  w^0_j$. With sleep and timing-rule dreams the bounds become $[w^0_j e^{-1/r}, w^0_j]$ and
  $(0, c\,w^0_j]$.
- **Untouched cells.** A synapse whose Kenyon cell never fired in a harmless second keeps exactly
  $w^0_j$. An odour's MBON drive $\sum_j w_j x_j$ loses at most what reached the MBON through cells
  that harmless traffic lit.
- **Encoding.** History buckets are monotone, and codes overlap by exactly $\max(0, 4 - |b - b'|)$.
- **Coordinator.** Every incident is also an alert. Under rules D and E no fly can raise an
  incident or a lead alone; persistent leads (rules F and G, O38, O39) come from one fly by design
  and are outside this theorem. The fan-out gate only removes alerts. The simpler rule B has a
  counterexample.

The proofs use real numbers where the code uses `f32`, and they bound the MBON's synaptic drive,
not its spikes. The spiking network between Kenyon cells and alarm is unproved.

The most interesting theorem is the guarantee that a trained fly reacts to genuinely novel odours
exactly as an untrained one does. We measured how much it covers (`flysoc cover`), and the answer
is **almost nothing**: a day of harmless traffic lights nearly every Kenyon cell at least once
(O19). The same measurement shows the LANL failure in one number. There, the trained identity fly
passes on 1.9% of an attack second's untrained drive and 1.3% of a harmless second's, against 29%
and 5.5% on synthetic data.

## 6. Inside the network

`flysoc path` hands each alarm's MBON drive back layer by layer:
1. to Kenyon cells, by weight times spikes;
2. to projection neurons and receptors, by synapses times spikes;
3. to the event fields that landed on each glomerulus.

This attribution is proportional and conserves the drive. It ignores inhibition and timing, so it
says where the drive went, not what would happen without it (O35).

![Two alarm paths: identity fly (left), network fly (right)](paths.png)

Over the synthetic and LANL final sets:
- Every fly that smells names alarms 58-85% through names. On LANL, the endpoint fly's 42 alarm
  episodes run 82% through host and process names: O16 seen from inside.
- For every fly, the shares in attack and in other episodes agree within 7 points. **A correct
  alarm and a false one take the same path.** The trace tells an analyst what carried an alarm,
  not whether to trust it.
- Counts are a sparse code and names a dense one. Half an identity-fly alarm runs through about 2%
  of the Kenyon cells; a name-smelling fly spreads it over 9-21%.

## 7. Negative results

Each is logged with numbers in docs/ISSUES.md:
- **The whole brain ignites** (O5, S7, S8). Driven with sparse input, the full connectome under the
  plain model locks into endless firing. With adaptation it oscillates, and 60% of Kenyon cells
  fire at once every minute or so, whatever the input.
- **Names drown counts on a big network** (O16, O24, O35). This is the central failure. Hashed
  identities are novel everywhere on a real network, so a fly that smells them is a novelty
  detector, and novelty is not an attack. Counts are not a cure for every fly: on counts only, the
  endpoint fly named every synthetic intrusion but later than the other flies, and alarmed about 24
  times longer on the background, so it was rejected on the evaluation sets and never run on the
  final sets (O37). Its attack signal is which process ran.
- **The connectome does not integrate over time** (O29). We looked for neurons downstream of the
  MBONs to replace the hand-written 20 s evidence average. Under this model they latch or time out
  instead of summing.
- **Analyst marks can blind the fly** (O30). Ten false-alarm marks per LANL slice cut false queue
  entries from 17 to 13 but lost 1 of 2 incidents named. Marks on two benign machines quieted the
  identity fly about the attacker too, because it smells counts, not names.
- **Dreams undo training** (O31, O33). Rehearsing red's attacks with the Hige rule pulled weights
  back toward rest; the final set's median first alert went from +89 s to +524 s. A timing rule
  (after Handler et al. 2019) let dreams beat red in the duel: random attacks progress 0.64 to
  0.39, caught in 95 instead of 58 of 100. But it made the held-out set worse (+89 s to +150 s).
  Both stay off.
- **Sleep changes nothing that matters** (O17, Phase 10). Synaptic downscaling by how rarely each
  Kenyon cell fired is built and proved bounded. On the evaluation sets it moved nothing that
  matters.
- **More memory did not catch the slow LANL incident** (O22, O23). A longer failed-logon memory did
  not help. A 60-minute count beside the fly passed evaluation and failed the final set.

## 8. Live mode

`flysoc live` trains on a recording of a network's own normal traffic. It then reads events from
stdin as they happen, with adapters for Zeek, Sysmon/Windows event logs and a single Linux machine
(`tools/live.py`), and learns from analyst marks typed into a file. Fed the holdout through stdin it
prints `cluster`'s alerts byte for byte (447 with rule G's leads). Replayed at real speed it keeps up and takes a mark
within a second. A week on a live network is open (O36).

**Alert fatigue** (O40-O42, README "Alert fatigue"). Against a budget of 1 false case per 8-hour
shift, the five-fly team has 4.3 per shift on the LANL eval slices, all of them from the endpoint
fly. Without the endpoint and DNS flies the eval incidents stay the same (2 of 9) and false cases
fall to 0. On 14 red-free days played once, that roster raises 0.05 per shift (95% 0.01-0.17).
The identity fly alone raises 1.24 and a plain failed-logon count 0.31.

Those days hold no attacks. On the LANL final slices (days 12-29, 3.5 shifts) the same roster raises 4
false cases, 1.1 per shift (95% 0.3-2.9), just over the budget, and catches 2 of 16 incidents (O45).

A rebuilt endpoint feature (O43) counts processes new to a host and its peers after a logon from a
new source. As a plain count it raises 0.24 false cases per shift on the red-free days (95%
0.11-0.44) and catches 10/10 on synthetic eval. A fly trained on the same count names 0/10: the
signal is two or three events, and the fly does not pick it up.

## 9. Threats to validity

- **Two real networks, one red team each, and the flies tested on one.** Every LANL number, the
  relationship detector's AP included, is one campaign, and several of its rules were chosen with LANL's labels
  in view. The blind test on OpTC (O34, O44) covers the plain detectors only, on three days with
  scripted users.
- **The wiring is not shown to matter** (O41, O45, section 4.2). Random networks of the same size do as
  well on LANL eval. On LANL, recall is no better than the same alerts at random times.
- **Missing LANL telemetry.** Flows thin to a seventh on day 15 and stop on day 23 (O42). Four of
  the six LANL eval slices and the day 26-29 finals gave the network and single flies little or no input.
- **Synthetic data from our own generator.** The synthetic advantage may reflect the generator's
  assumptions more than detection ability.
- **Bookkeeping, not neurons, names the suspect.** The entity in an alert comes from FlySOC's
  history counts. Counterfactual replays ask the fly whether removing that entity changes its
  answer: the identity fly confirms 25 of 27 on synthetic final, measured before O20 (README
  "Phase 11").
- **Departures from biology.** These include the forward-only excitation, the omitted dopamine
  neurons, the hand-written evidence average, sparser Kenyon cell coding than in flies, and hashing
  event fields onto 53 glomeruli. The result is a model inspired by and wired like the fly, not a
  model of the fly.

## 10. Reproducibility

`tools/setup.sh` downloads the connectome at pinned commits and checks every input and output by
SHA-256. The conversion, both generators, 17 of 21 LANL slices and cold training rebuild byte for
byte; the other 4 slices differ in one token no fly smells (D5). CI runs the 43 Rust tests, the data
check, and Lean with an axiom audit. From a fresh clone to the first alerts takes about three
minutes.

## References

- Dorkenwald, S. et al. (2024). Neuronal wiring diagram of an adult brain. *Nature*.
- Schlegel, P. et al. (2024). Whole-brain annotation and multi-connectome cell typing of
  *Drosophila*. *Nature*.
- Shiu, P. K. et al. (2024). A *Drosophila* computational brain model reveals sensorimotor
  processing. *Nature*.
- Hige, T., Aso, Y., Modi, M. N., Rubin, G. M. and Turner, G. C. (2015). Heterosynaptic plasticity
  underlies aversive olfactory learning in *Drosophila*. *Neuron*.
- Handler, A. et al. (2019). Distinct dopamine receptor pathways underlie the temporal sensitivity
  of associative learning. *Cell*.
- Kent, A. D. (2015). Comprehensive, Multi-Source Cyber-Security Events. Los Alamos National
  Laboratory. doi:10.17021/1179829.
- Larroche, C. (2026). On Fair and Realistic Performance Evaluations for Graph-Based Lateral
  Movement Detectors. ANUBIS '26. arXiv:2607.29390. Code: github.com/cl-anssi/LMDEval.
- Ho, G. et al. (2021). Hopper: Modeling and Detecting Lateral Movement. USENIX Security.
- Behrouz, A., Hashemi, F., Javanmard, A. and Mirrokni, V. (2026). Language Models Need Sleep:
  Learning to Self-Modify and Consolidate Memories. arXiv:2606.03979.
- Bushey, D., Tononi, G. and Cirelli, C. (2011). Sleep and synaptic homeostasis: structural
  evidence in *Drosophila*. *Science*.
