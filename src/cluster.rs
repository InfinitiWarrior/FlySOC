//! Phase 3: a team of specialist flies plus a consensus coordinator, against one fly that
//! smells everything.
//!
//! All flies are the same network specialist circuit; they differ in which telemetry kinds they
//! smell and in what their mushroom body has learned. They run together in one simulation as
//! disjoint copies of the circuit (~2 MB of GPU memory each), so the whole team costs about as
//! much time as one fly: the simulation is bound by dispatches per step, not by neurons.
//!
//! Each fly's evidence is its MBON readout averaged over the last ~EVIDENCE_S seconds (an
//! exponential moving average): intrusion stages last minutes, single seconds are noisy. After
//! training, each fly replays its training data without learning, and fires from then on only
//! above the 99.9th percentile of the evidence it showed on traffic labelled safe (look-alikes
//! included): "never alert on anything as harmless-looking as what you were taught is safe".
//!
//! Coordinator: the cluster raises an incident when at least QUORUM different specialists have
//! fired within the last HORIZON_S seconds about the same entity (host or user), one of them now.
//! Each fly names its suspects: the entities behind its most extreme recent history count (e.g.
//! the source fanning out over ports). Stages of one intrusion share entities (the scan and the
//! spray come from the same workstation); unrelated look-alikes rarely do.
//! Confidence = share of specialists agreeing about that entity.

use crate::detect::{self, Encoder, Event, MushroomBody, Player};
use crate::sim::{Fly, STEPS_PER_MS, Sim, Synapses};
use crate::view::{Driver, Scene};

/// (name, telemetry kinds it smells). The last one is the single-fly baseline.
pub const FLIES: [(&str, &[&str]); 5] = [
    ("network", &["conn"]),
    ("identity", &["auth"]),
    ("endpoint", &["proc"]),
    ("dns", &["dns"]),
    ("single fly", &["conn", "auth", "proc", "dns"]),
];
const SPECIALISTS: usize = 4;
/// A fly fires above this quantile of its evidence on calm seconds (training replay plus
/// CALIBRATION, ~14,000 s). The maximum hung on one odd second (ISSUES L7); chosen on the eval set
/// once the calibration file existed (L8).
const CALM_QUANTILE: f64 = 0.995;
/// Benign traffic with every look-alike, replayed after training: its seconds join the training
/// replay's calm seconds for the thresholds, so they rest on ~14,000 calm seconds instead of a
/// training file's ~1,700, and do not depend on which rare benign bursts that file has (ISSUES L8).
/// Written by tools/gen_intrusion.py.
pub const CALIBRATION: &str = "data/telemetry/cluster_calib.jsonl";

/// Benign calibration telemetry: CALIBRATION, or FLYSOC_CALIB (e.g. a LANL slice).
fn calibration() -> String {
    std::env::var("FLYSOC_CALIB").unwrap_or_else(|_| CALIBRATION.into())
}
/// Individual flies per role. Each smells the same kinds through different glomeruli; their
/// output spikes are summed into one voter, so the coordinator still sees five roles.
pub fn replicas() -> usize {
    std::env::var("FLYSOC_REPLICAS").ok().and_then(|v| v.parse().ok()).unwrap_or(1)
}
/// FLYSOC_SHARDS=1: a role's individuals split the network by source instead of each smelling
/// all of it, and the role reads its most alarmed individual (O15). On a big network one
/// individual's response is otherwise averaged over every source's events.
pub fn sharded() -> bool {
    std::env::var("FLYSOC_SHARDS").is_ok_and(|v| v == "1")
}
/// Roles that smell only history counts, not the event's fields: "how many", not "who". On a big
/// network names are novel everywhere and drown the counts (ISSUES O16, Phase 9). The network fly
/// keeps its names: it must tell the authorised scanner from an attacker. FLYSOC_HISTORY_ONLY
/// overrides (comma-separated roles; empty for none).
const HISTORY_ONLY: &str = "identity";
fn history_only() -> Vec<String> {
    let v = std::env::var("FLYSOC_HISTORY_ONLY").unwrap_or_else(|_| HISTORY_ONLY.into());
    v.split(',').filter(|r| !r.is_empty()).map(str::to_string).collect()
}
/// History-only flies smell counts on the fine scale (`Encoder::fine`, O20); FLYSOC_FINE=0 gives
/// them the power-of-two scale of the flies with fields.
fn fine() -> bool {
    std::env::var("FLYSOC_FINE").map_or(true, |v| v != "0")
}
/// FLYSOC_ROSTER=identity,..: only these flies may fire (O21), for telemetry the others cannot see
/// an attack in. Unset: all of them.
fn roster() -> Vec<bool> {
    let v = std::env::var("FLYSOC_ROSTER").unwrap_or_default();
    let names: Vec<&str> = v.split(',').filter(|r| !r.is_empty()).collect();
    FLIES.iter().map(|(n, _)| names.is_empty() || names.contains(n)).collect()
}
/// FLYSOC_SLEEP=1: after training, the flies sleep (Phase 10, `MushroomBody::sleep`).
fn sleeps() -> bool {
    std::env::var("FLYSOC_SLEEP").is_ok_and(|v| v == "1")
}
/// FLYSOC_DREAMS=<file>: after training (and sleep), the flies replay these attacks, and learn only
/// in the seconds they smell one: the output weights of the Kenyon cells an attack lights are
/// restored toward their start (Phase 10 dreams; `tools/red.py dream` writes red's evolved
/// intrusions without background).
fn dreams() -> Option<String> {
    std::env::var("FLYSOC_DREAMS").ok().filter(|p| !p.is_empty())
}
/// FLYSOC_DREAM_CAP=<x>: dream by the timing rule instead (O33): no drift toward rest while
/// dreaming, and an attack's cells potentiate up to x times their initial weight.
fn dream_cap() -> Option<f32> {
    std::env::var("FLYSOC_DREAM_CAP").ok().and_then(|x| x.parse().ok())
}
const EVIDENCE_S: f64 = 20.0;
const MEMORY_S: usize = 3 * EVIDENCE_S as usize; // how long the evidence average remembers
const QUORUM: usize = 2;
const HORIZON_S: usize = 300;
/// Alerts this soon after an incident's last event still belong to it: the evidence average
/// remembers about 3 x EVIDENCE_S seconds.
const TAIL_S: usize = 60;

/// A trained team, ready to play telemetry.
pub struct Cluster {
    pub circuit: Fly, // one fly's circuit; fly f is neurons f*n .. (f+1)*n of `sim`
    pub sim: Sim,
    pub encs: Vec<Encoder>,
    pub thresholds: Vec<f64>,
    /// The mushroom body as training left it, with its day counters; only when freshly trained.
    pub trained: Option<MushroomBody>,
    /// The trained weights, fresh or from the cache, for learning from analyst marks (Phase 10).
    pub mb: MushroomBody,
}

/// Puts one copy of the circuit per fly into a single simulation, trains every fly on its own
/// slice of `train` at once, then calibrates each fly's threshold on replays without learning of
/// `train` and CALIBRATION. The result is cached in data/cache/, keyed on the training file, the
/// calibration file and the FlySOC binary, so a
/// rebuild or different training data retrains, and anything else loads in a moment.
pub fn build(device: &wgpu::Device, queue: &wgpu::Queue, circuit: Fly, syn: Synapses, train_path: &str, fresh: bool) -> Result<Cluster, String> {
    let (syn, one) = MushroomBody::split(&circuit, syn);
    let (k, n) = (FLIES.len() * replicas(), circuit.n);
    let mut mb = one.replicate(k, n);
    let sim = Sim::new(device, queue, n * k as u32, syn.replicate(k), &mb.plastic, 0.0);
    let encs: Vec<Encoder> = FLIES
        .iter()
        .flat_map(|(name, kinds)| {
            let circuit = &circuit;
            (0..replicas()).map(move |r| {
                let e = match sharded() {
                    true => Encoder::new(&circuit, kinds).shard(r, replicas()),
                    false => Encoder::new(&circuit, kinds).individual(r as u8),
                };
                if history_only().iter().any(|h| h == name) { if fine() { e.history_only().fine() } else { e.history_only() } } else { e }
            })
        })
        .collect();

    let train_bytes = std::fs::read(train_path).map_err(|e| format!("{train_path}: {e}"))?;
    let calib_path = calibration();
    let calib_bytes = std::fs::read(&calib_path).map_err(|e| format!("{calib_path}: {e} (run tools/gen_intrusion.py)"))?;
    let exe = std::env::current_exe().and_then(std::fs::read).unwrap_or_default();
    let dream_bytes = match dreams() {
        Some(p) => std::fs::read(&p).map_err(|e| format!("{p}: {e}"))?,
        None => vec![],
    };
    let key = detect::fnv(&train_bytes) ^ detect::fnv(&exe).rotate_left(1) ^ detect::fnv(&calib_bytes).rotate_left(2) ^ detect::fnv(&dream_bytes).rotate_left(3) ^ detect::fnv(format!("{:?}", dream_cap()).as_bytes()).rotate_left(4)
        ^ std::env::var("FLYSOC_FLY").ok().and_then(|p| std::fs::read(p).ok()).map_or(0, |b| detect::fnv(&b).rotate_left(5)); // O41: a null connectome trains its own
    let cache = format!("data/cache/cluster{k}{}{}-{key:016x}.bin", if sharded() { "s" } else { "" }, history_only().join("+") + if sleeps() { "z" } else { "" } + if fine() { "f" } else { "" });
    if let Some((w, thresholds)) = load_cache(&cache, mb.plastic.w.len(), FLIES.len()).filter(|_| !fresh) {
        sim.set_plastic(queue, &w);
        eprintln!("loaded the trained cluster from {cache}");
        mb.plastic.w = w;
        return Ok(Cluster { circuit, sim, encs, thresholds, trained: None, mb });
    }

    let train = detect::read_events(train_path)?;
    let secs = detect::duration(&train);
    let t = std::time::Instant::now();
    eprintln!("training {k} flies ({n} neurons each) on {secs} s of telemetry (cached afterwards)...");
    detect::play(device, queue, &sim, &circuit, &encs, &train, secs, Some(&mut mb));
    if sleeps() {
        mb.sleep();
        sim.set_plastic(queue, &mb.plastic.w);
        eprintln!("  slept: output weights set from how often each Kenyon cell fired in safe seconds");
    }
    if let Some(path) = dreams() {
        let dream = detect::read_events(&path)?;
        // learn only in seconds a fly smelled an attack: idle seconds would pull every weight back
        // toward its start (RECOVERY), which is forgetting, not dreaming
        let mut attack = |_: usize, w: &[detect::Window]| w.iter().map(|w| (!detect::is_safe(&w.labels)).then_some(false)).collect();
        mb.dreaming = dream_cap();
        let before = mb.plastic.w.clone();
        detect::play_marked(device, queue, &sim, &circuit, &encs, &dream, detect::duration(&dream), &mut mb, &mut attack);
        mb.dreaming = None;
        let [w0, w1, wd] = mb.weight_sums(&before);
        let moved = before.iter().zip(&mb.plastic.w).filter(|(a, b)| a != b).count();
        eprintln!(
            "  dreamt {} s of attacks from {path}: output weights {:.1}% -> {:.1}% of rest; {moved} of {} synapses moved",
            detect::duration(&dream), 100.0 * wd / w0, 100.0 * w1 / w0, before.len()
        );
    }
    eprintln!("  trained in {:.1} s; calibrating thresholds on a replay...", t.elapsed().as_secs_f32());
    let t = std::time::Instant::now();
    let replay = pool(detect::play(device, queue, &sim, &circuit, &encs, &train, secs, None));
    let calib = detect::read_events(&calib_path)?;
    let calib_secs = detect::duration(&calib);
    let calib_replay = pool(detect::play(device, queue, &sim, &circuit, &encs, &calib, calib_secs, None));
    eprintln!("  calibrated in {:.1} s", t.elapsed().as_secs_f32());

    // Training seconds that are safe to calibrate on: no intrusion in them or in the evidence
    // average's memory before them.
    let mut calm = vec![true; secs];
    for (s, ls) in labels_per_second(&train, secs).iter().enumerate() {
        if s < MEMORY_S || ls.iter().any(|l| l.starts_with("intrusion")) {
            (s..(s + MEMORY_S).min(secs)).for_each(|t| calm[t] = false);
        }
    }
    let thresholds = replay
        .iter()
        .zip(&calib_replay)
        .map(|(w, cw)| {
            let ev = evidence(w);
            let mut c: Vec<f64> = (0..secs).filter(|&s| calm[s]).map(|s| ev[s]).collect();
            c.extend(evidence(cw).into_iter().skip(MEMORY_S)); // all calm: no intrusions in it
            c.sort_by(f64::total_cmp);
            c.get(((c.len() as f64 - 1.0) * CALM_QUANTILE).round() as usize).copied().unwrap_or(0.0)
        })
        .collect::<Vec<f64>>();
    if let Err(e) = save_cache(&cache, &mb.plastic.w, &thresholds) {
        eprintln!("could not cache the trained cluster: {e}");
    }
    Ok(Cluster { circuit, sim, encs, thresholds, trained: Some(mb.clone()), mb })
}

/// Cache file: u32 fly count, u32 weight count, f64 threshold per fly, f32 plastic weights.
fn save_cache(path: &str, w: &[f32], thresholds: &[f64]) -> std::io::Result<()> {
    std::fs::create_dir_all("data/cache")?;
    let mut out: Vec<u8> = Vec::new();
    out.extend((thresholds.len() as u32).to_le_bytes());
    out.extend((w.len() as u32).to_le_bytes());
    thresholds.iter().for_each(|t| out.extend(t.to_le_bytes()));
    w.iter().for_each(|x| out.extend(x.to_le_bytes()));
    std::fs::write(path, out)
}

fn load_cache(path: &str, weights: usize, flies: usize) -> Option<(Vec<f32>, Vec<f64>)> {
    let b = std::fs::read(path).ok()?;
    let u32_at = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as usize;
    if b.len() != 8 + 8 * flies + 4 * weights || u32_at(0) != flies || u32_at(4) != weights {
        return None;
    }
    let thresholds = b[8..8 + 8 * flies].chunks(8).map(|c| f64::from_le_bytes(c.try_into().unwrap())).collect();
    let w = b[8 + 8 * flies..].chunks(4).map(|c| f32::from_le_bytes(c.try_into().unwrap())).collect();
    Some((w, thresholds))
}

/// When the cluster raises an incident. Every rule needs agreement about the same entity within
/// HORIZON_S seconds, except the single fly's own alarm in `TeamOrSingle`.
#[derive(Clone, Copy, PartialEq)]
pub enum Rule {
    /// QUORUM specialists agree.
    Team,
    /// The single fly fires, or `Team`.
    TeamOrSingle,
    /// QUORUM of all five flies agree; the single fly is a fifth voter.
    AllVote,
    /// The single fly fires and at least one specialist agrees: the team confirms the generalist.
    Confirmed,
    /// `Confirmed`, or a specialist at STRONG x its threshold that another fly agrees with: a
    /// specialist that is sure can stand in for the single fly, which drowns slow attacks in the
    /// volume of everything else it smells (ISSUES O12).
    ConfirmedOrStrong,
    /// `ConfirmedOrStrong`, or a specialist naming now, as its top suspect, an entity it already
    /// named in an earlier episode (EPISODE_S apart) within `persist_s` (600 s, FLYSOC_PERSIST_S; 900 and
    /// 1800 gave the same on the eval set): a slow stage fires a fly
    /// briefly, again and again, about the same attacker (ISSUES O38).
    Persistent,
    /// `Persistent`, only if the count behind the suspect has grown past the previous episode's: a
    /// slow stage adds ports or accounts between episodes, while an attacker's ordinary traffic
    /// after its intrusion still carries the 15-minute count and only echoes it (ISSUES O39).
    Escalating,
}

/// Alarm seconds this far apart are separate episodes.
const EPISODE_S: usize = 60;

/// How far above its threshold a specialist must be to stand in for the single fly. Chosen on the
/// eval set and red's backgrounds 9001-9020; alone, without a second fly, even 3x gave 65
/// false-alarm seconds on the eval set (ISSUES O12).
const STRONG: f64 = 1.5;

pub const RULES: [(Rule, &str); 7] = [
    (Rule::Team, "A team"),
    (Rule::TeamOrSingle, "B team|single"),
    (Rule::AllVote, "C all vote"),
    (Rule::Confirmed, "D confirmed"),
    (Rule::ConfirmedOrStrong, "E D|strong pair"),
    (Rule::Persistent, "F E|persistent"),
    (Rule::Escalating, "G E|escalating"),
];
/// The rule for incidents in `watch` and the JSON output.
pub const RULE: Rule = Rule::Confirmed;
/// The rule for leads: alarms below incident level that RULE does not raise. A lead is a strong
/// specialist with a second fly agreeing, the shape of a low-and-slow attack the single fly drowns
/// (ISSUES O12), or a specialist naming the same suspect in a second episode with a higher count
/// (O38: red's slow stages fire a fly briefly, again and again; O39: without the rising count, the
/// attacker's traffic after its intrusion echoes it and fills the queue). It costs look-alike
/// alerts, so it is a separate, lower tier, and a persistent lead has one fly behind it, not two.
pub const LEAD: Rule = Rule::Escalating;

/// Turns each second's MBON spikes and suspects per fly into fly alarms, one second at a time,
/// and answers whether a `Rule` raises an incident.
pub struct Coordinator {
    thresholds: Vec<f64>,
    ema: Vec<f64>,
    fired: Vec<Option<(usize, Vec<String>)>>, // per fly: last second it fired, and its suspects then
    cases: Vec<(std::collections::HashSet<String>, usize)>, // per case: entities named in it, last alert
    roster: Vec<bool>, // per fly: may it fire on this telemetry (FLYSOC_ROSTER, O21)
    // per fly: top suspect -> (last second named, this episode's start and highest count, the
    // previous episode's start and highest count)
    episodes: Vec<std::collections::HashMap<String, (usize, usize, usize, Option<(usize, usize)>)>>,
    persist_s: usize, // FLYSOC_PERSIST_S
}

/// A case stays open this long after its last alert. Chosen on the eval set: 300 s split 9 of 10
/// intrusions in two (their stages are minutes apart), 900 s merged more of them (ISSUES O14).
const CASE_S: usize = 600;

impl Coordinator {
    /// FLYSOC_THRESHOLD_SCALE (default 1) multiplies every fly's threshold: an evaluation knob for
    /// recall at a fixed false-case budget (ISSUES O40), not a model setting.
    pub fn new(thresholds: &[f64]) -> Self {
        let scale: f64 = std::env::var("FLYSOC_THRESHOLD_SCALE").ok().and_then(|v| v.parse().ok()).unwrap_or(1.0);
        Self { thresholds: thresholds.iter().map(|t| t * scale).collect(), ema: vec![0.0; thresholds.len()], fired: vec![None; thresholds.len()], cases: Vec::new(), roster: roster(), episodes: vec![Default::default(); thresholds.len()], persist_s: std::env::var("FLYSOC_PERSIST_S").ok().and_then(|v| v.parse().ok()).unwrap_or(600) }
    }

    /// Fly `f`'s evidence now, in multiples of its threshold.
    pub fn strength(&self, f: usize) -> f64 {
        self.ema[f] / self.thresholds[f].max(f64::EPSILON)
    }

    /// Feeds second `s`; returns which flies fire now. `count[f]`: the history count behind fly f's
    /// suspects (`count`). A fly above its threshold fires only with fan-out behind them (a count
    /// of at least 2); otherwise it reacted to an event itself, and on a big network that is
    /// novelty, not an attack (Phase 11, ISSUES O18).
    pub fn second(&mut self, s: usize, mbon: &[u32], suspects: &[Vec<String>], count: &[usize]) -> Vec<bool> {
        let mut now = vec![false; mbon.len()];
        for f in 0..mbon.len() {
            self.ema[f] += (mbon[f] as f64 - self.ema[f]) / EVIDENCE_S;
            now[f] = s >= detect::WARMUP_S && self.ema[f] > self.thresholds[f] && count[f] >= 2 && self.roster.get(f).copied().unwrap_or(true);
            if now[f] {
                self.fired[f] = Some((s, suspects[f].clone()));
                if let Some(e) = suspects[f].first() {
                    let ep = self.episodes[f].entry(e.clone()).or_insert((s, s, 0, None));
                    if s - ep.0 >= EPISODE_S {
                        *ep = (s, s, 0, Some((ep.1, ep.2)));
                    }
                    ep.0 = s;
                    ep.2 = ep.2.max(count[f]);
                }
            }
        }
        now
    }

    /// The only fly on the roster, if there is just one.
    fn solo(&self) -> Option<usize> {
        let mut on = (0..self.roster.len()).filter(|&f| self.roster[f]);
        on.next().filter(|_| on.next().is_none() && self.roster.len() > 1)
    }

    /// The alert of second `s`, if any: ("incident" by RULE, else "lead" by LEAD), confidence,
    /// entity and case. Call after `second`.
    pub fn alert(&mut self, s: usize, now: &[bool], suspects: &[Vec<String>]) -> Option<(&'static str, f32, String, usize)> {
        let tier = |kind: &'static str, rule| self.incident(s, now, suspects, rule).map(|(c, e)| (kind, c, e));
        // a roster of one has nobody to agree with: its fly raises leads alone (O21)
        let solo = || self.solo().filter(|&f| now[f]).and_then(|f| suspects[f].first()).map(|e| ("lead", 1.0 / now.len() as f32, e.clone()));
        let (kind, c, e) = tier("incident", RULE).or_else(|| tier("lead", LEAD)).or_else(solo)?;
        Some((kind, c, e.clone(), self.case(s, &named(now, suspects, &e))))
    }

    /// The case an alert naming `named` belongs to: an open case that any of them was named in
    /// before, else a new one. Linking through what the firing flies named together (a scan names
    /// source and target, a spray source, target and user) follows the intrusion from host to host;
    /// linking through any traffic would join everything through the shared servers (ISSUES O14).
    fn case(&mut self, s: usize, named: &[String]) -> usize {
        let open = self.cases.iter().position(|(ents, last)| s - last <= CASE_S && named.iter().any(|n| ents.contains(n)));
        let id = open.unwrap_or_else(|| {
            self.cases.push(Default::default());
            self.cases.len() - 1
        });
        let (ents, last) = &mut self.cases[id];
        ents.extend(named.iter().cloned());
        *last = s;
        id
    }

    /// The incident `rule` raises in second `s`, if any: (confidence, entity). Call after `second`.
    pub fn incident(&self, s: usize, now: &[bool], suspects: &[Vec<String>], rule: Rule) -> Option<(f32, String)> {
        let single = SPECIALISTS;
        let recent = |f: usize| self.fired[f].as_ref().filter(|(t, _)| s - t <= HORIZON_S).map(|(_, e)| e);
        // the entity named now by one of `from` that most of `voters` agree about recently
        let agree = |voters: &[usize], from: &[usize]| {
            from.iter()
                .filter(|&&f| now[f])
                .flat_map(|&f| suspects[f].iter())
                .map(|e| (voters.iter().filter(|&&g| recent(g).is_some_and(|r| r.contains(e))).count(), e.clone()))
                .max_by_key(|x| x.0)
        };
        let (team, all): (Vec<usize>, Vec<usize>) = ((0..SPECIALISTS).collect(), (0..=SPECIALISTS).collect());
        let quorum = |voters: &[usize], from: &[usize]| {
            agree(voters, from).filter(|(n, _)| *n >= QUORUM).map(|(n, e)| (n as f32 / voters.len() as f32, e))
        };
        match rule {
            Rule::Team => quorum(&team, &team),
            Rule::TeamOrSingle => quorum(&team, &team).or_else(|| {
                now[single].then(|| (1.0 / all.len() as f32, suspects[single].first().cloned().unwrap_or_default()))
            }),
            Rule::AllVote => quorum(&all, &all),
            Rule::Confirmed => quorum(&all, &[single]),
            Rule::ConfirmedOrStrong => {
                let strong: Vec<usize> = (0..SPECIALISTS).filter(|&f| now[f] && self.ema[f] >= STRONG * self.thresholds[f]).collect();
                quorum(&all, &[single]).or_else(|| quorum(&all, &strong))
            }
            Rule::Persistent | Rule::Escalating => self.incident(s, now, suspects, Rule::ConfirmedOrStrong).or_else(|| {
                (0..SPECIALISTS).filter(|&f| now[f]).find_map(|f| {
                    let e = suspects[f].first()?;
                    let &(_, _, high, prev) = self.episodes[f].get(e)?;
                    let (start, before) = prev?;
                    (s - start <= self.persist_s && (rule == Rule::Persistent || high > before)).then(|| (1.0 / all.len() as f32, e.clone()))
                })
            }),
        }
    }
}

/// The alert's entity and everything the flies firing now name with it, sorted.
fn named(now: &[bool], suspects: &[Vec<String>], entity: &str) -> Vec<String> {
    let mut v: Vec<String> = (0..now.len()).filter(|&f| now[f]).flat_map(|f| suspects[f].iter().cloned()).collect();
    v.push(entity.to_string());
    v.sort();
    v.dedup();
    v
}

/// `flysoc cover`: trains afresh, then prints per second and fly "second, fly, trained drive,
/// untrained drive, unlit drive, attack?" for `events` (`MushroomBody::cover`): how much of what
/// reaches each MBON comes through Kenyon cells harmless training never lit, the part Lean's
/// `drive_loss_le_overlap` says training can never take.
pub fn cover(fly: &Fly, syn: Synapses, train: &str, events: &str) -> Result<(), String> {
    let events = detect::read_events(events)?;
    let (circuit, syn) = detect::circuit(fly, &syn);
    let (_, device, queue) = crate::sim::device(&crate::sim::instance(None), None);
    let c = build(&device, &queue, circuit, syn, train, true)?;
    let mb = c.trained.as_ref().expect("fresh training keeps the mushroom body");
    let seconds = detect::duration(&events);
    let mut player = Player::new(&device, &queue, &c.sim, c.circuit.n, &c.encs, &events);
    let (mut s, mut out) = (0, String::new());
    while player.second() < seconds {
        let Some(labels) = player.step(&device, &queue, &c.sim) else { continue };
        let fired = c.sim.take_fired(&device, &queue);
        for (f, l) in labels.iter().enumerate() {
            let [w, w0, unlit] = mb.cover(&fired, f, c.circuit.n);
            let attack = l.iter().any(|x| x.starts_with("intrusion"));
            if w0 > 0.0 {
                out += &format!("{s}\t{}\t{w:.1}\t{w0:.1}\t{unlit:.1}\t{attack}\n", FLIES[f / replicas()].0);
            }
        }
        s += 1;
    }
    print!("{out}");
    Ok(())
}

pub fn run(fly: &Fly, syn: Synapses, train: &str, events: &str) -> Result<(), String> {
    let events = detect::read_events(events)?;
    let (circuit, syn) = detect::circuit(fly, &syn); // the full connectome is dropped here
    let (_, device, queue) = crate::sim::device(&crate::sim::instance(None), None);
    let c = build(&device, &queue, circuit, syn, train, false)?;
    for (f, (name, _)) in FLIES.iter().enumerate() {
        eprintln!("{name:>10}: fires above {:.1} MBON spikes/s ({EVIDENCE_S} s average)", c.thresholds[f]);
    }
    let seconds = detect::duration(&events);
    let windows = match marks() {
        0 => pool(detect::play(&device, &queue, &c.sim, &c.circuit, &c.encs, &events, seconds, None)),
        budget => pool(play_marked(&device, &queue, &c, &events, seconds, budget)),
    };
    let labels = labels_per_second(&events, seconds);

    let mut coord = Coordinator::new(&c.thresholds);
    let mut fired = vec![vec![false; seconds]; FLIES.len()]; // [fly][second]
    let mut cluster = vec![vec![false; seconds]; RULES.len()]; // [rule][second]
    let mut fly_log = String::new(); // FLYSOC_FLY_LOG: every alarmed second per fly: suspects, why
    let (mut last_fly, mut last_entity) = (vec![None::<usize>; FLIES.len()], std::collections::HashMap::<String, usize>::new());
    // the fly's own answer for fly f's suspect at second s (FLYSOC_VERIFY)
    let check = |f: usize, s: usize| -> String {
        match windows[f][s].suspects.first() {
            Some(who) => verdict(FLIES[f].0, who, verify(&device, &queue, &c, &events, s, who)[f]),
            None => format!("{}: no suspect to remove", FLIES[f].0),
        }
    };
    for s in 0..seconds {
        let mbon: Vec<u32> = windows.iter().map(|w| w[s].spikes[detect::DETECT_ON]).collect();
        let suspects: Vec<Vec<String>> = windows.iter().map(|w| w[s].suspects.clone()).collect();
        let fan: Vec<usize> = windows.iter().map(|w| count(&w[s])).collect();
        let now = coord.second(s, &mbon, &suspects, &fan);
        now.iter().enumerate().for_each(|(f, &x)| fired[f][s] = x);
        if now.iter().any(|&x| x) && std::env::var("FLYSOC_FLY_LOG").is_ok() {
            let (why, _) = explain(&now, &coord, &windows, s);
            for (k, f) in (0..FLIES.len()).filter(|&f| now[f]).enumerate() {
                let new_episode = last_fly[f].is_none_or(|t| s - t >= 60);
                last_fly[f] = Some(s);
                let answer = if verifying() && new_episode { check(f, s) } else { String::new() };
                fly_log += &format!("{s}\t{}\t{}\t{}\t{answer}\n", FLIES[f].0, suspects[f].join(","), why[k]);
            }
        }
        for (r, (rule, _)) in RULES.iter().enumerate() {
            cluster[r][s] = coord.incident(s, &now, &suspects, *rule).is_some();
        }
        if let Some((kind, confidence, entity, case)) = coord.alert(s, &now, &suspects) {
            let truth: Vec<&String> = labels[s].iter().filter(|l| *l != "benign").collect();
            let who: Vec<&str> = (0..SPECIALISTS).filter(|&f| now[f]).map(|f| FLIES[f].0).collect();
            let named = named(&now, &suspects, &entity);
            let (why, attack) = explain(&now, &coord, &windows, s);
            let new_entry = last_entity.get(&entity).is_none_or(|&t| s - t >= 60);
            last_entity.insert(entity.clone(), s);
            let verified: Vec<String> = match verifying() && new_entry {
                true => (0..FLIES.len()).filter(|&f| now[f]).map(|f| check(f, s)).collect(),
                false => vec![],
            };
            println!("{}", alert_json(s, (kind, confidence, &entity, case), &who, &named, (&why, &attack), &verified, &truth));
        }
    }
    if let Ok(path) = std::env::var("FLYSOC_FLY_LOG") {
        std::fs::write(&path, fly_log).map_err(|e| format!("{path}: {e}"))?;
    }
    if let Ok(path) = std::env::var("FLYSOC_TRACE") {
        let kc = |f: &str| format!("{f}_kc");
        let mut out = format!("sec\t{}\t{}\tlabels\n", FLIES.map(|f| f.0).join("\t"), FLIES.map(|f| kc(f.0)).join("\t"));
        for s in 0..seconds {
            let row: Vec<String> = windows.iter().map(|w| w[s].spikes[detect::DETECT_ON].to_string()).collect();
            let kcs: Vec<String> = windows.iter().map(|w| w[s].spikes[1].to_string()).collect();
            out += &format!("{s}\t{}\t{}\t{}\n", row.join("\t"), kcs.join("\t"), labels[s].join(","));
        }
        std::fs::write(&path, out).map_err(|e| format!("{path}: {e}"))?;
    }

    eprintln!("\n{:>13}  {:<28}  {:<36}  {}", "", "intrusions caught (first alert)", "look-alikes alerted", "false alert seconds");
    for (f, (name, _)) in FLIES.iter().enumerate() {
        eprintln!("{name:>13}  {}", score(&labels, &fired[f]));
    }
    for (r, (_, name)) in RULES.iter().enumerate() {
        eprintln!("{:>13}  {}", format!("cluster {name}"), score(&labels, &cluster[r]));
    }
    Ok(())
}

/// Phase 6: the excitatory synapses an alarm's drive is handed back along, receptors -> ALPNs and
/// ALPNs -> Kenyon cells, in one fly's circuit (local indices).
pub struct Paths {
    pn_kc: Vec<(u32, u32, f32)>,
    orn_pn: Vec<(u32, u32, f32)>,
}

impl Paths {
    pub fn new(circuit: &Fly, syn: &Synapses) -> Self {
        let member = |c: &str| {
            let mut v = vec![false; circuit.n as usize];
            circuit.of_class(c).into_iter().for_each(|i| v[i as usize] = true);
            v
        };
        let (orn, alpn, kc) = (member("olfactory"), member("ALPN"), member("Kenyon_Cell"));
        let edges = |from: &[bool], to: &[bool]| -> Vec<(u32, u32, f32)> {
            let mut e = Vec::new();
            for i in (0..circuit.n as usize).filter(|&i| from[i]) {
                for &x in &syn.syn[syn.row_ptr[i] as usize..syn.row_ptr[i + 1] as usize] {
                    let (post, count) = (x & crate::sim::POST, x as i32 >> crate::sim::POST_BITS);
                    if to[post as usize] && count > 0 {
                        e.push((i as u32, post, count as f32));
                    }
                }
            }
            e
        };
        Self { pn_kc: edges(&alpn, &kc), orn_pn: edges(&orn, &alpn) }
    }

    /// One second of fly `f`: its MBON drive per [receptor, ALPN, Kenyon cell, MBON], and the drive
    /// lost at the Kenyon cells and at the ALPNs (no active input).
    pub fn second(&self, mb: &MushroomBody, fired: &[u32], f: usize, n: u32) -> ([Vec<f64>; 4], f64, f64) {
        let at = |i: u32| fired[(i + f as u32 * n) as usize] as f64;
        let (kc, mbon) = mb.kc_drive(fired, f, n);
        let (pn, l1) = detect::credit(&kc, &self.pn_kc, at);
        let (rec, l2) = detect::credit(&pn, &self.orn_pn, at);
        ([rec, pn, kc, mbon], l1, l2)
    }
}

/// Phase 6: the neural path behind each new alarm episode of each fly. Plays `events` as `watch`
/// does and, when a fly starts an episode (60 s after its last alarm), hands its MBON drive back
/// through the network: to Kenyon cells by their output weights x spikes (`kc_drive`), to the
/// ALPNs that drove them and on to the receptor glomeruli in proportion to synapses x spikes
/// (`detect::credit`), and from each glomerulus to the event components that landed on it, shared
/// equally. The alarm is an EVIDENCE_S average, so the last MEMORY_S seconds are traced and weighted
/// like the average weights them. One JSON line per episode on stdout, a summary on stderr.
///
///     flysoc path <train.jsonl> <events.jsonl> > paths.jsonl
pub fn path(fly: &Fly, syn: Synapses, train: &str, events: &str) -> Result<(), String> {
    if replicas() != 1 || sharded() {
        return Err("path traces one fly per role (FLYSOC_REPLICAS=1, no shards)".into());
    }
    let events = detect::read_events(events)?;
    let (circuit, syn) = detect::circuit(fly, &syn);
    let paths = Paths::new(&circuit, &syn);
    let (_, device, queue) = crate::sim::device(&crate::sim::instance(None), None);
    let c = build(&device, &queue, circuit, syn, train, false)?;
    let n = c.circuit.n;
    let glom = c.encs[0].glomerulus_of(n); // grouping by receptor type: the same in every encoder
    let mut glom_name = vec![String::new(); glom.iter().flatten().max().map_or(0, |g| g + 1)];
    for (i, g) in glom.iter().enumerate() {
        if let Some(g) = g {
            glom_name[*g] = c.circuit.names.cell_type.get(c.circuit.cell_type[i] as usize).cloned().unwrap_or_default();
        }
    }
    let seconds = detect::duration(&events);
    let labels = labels_per_second(&events, seconds);
    let mut player = Player::new(&device, &queue, &c.sim, n, &c.encs, &events);
    player.smelled = Some(vec![Vec::new(); c.encs.len()]);
    let mut coord = Coordinator::new(&c.thresholds);
    let mut recent: std::collections::VecDeque<(Vec<u32>, Vec<Vec<(String, u64, bool)>>)> = Default::default();
    let mut last = vec![None::<usize>; FLIES.len()];
    let mut summary = vec![[(0usize, 0.0f64); 2]; FLIES.len()]; // per fly, [false, attack]: episodes, sum of count share
    let a = 1.0 / EVIDENCE_S;
    while player.second() < seconds {
        let Some(fly_labels) = player.step(&device, &queue, &c.sim) else { continue };
        let s = player.second() - 1;
        let fired = c.sim.take_fired(&device, &queue);
        let smelled = std::mem::replace(player.smelled.as_mut().unwrap(), vec![Vec::new(); c.encs.len()]);
        let windows = detect::windows(&c.circuit, &fired, fly_labels, player.suspects());
        recent.push_back((fired, smelled));
        if recent.len() > MEMORY_S {
            recent.pop_front();
        }
        let mbon: Vec<u32> = windows.iter().map(|w| w.spikes[detect::DETECT_ON]).collect();
        let fan: Vec<usize> = windows.iter().map(count).collect();
        let suspects: Vec<Vec<String>> = windows.into_iter().map(|w| w.suspects).collect();
        let now = coord.second(s, &mbon, &suspects, &fan);
        for f in (0..FLIES.len()).filter(|&f| now[f]) {
            let new_episode = last[f].is_none_or(|t| s - t >= 60);
            last[f] = Some(s);
            if !new_episode {
                continue;
            }
            // trace each remembered second, weighted as the evidence average weights it
            let (mut drive, mut lost_kc, mut lost_pn) = (0.0, 0.0, 0.0);
            let (mut kcs, mut gloms) = (vec![0.0; n as usize], vec![0.0; glom_name.len()]);
            let mut layer = [vec![0.0; n as usize], vec![0.0; n as usize], vec![0.0; n as usize]]; // receptors, ALPNs, MBONs
            let mut comps = std::collections::HashMap::<(String, bool), f64>::new();
            for (age, (fired, smelled)) in recent.iter().rev().enumerate() {
                let weight = a * (1.0 - a).powi(age as i32);
                let ([rec, pn, k, out], l1, l2) = paths.second(&c.mb, fired, f, n);
                drive += weight * k.iter().sum::<f64>();
                (lost_kc, lost_pn) = (lost_kc + weight * l1, lost_pn + weight * l2);
                k.iter().enumerate().for_each(|(i, x)| kcs[i] += weight * x);
                for (acc, v) in layer.iter_mut().zip([&rec, &pn, &out]) {
                    acc.iter_mut().zip(v).for_each(|(a, x)| *a += weight * x);
                }
                let mut g = vec![0.0; glom_name.len()];
                rec.iter().enumerate().for_each(|(i, x)| if let Some(j) = glom[i] { g[j] += weight * x });
                let mut on = vec![0usize; glom_name.len()];
                smelled[f].iter().for_each(|(_, j, _)| on[*j as usize] += 1);
                for (name, j, history) in &smelled[f] {
                    *comps.entry((name.clone(), *history)).or_default() += g[*j as usize] / on[*j as usize] as f64;
                }
                gloms.iter_mut().zip(&g).for_each(|(x, y)| *x += y);
            }
            let total: f64 = comps.values().sum();
            let counts: f64 = comps.iter().filter(|((_, h), _)| *h).map(|(_, v)| v).sum();
            let share = |x: f64| if total > 0.0 { x / total } else { 0.0 };
            let mut kinds = std::collections::BTreeMap::<&str, f64>::new(); // by kind: "src_ports=6" -> "src_ports"
            comps.iter().for_each(|((c, _), v)| *kinds.entry(c.split('=').next().unwrap_or("")).or_default() += share(*v));
            let kinds: std::collections::BTreeMap<&str, f64> = kinds.into_iter().map(|(k, v)| (k, (1000.0 * v).round() / 1000.0)).collect();
            let kinds = serde_json::to_string(&kinds).unwrap();
            let mut top: Vec<_> = comps.into_iter().collect();
            top.sort_by(|x, y| y.1.total_cmp(&x.1));
            let top: Vec<(String, f64)> = top.into_iter().take(6).map(|((c, _), v)| (c, (1000.0 * share(v)).round() / 1000.0)).collect();
            let mut g: Vec<(String, f64)> = glom_name.iter().cloned().zip(gloms.iter().map(|x| (1000.0 * share(*x)).round() / 1000.0)).collect();
            g.sort_by(|x, y| y.1.total_cmp(&x.1));
            g.truncate(5);
            if let Ok(dir) = std::env::var("FLYSOC_PATH_IMAGES") {
                let out = format!("{dir}/{s}_{}.ppm", FLIES[f].0.replace(' ', "_"));
                crate::view::path_image(&c.circuit, [&layer[0], &layer[1], &kcs, &layer[2]], &out)?;
            }
            kcs.sort_by(|x, y| y.total_cmp(x));
            let half = kcs.iter().scan(0.0, |acc, x| { *acc += x; Some(*acc) }).take_while(|acc| *acc < drive / 2.0).count() + 1;
            let attack = labels[s.saturating_sub(MEMORY_S)..=s].iter().flatten().any(|l| l.starts_with("intrusion"));
            let truth: Vec<&String> = labels[s].iter().filter(|l| *l != "benign").collect();
            let reached = if drive > 0.0 { 1.0 - (lost_kc + lost_pn) / drive } else { 0.0 };
            println!(
                r#"{{"second":{s},"fly":"{}","attack":{attack},"truth":{truth:?},"drive":{drive:.0},"kenyon_cells_for_half":{half},"reached_receptors":{reached:.3},"count_share":{:.3},"kinds":{kinds},"components":{},"glomeruli":{}}}"#,
                FLIES[f].0, share(counts), serde_json::to_string(&top).unwrap(), serde_json::to_string(&g).unwrap()
            );
            let x = &mut summary[f][attack as usize];
            (x.0, x.1) = (x.0 + 1, x.1 + share(counts));
        }
    }
    eprintln!("\n{:>11}  episodes (attack / other)  share of the traced drive on history counts (attack / other)", "fly");
    for (f, [o, t]) in summary.iter().enumerate() {
        let mean = |x: &(usize, f64)| if x.0 > 0 { format!("{:.0}%", 100.0 * x.1 / x.0 as f64) } else { "-".into() };
        eprintln!("{:>11}  {:>4} / {:<4}  {} / {}", FLIES[f].0, t.0, o.0, mean(t), mean(o));
    }
    Ok(())
}

/// FLYSOC_MARKS=<n>: a simulated analyst marks the first n new queue entries (Phase 10).
fn marks() -> usize {
    std::env::var("FLYSOC_MARKS").ok().and_then(|v| v.parse().ok()).unwrap_or(0)
}

/// Plays `events` while a simulated analyst reviews new queue entries as they are raised, up to
/// `budget` of them and each entity once: real if an event involving the entity in the last TAIL_S
/// seconds is labelled an attack, else a false alarm. A false alarm is the dopamine signal for the
/// flies that fired: that second's Kenyon cells are safe (the training rule, `MushroomBody::learn`),
/// and the flies play on changed.
fn play_marked(device: &wgpu::Device, queue: &wgpu::Queue, c: &Cluster, events: &[Event], seconds: usize, budget: usize) -> Vec<Vec<detect::Window>> {
    assert!(replicas() == 1 && !sharded(), "analyst marks need one fly per role");
    let mut coord = Coordinator::new(&c.thresholds);
    let (mut left, mut last, mut real) = (budget, std::collections::HashMap::<String, usize>::new(), 0);
    let mut marked = std::collections::HashSet::<String>::new(); // each entity is marked once
    let mut mark = |s: usize, w: &[detect::Window]| -> Vec<Option<bool>> {
        let mbon: Vec<u32> = w.iter().map(|w| w.spikes[detect::DETECT_ON]).collect();
        let suspects: Vec<Vec<String>> = w.iter().map(|w| w.suspects.clone()).collect();
        let fan: Vec<usize> = w.iter().map(count).collect();
        let now = coord.second(s, &mbon, &suspects, &fan);
        let mut out = vec![None; w.len()];
        let Some((_, _, entity, _)) = coord.alert(s, &now, &suspects) else { return out };
        let new_entry = last.insert(entity.clone(), s).is_none_or(|t| s - t >= 60);
        if !new_entry || left == 0 || !marked.insert(entity.clone()) {
            return out;
        }
        left -= 1;
        let is_real = attack_near(events, &entity, s);
        real += is_real as usize;
        eprintln!("analyst mark at {s} s: {entity} {}", if is_real { "real (teaches nothing)" } else { "false alarm (safe)" });
        // only false alarms teach: a real mark restoring weights made the fly louder about benign
        // machines too, and a lasting "safe" verdict blinded it to an attacker marked once (O30)
        let teach = (!is_real).then_some(true);
        (0..w.len()).filter(|&f| now[f]).for_each(|f| out[f] = teach);
        out
    };
    let mut mb = c.mb.clone();
    let windows = detect::play_marked(device, queue, &c.sim, &c.circuit, &c.encs, events, seconds, &mut mb, &mut mark);
    eprintln!("analyst marked {} queue entries: {real} real, {} false alarms", budget - left, budget - left - real);
    c.sim.set_plastic(queue, &c.mb.plastic.w); // later replays (FLYSOC_VERIFY) start from the trained fly
    windows
}

/// Whether an event involving `who` in the TAIL_S seconds up to second `s` is labelled an attack.
fn attack_near(events: &[Event], who: &str, s: usize) -> bool {
    let from = events.partition_point(|e| e.ts < s.saturating_sub(TAIL_S) as f64);
    events[from..].iter().take_while(|e| e.ts < (s + 1) as f64).any(|e| e.involves(who) && !detect::is_safe(std::slice::from_ref(&e.label)))
}

/// Counterfactual attribution (Phase 11): the explanation names a suspect from FlySOC's
/// bookkeeping; this asks the fly. The last VERIFY_S seconds before second `s` are replayed twice,
/// with every event and without any event involving `who`, each after priming the history counts
/// with the 15 minutes before (without `who` there too). Returns per role the evidence at `s` in
/// multiples of its threshold: (with, without). The replay starts from a reset network, so "with"
/// approximates the real run; the two replays share that approximation.
const VERIFY_S: usize = 120;
fn verify(device: &wgpu::Device, queue: &wgpu::Queue, c: &Cluster, events: &[Event], s: usize, who: &str) -> Vec<(f64, f64)> {
    let start = s.saturating_sub(VERIFY_S);
    let shift = |e: &Event| {
        let mut e = e.clone();
        e.ts -= start as f64;
        e
    };
    let lo = start as f64 - detect::LONG_HISTORY_S;
    let prime: Vec<Event> = events.iter().filter(|e| e.ts >= lo && e.ts < start as f64).map(shift).collect();
    let stretch: Vec<Event> = events.iter().filter(|e| e.ts >= start as f64 && e.ts < (s + 1) as f64).map(shift).collect();
    let without = |v: &[Event]| v.iter().filter(|e| !e.involves(who)).cloned().collect::<Vec<Event>>();
    let seconds = s + 1 - start;
    let strength = |prime: &[Event], stretch: &[Event]| -> Vec<f64> {
        let w = pool(detect::play_primed(device, queue, &c.sim, &c.circuit, &c.encs, prime, stretch, seconds, None));
        w.iter().enumerate().map(|(f, w)| evidence(w).last().copied().unwrap_or(0.0) / c.thresholds[f].max(f64::EPSILON)).collect()
    };
    let (a, b) = (strength(&prime, &stretch), strength(&without(&prime), &without(&stretch)));
    a.into_iter().zip(b).collect()
}

/// FLYSOC_VERIFY=1: counterfactual-check every new queue entry (and, in the per-fly log, every
/// fly's new alarm episode). Costs two replays of up to VERIFY_S seconds each.
fn verifying() -> bool {
    std::env::var("FLYSOC_VERIFY").is_ok_and(|v| v == "1")
}

/// The fly's own answer, as text: did it still fire without `who`?
fn verdict(name: &str, who: &str, (with, without): (f64, f64)) -> String {
    let answer = if with <= 1.0 {
        "the replay does not reproduce the alarm: no answer"
    } else if without <= 1.0 {
        "confirmed: without it the fly stays below threshold"
    } else if without < 0.5 * with {
        "partly: without it the fly still fires, at less than half the strength"
    } else {
        "not confirmed: the fly fires about as strongly without it"
    };
    format!("{name}: {with:.1}x with {who}, {without:.1}x without; {answer}")
}

/// The history count behind a fly's suspects (0 with none). Fan-out is a count of at least 2: a
/// fly with none reacted to an event itself (`detect::describe` says "no fan-out"). Chosen on the
/// eval sets: on LANL it removed all 25 false DNS episodes and no attack episode; on synthetic
/// data nothing.
fn count(w: &detect::Window) -> usize {
    w.reason.map_or(0, |r| r.count)
}

/// Phase 11: why an alert fired, one sentence per fly firing in second `s` (its strength against
/// its threshold, and the count behind its suspects), and the ATT&CK techniques those counts are
/// consistent with, without repeats.
/// One alert as the JSON line `run` and `live` print.
fn alert_json(s: usize, (kind, confidence, entity, case): (&str, f32, &str, usize), who: &[&str], named: &[String], (why, attack): (&[String], &[&str]), verified: &[String], truth: &[&String]) -> String {
    let (why, attack, verified) = (serde_json::to_string(why).unwrap(), serde_json::to_string(attack).unwrap(), serde_json::to_string(verified).unwrap());
    format!(r#"{{"ts_start":{s},"ts_end":{},"kind":"{kind}","case":{case},"entity":"{entity}","confidence":{confidence:.2},"flies":{who:?},"named":{named:?},"why":{why},"attack":{attack},"verified":{verified},"truth":{truth:?}}}"#, s + 1)
}

/// Phase 12: plays JSON events from stdin as they arrive and prints alerts as `run` does. `ts` is
/// seconds since the feed started (`tools/live.py` writes it so). A second is played once the feed
/// is `LIVE_LAG_S` past it, so events that arrive a little late still count; at the end of the
/// input everything left is played. Labels, if any, are only echoed as `truth`.
///
/// Analyst marks (`FLYSOC_LIVE_MARKS=<file>`): append `<ts_start> fp` or `<ts_start> real` for an
/// alert. A false alarm teaches the flies that fired in that second that its Kenyon cells are safe
/// (as `FLYSOC_MARKS`; "real" teaches nothing, O30). Each mark is echoed to stdout, and the learned
/// weights are kept in `<file>.fly`, so a restart keeps them; marks already in the file then are
/// taken as learned.
pub fn live(fly: &Fly, syn: Synapses, train: &str) -> Result<(), String> {
    const LIVE_LAG_S: f64 = 3.0;
    const KEEP_ALERTS: usize = 1000; // alerted seconds whose spikes are kept for marks
    let (circuit, syn) = detect::circuit(fly, &syn);
    let (_, device, queue) = crate::sim::device(&crate::sim::instance(None), None);
    let c = build(&device, &queue, circuit, syn, train, false)?;
    let marks_path = std::env::var("FLYSOC_LIVE_MARKS").ok();
    let mut mb = c.mb.clone();
    let mut marks = match &marks_path {
        Some(path) => {
            assert!(replicas() == 1 && !sharded(), "analyst marks need one fly per role");
            if let Some((w, _)) = load_cache(&format!("{path}.fly"), mb.plastic.w.len(), FLIES.len()) {
                mb.plastic.w = w;
                c.sim.set_plastic(&queue, &mb.plastic.w);
                eprintln!("live: loaded the weights learned from earlier marks ({path}.fly)");
            }
            let mut f = std::fs::OpenOptions::new().create(true).append(true).read(true).open(path).map_err(|e| format!("{path}: {e}"))?;
            std::io::Seek::seek(&mut f, std::io::SeekFrom::End(0)).map_err(|e| format!("{path}: {e}"))?;
            eprintln!("live: analyst marks from {path} (`<ts_start> fp` or `<ts_start> real`)");
            Some((path.clone(), std::io::BufReader::new(f), String::new()))
        }
        None => None,
    };
    let mut alerted = std::collections::VecDeque::<(usize, Vec<bool>, Vec<u32>)>::new(); // (second, flies firing, spikes)
    for (f, (name, _)) in FLIES.iter().enumerate() {
        eprintln!("{name:>10}: fires above {:.1} MBON spikes/s ({EVIDENCE_S} s average)", c.thresholds[f]);
    }
    let (tx, rx) = std::sync::mpsc::channel::<detect::Event>();
    std::thread::spawn(move || {
        for (i, line) in std::io::stdin().lines().enumerate() {
            let Ok(line) = line else { break };
            match serde_json::from_str(&line) {
                Ok(e) => if tx.send(e).is_err() { break },
                Err(_) if line.trim().is_empty() => {}
                Err(err) => eprintln!("stdin line {}: {err}; skipped", i + 1),
            }
        }
    });
    eprintln!("live: reading events from stdin");
    let mut player = Player::new(&device, &queue, &c.sim, c.circuit.n, &c.encs, &[]);
    let mut coord = Coordinator::new(&c.thresholds);
    let mut labels = std::collections::BTreeMap::<usize, Vec<String>>::new(); // per second, for `truth`
    let (mut latest, mut started, mut closed) = (0.0f64, None::<(std::time::Instant, f64)>, false);
    while !closed {
        let mut new = Vec::new();
        match rx.recv_timeout(std::time::Duration::from_millis(200)) {
            Ok(e) => new.push(e),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => closed = true,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        }
        new.extend(rx.try_iter());
        new.sort_by(|a, b| a.ts.total_cmp(&b.ts));
        for e in &new {
            latest = latest.max(e.ts);
            started.get_or_insert((std::time::Instant::now(), e.ts));
            let l = labels.entry((e.ts.max(0.0) as usize).max(player.second())).or_default();
            if !l.contains(&e.label) {
                l.push(e.label.clone());
            }
        }
        player.push(new);
        // the feed's clock: its latest event, or wall time since its first, whichever is ahead
        let clock = started.map_or(0.0, |(t, ts)| ts + t.elapsed().as_secs_f64()).max(latest);
        let until = if closed { latest.floor() + 1.0 } else { clock - LIVE_LAG_S };
        while player.second() as f64 + 1.0 <= until {
            let fired_labels = loop {
                if let Some(l) = player.step(&device, &queue, &c.sim) {
                    break l;
                }
            };
            let s = player.second() - 1;
            let fired = c.sim.take_fired(&device, &queue);
            let windows = detect::windows(&c.circuit, &fired, fired_labels, player.suspects()).into_iter().map(|w| vec![w]).collect();
            let windows = pool(windows);
            let mbon: Vec<u32> = windows.iter().map(|w| w[0].spikes[detect::DETECT_ON]).collect();
            let fan: Vec<usize> = windows.iter().map(|w| count(&w[0])).collect();
            let suspects: Vec<Vec<String>> = windows.iter().map(|w| w[0].suspects.clone()).collect();
            let now = coord.second(s, &mbon, &suspects, &fan);
            let truth = labels.remove(&s).unwrap_or_default();
            if let Some((kind, confidence, entity, case)) = coord.alert(s, &now, &suspects) {
                let truth: Vec<&String> = truth.iter().filter(|l| *l != "benign").collect();
                let who: Vec<&str> = (0..SPECIALISTS).filter(|&f| now[f]).map(|f| FLIES[f].0).collect();
                let (why, attack) = explain(&now, &coord, &windows, 0);
                println!("{}", alert_json(s, (kind, confidence, &entity, case), &who, &named(&now, &suspects, &entity), (&why, &attack), &[], &truth));
                if marks.is_some() {
                    alerted.push_back((s, now.clone(), fired));
                    if alerted.len() > KEEP_ALERTS {
                        alerted.pop_front();
                    }
                }
            }
        }
        if let Some((path, file, line)) = &mut marks {
            // a line is taken once it is complete (ends in a newline)
            while std::io::BufRead::read_line(file, line).map_err(|e| format!("{path}: {e}"))? > 0 && line.ends_with('\n') {
                let mark = std::mem::take(line);
                let (at, verdict) = mark.trim().split_once(' ').unwrap_or((mark.trim(), ""));
                let Some((s, now, fired)) = at.parse::<usize>().ok().and_then(|at| alerted.iter().find(|(s, ..)| *s == at)) else {
                    eprintln!("live: mark {:?}: no alert kept at that second; ignored", mark.trim());
                    continue;
                };
                let flies: Vec<&str> = (0..FLIES.len()).filter(|&f| now[f]).map(|f| FLIES[f].0).collect();
                let teach = match verdict {
                    "fp" => true,
                    "real" => false,
                    _ => {
                        eprintln!("live: mark {:?}: verdict must be fp or real; ignored", mark.trim());
                        continue;
                    }
                };
                if teach {
                    (0..FLIES.len()).filter(|&f| now[f]).for_each(|f| mb.mark_safe(fired, f, c.circuit.n));
                    c.sim.set_plastic(&queue, &mb.plastic.w);
                    save_cache(&format!("{path}.fly"), &mb.plastic.w, &c.thresholds).map_err(|e| format!("{path}.fly: {e}"))?;
                }
                println!(r#"{{"mark":{s},"verdict":"{verdict}","flies":{flies:?},"taught":{teach}}}"#);
            }
        }
    }
    Ok(())
}

fn explain(now: &[bool], coord: &Coordinator, windows: &[Vec<detect::Window>], s: usize) -> (Vec<String>, Vec<&'static str>) {
    let (mut why, mut attack) = (Vec::new(), Vec::new());
    for f in (0..FLIES.len()).filter(|&f| now[f]) {
        let w = &windows[f][s];
        let who = w.suspects.first().map_or("?", |x| x.as_str());
        let (text, technique) = match w.reason {
            Some(r) => detect::describe(r, who),
            None => ("no suspect in the last 20 s".to_string(), None),
        };
        let name = FLIES[f].0;
        let role = if name.ends_with("fly") { name.to_string() } else { format!("{name} fly") };
        why.push(format!("{role} at {:.1}x its threshold: {text}", coord.strength(f)));
        if let Some(t) = technique.filter(|t| !attack.contains(t)) {
            attack.push(t);
        }
    }
    (why, attack)
}

/// Per-individual windows [fly][..] -> per-role windows: spikes summed over a role's individuals,
/// suspects and labels from its first individual (they all see the same events). Sharded: each
/// individual is first measured against its own background (`relative`), then each second the
/// role takes the window of its most alarmed individual, suspects included.
fn pool(flies: Vec<Vec<detect::Window>>) -> Vec<Vec<detect::Window>> {
    let mut flies = flies.into_iter();
    (0..FLIES.len())
        .map(|_| {
            let mut role: Vec<Vec<detect::Window>> = flies.by_ref().take(replicas()).collect();
            if sharded() {
                role.iter_mut().for_each(|w| relative(w));
            }
            let first = role.remove(0);
            first
                .into_iter()
                .enumerate()
                .map(|(t, mut w)| {
                    for other in &mut role {
                        if !sharded() {
                            w.spikes.iter_mut().zip(other[t].spikes).for_each(|(a, b)| *a += b);
                        } else if other[t].spikes[detect::DETECT_ON] > w.spikes[detect::DETECT_ON] {
                            w = std::mem::replace(&mut other[t], w);
                        }
                    }
                    w
                })
                .collect()
        })
        .collect()
}

/// How long a shard's background average remembers: long next to an attack's minutes, short next
/// to the day's swing between afternoon and evening (O15).
const BACKGROUND_S: f64 = 1800.0;

/// A shard's readout as RELATIVE_SCALE x its EVIDENCE_S average over its BACKGROUND_S average
/// (+1 spike/s, so a silent shard does not divide by zero). The background starts as a running
/// mean. Busy and quiet parts of the network, and busy and quiet hours, then share one threshold.
const RELATIVE_SCALE: f64 = 10.0;
fn relative(windows: &mut [detect::Window]) {
    let (mut fast, mut slow) = (0.0, 0.0);
    for (t, w) in windows.iter_mut().enumerate() {
        let x = w.spikes[detect::DETECT_ON] as f64;
        fast += (x - fast) / EVIDENCE_S;
        slow += (x - slow) / BACKGROUND_S.min(t as f64 + 1.0);
        w.spikes[detect::DETECT_ON] = (RELATIVE_SCALE * fast / (slow + 1.0)).round() as u32;
    }
}

/// MBON spikes per second, exponentially averaged over ~EVIDENCE_S seconds.
fn evidence(windows: &[detect::Window]) -> Vec<f64> {
    let a = 1.0 / EVIDENCE_S;
    let mut ema = 0.0;
    windows.iter().map(|w| { ema += a * (w.spikes[detect::DETECT_ON] as f64 - ema); ema }).collect()
}

/// Labels of all events in each second, whatever their kind.
pub fn labels_per_second(events: &[Event], seconds: usize) -> Vec<Vec<String>> {
    let mut out = vec![Vec::<String>::new(); seconds];
    for e in events {
        let s = (e.ts as usize).min(seconds - 1);
        if !out[s].contains(&e.label) {
            out[s].push(e.label.clone());
        }
    }
    out
}

/// "intrusion@200:recon" -> "intrusion@200"; "benign" -> None.
fn incident(label: &str) -> Option<&str> {
    (label != "benign" && !label.is_empty()).then(|| label.split(':').next().unwrap())
}

/// One scorecard line: intrusions caught and how fast, look-alike incidents that raised any alert,
/// and alerted seconds that hold only plain benign traffic (outside incidents and their tails).
fn score(labels: &[Vec<String>], alert: &[bool]) -> String {
    let mut spans: Vec<(&str, usize, usize)> = Vec::new(); // (incident, first, last second)
    for (s, ls) in labels.iter().enumerate() {
        for id in ls.iter().filter_map(|l| incident(l)) {
            match spans.iter_mut().find(|x| x.0 == id) {
                Some(x) => x.2 = s,
                None => spans.push((id, s, s)),
            }
        }
    }
    let mut busy = vec![false; labels.len()];
    for &(_, a, b) in &spans {
        (a..=(b + TAIL_S).min(labels.len() - 1)).for_each(|s| busy[s] = true);
    }
    let first_alert = |a: usize, b: usize| (a..=(b + TAIL_S).min(labels.len() - 1)).find(|&s| alert[s]).map(|s| s - a);
    let intrusions: Vec<_> = spans.iter().filter(|x| x.0.starts_with("intrusion")).collect();
    let caught: Vec<String> = intrusions.iter().filter_map(|x| first_alert(x.1, x.2).map(|d| format!("+{d}s"))).collect();
    let lookalikes: Vec<_> = spans.iter().filter(|x| x.0.starts_with("benign")).collect();
    let alerted: Vec<&str> = lookalikes
        .iter()
        .filter(|x| first_alert(x.1, x.2).is_some())
        .map(|x| x.0.trim_start_matches("benign_").split('@').next().unwrap())
        .collect();
    let plain = (detect::WARMUP_S..labels.len()).filter(|&s| !busy[s]);
    let false_alerts = plain.clone().filter(|&s| alert[s]).count();
    format!(
        "{:<28}  {:<36}  {false_alerts}/{}",
        format!("{}/{} ({})", caught.len(), intrusions.len(), caught.join(" ")),
        format!("{}/{} {}", alerted.len(), lookalikes.len(), alerted.join(" ")),
        plain.count()
    )
}

/// The cluster in the viewer: specialists in a row on top, the single fly below, all playing
/// `events` live. An alarmed fly turns red. The window title and a terminal log line (printed
/// whenever it changes; some compositors show no titles) say what is really happening, which flies
/// are red and any cluster incident. R: restart. Speed is in 1 ms bins of fly time per frame
/// (50 = one second of telemetry).
pub struct Watch {
    circuit: Option<(Fly, Synapses)>, // moved into the cluster on start
    scene: Scene,
    train: String,
    events: &'static [Event], // leaked: the Player borrows them for the life of the window
    labels: Vec<Vec<String>>,
    cluster: Option<&'static Cluster>,
    player: Option<Player<'static>>,
    coord: Coordinator,
    now: usize,
    alarm: u32,
    incident: Option<(&'static str, f32, String, usize)>, // tier, confidence, entity, case
    logged: String, // last terminal log line, minus the time
    loop_started: Option<std::time::Instant>,
    paths: Paths,
    /// Phase 6, P key: per simulated fly, its per-layer drive averaged like the evidence; lit for
    /// the alarmed flies. None: paths off.
    path: Option<Vec<[Vec<f64>; 4]>>,
    glow: Option<Vec<f32>>, // for the renderer, when it changed
}

/// How long a label stays "happening" after its last event: stages like the slow scan only
/// have an event every few seconds.
const HAPPENING_S: usize = 10;

impl Watch {
    pub fn new(fly: &Fly, syn: Synapses, train: &str, events: &str) -> Result<Self, String> {
        let events = detect::read_events(events)?;
        let t = std::time::Instant::now();
        let (circuit, syn) = detect::circuit(fly, &syn);
        eprintln!("pruned to the network specialist circuit in {:.1} s", t.elapsed().as_secs_f32());
        let labels = labels_per_second(&events, detect::duration(&events));
        let scene = layout(fly, &circuit);
        let paths = Paths::new(&circuit, &syn);
        let path = std::env::var("FLYSOC_WATCH_PATH").is_ok_and(|v| v == "1").then(Vec::new);
        Ok(Self {
            circuit: Some((circuit, syn)),
            paths,
            path,
            glow: None,
            scene,
            train: train.to_string(),
            events: Box::leak(events.into_boxed_slice()),
            labels,
            cluster: None,
            player: None,
            coord: Coordinator::new(&[]),
            now: 0,
            alarm: 0,
            incident: None,
            logged: String::new(),
            loop_started: None,
        })
    }

    /// Incident labels with an event in the last HAPPENING_S seconds.
    fn happening(&self, s: usize) -> String {
        let mut now: Vec<&str> = Vec::new();
        for t in s.saturating_sub(HAPPENING_S)..=s.min(self.labels.len() - 1) {
            for l in self.labels[t].iter().filter(|l| *l != "benign") {
                if !now.contains(&l.as_str()) {
                    now.push(l);
                }
            }
        }
        if now.is_empty() { "normal traffic".into() } else { now.join(", ") }
    }

    /// One line describing the current second, without the time.
    fn describe(&self) -> String {
        let red: Vec<&str> = (0..FLIES.len()).filter(|f| self.alarm >> f & 1 == 1).map(|f| FLIES[f].0).collect();
        format!(
            "happening: {}  |  red: {}  |  {}",
            self.happening(self.now),
            if red.is_empty() { "none".into() } else { red.join(", ") },
            self.incident.as_ref().map_or("no incident".into(), |(kind, c, e, case)| match *kind {
                "incident" => format!("CLUSTER INCIDENT about {e} (case {case}), {:.0}% of flies agree", c * 100.0),
                _ => format!("lead (strong specialist + 1) about {e} (case {case}), {:.0}% of flies agree", c * 100.0),
            }),
        )
    }

    /// Per scene point: how much of its fly's alarm drive went through it (square root of its share
    /// of its layer's maximum), for every alarmed fly; empty if none is alarmed.
    fn lit(&self, path: &[[Vec<f64>; 4]], n: u32) -> Vec<f32> {
        if self.alarm == 0 {
            return Vec::new();
        }
        let mut point = vec![u32::MAX; path.len() * n as usize]; // simulated neuron -> scene point
        for (p, &k) in self.scene.index.iter().enumerate().filter(|(_, k)| *k & crate::view::GHOST == 0) {
            point[k as usize] = p as u32;
        }
        let mut glow = vec![0f32; self.scene.index.len()];
        for (f, layers) in path.iter().enumerate().filter(|(f, _)| self.alarm >> (f / replicas()) & 1 == 1) {
            for layer in layers {
                let max = layer.iter().copied().fold(0.0, f64::max);
                for (i, x) in layer.iter().enumerate().filter(|(_, x)| max > 0.0 && **x > 0.0) {
                    let p = point[f * n as usize + i];
                    if p != u32::MAX {
                        glow[p as usize] = glow[p as usize].max((x / max).sqrt() as f32);
                    }
                }
            }
        }
        glow
    }

    fn restart(&mut self, device: &wgpu::Device, queue: &wgpu::Queue) {
        let c = self.cluster.expect("started");
        self.player = Some(Player::new(device, queue, &c.sim, c.circuit.n, &c.encs, self.events));
        self.coord = Coordinator::new(&c.thresholds);
        (self.now, self.alarm, self.incident) = (0, 0, None);
        self.logged.clear();
        if let Some(t) = self.loop_started {
            eprintln!("--- played {} s of telemetry in {:.1} s ---", self.labels.len(), t.elapsed().as_secs_f32());
        }
        eprintln!("--- playing {} s of telemetry from the start ---", self.labels.len());
        self.loop_started = Some(std::time::Instant::now());
    }
}

/// One whole brain per fly, drawn dim for context, with its simulated circuit lit inside it in
/// its real position. One individual per role: the four specialists as a 2x2 grid on the left, the
/// single fly on the right. Several: one row per role (specialists on top, the single fly at the
/// bottom after a gap), one column per individual. A role's alarm turns its whole row red: the
/// viewer's "fly" is a role (per_fly = neurons of all its individuals, ghosts carry the role).
fn layout(brain: &Fly, circuit: &Fly) -> Scene {
    let axis = |a: usize| brain.pos.iter().skip(a).step_by(3).copied();
    let mid = |a: usize| (axis(a).fold(f32::MAX, f32::min) + axis(a).fold(f32::MIN, f32::max)) / 2.0;
    let size = |a: usize| axis(a).fold(f32::MIN, f32::max) - axis(a).fold(f32::MAX, f32::min);
    let (c, w, h) = ([mid(0), mid(1), mid(2)], size(0) * 1.08, size(1) * 1.25);
    let colours = detect::colours(circuit);
    let r = replicas();
    let (n, total) = (circuit.n as usize, (brain.n + circuit.n) as usize * FLIES.len() * r);
    let (mut pos, mut colour, mut index) = (Vec::with_capacity(3 * total), Vec::with_capacity(total), Vec::with_capacity(total));
    let mut place = |p: &[f32], d: [f32; 2]| pos.extend([p[0] - c[0] + d[0], p[1] - c[1] + d[1], p[2] - c[2]]);
    for f in 0..FLIES.len() {
        for i in 0..r {
            let d = match (r, f < SPECIALISTS) {
                // team grid: columns at -1.15w and -0.15w, rows at +-h/2; single fly at +1.15w after a gap
                (1, true) => [((f % 2) as f32 - 1.15) * w, if f < 2 { h / 2.0 } else { -h / 2.0 }],
                (1, false) => [1.15 * w, 0.0],
                _ => [(i as f32 - (r - 1) as f32 / 2.0) * w, (2.0 - f as f32 - if f < SPECIALISTS { 0.0 } else { 0.4 }) * h],
            };
            for k in 0..brain.n as usize {
                place(&brain.pos[3 * k..3 * k + 3], d);
            }
            colour.extend(&brain.class);
            index.extend(std::iter::repeat_n(crate::view::GHOST | f as u32, brain.n as usize));
            for k in 0..n {
                place(&circuit.pos[3 * k..3 * k + 3], d);
            }
            colour.extend(&colours);
            let fly = (f * r + i) as u32;
            index.extend((0..n as u32).map(|k| fly * n as u32 + k));
        }
    }
    let dist = if r == 1 { w * 2.4 } else { (r as f32 * w * 0.68).max(5.4 * h * 1.2) };
    Scene { pos, colour, index, per_fly: (n * r) as u32, dist, speed: detect::WINDOW_MS }
}

impl Driver for Watch {
    fn scene(&self) -> Scene {
        Scene {
            pos: self.scene.pos.clone(),
            colour: self.scene.colour.clone(),
            index: self.scene.index.clone(),
            ..self.scene
        }
    }

    fn start(&mut self, device: &wgpu::Device, queue: &wgpu::Queue) {
        let (circuit, syn) = self.circuit.take().expect("started once");
        let c = build(device, queue, circuit, syn, &self.train, false).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(1)
        });
        let c: &'static Cluster = Box::leak(Box::new(c));
        self.cluster = Some(c);
        self.restart(device, queue);
        let names = |r: std::ops::Range<usize>| FLIES[r].iter().map(|f| f.0).collect::<Vec<_>>().join(", ");
        match replicas() {
            1 => eprintln!("\nleft, 2x2 team: {} (top), {} (bottom); right: {}", names(0..2), names(2..SPECIALISTS), names(SPECIALISTS..FLIES.len())),
            r => eprintln!("\n{r} individuals per row, rows top to bottom: {}", names(0..FLIES.len())),
        }
        eprintln!("colours: receptors green, antennal lobe purple, Kenyon cells orange, lateral horn teal,");
        eprintln!("         output neurons pink. A fly turns red while it raises an alarm.");
        eprintln!("keys: P lights the alarmed flies' paths (Phase 6), R restarts, +/- speed, Space pauses");
    }

    fn sim(&self) -> &Sim {
        &self.cluster.expect("started").sim
    }

    fn frame(&mut self, device: &wgpu::Device, queue: &wgpu::Queue, speed: u32) -> u32 {
        let c = self.cluster.expect("started");
        for _ in 0..speed {
            if self.player.as_ref().is_some_and(|p| p.second() >= self.labels.len()) {
                self.restart(device, queue);
            }
            let Some(labels) = self.player.as_mut().unwrap().step(device, queue, &c.sim) else { continue };
            let s = self.player.as_ref().unwrap().second() - 1;
            let fired = c.sim.take_fired(device, queue);
            let suspects = self.player.as_mut().unwrap().suspects();
            let windows = detect::windows(&c.circuit, &fired, labels, suspects).into_iter().map(|w| vec![w]).collect();
            if let Some(path) = &mut self.path {
                let (k, n) = (c.encs.len(), c.circuit.n);
                if path.len() != k {
                    *path = vec![std::array::from_fn(|_| vec![0.0; n as usize]); k];
                }
                for (f, acc) in path.iter_mut().enumerate() {
                    let (now, _, _) = self.paths.second(&c.mb, &fired, f, n);
                    for (a, x) in acc.iter_mut().zip(now) {
                        a.iter_mut().zip(x).for_each(|(a, x)| *a += (x - *a) / EVIDENCE_S);
                    }
                }
            }
            let windows: Vec<detect::Window> = pool(windows).into_iter().map(|mut w| w.remove(0)).collect();
            let mbon: Vec<u32> = windows.iter().map(|w| w.spikes[detect::DETECT_ON]).collect();
            let fan: Vec<usize> = windows.iter().map(count).collect();
            let suspects: Vec<Vec<String>> = windows.into_iter().map(|w| w.suspects).collect();
            let now = self.coord.second(s, &mbon, &suspects, &fan);
            let incident = self.coord.alert(s, &now, &suspects);
            self.alarm = now.iter().enumerate().fold(0, |m, (f, &x)| m | (x as u32) << f);
            (self.now, self.incident) = (s, incident);
            if let Some(path) = &self.path {
                self.glow = Some(self.lit(path, c.circuit.n));
            }
            let line = self.describe();
            if line != self.logged {
                eprintln!("[{s:>4} / {} s]  {line}", self.labels.len());
                self.logged = line;
            }
        }
        // send any bins of an unfinished second, so slow speeds still move every frame
        self.player.as_mut().unwrap().flush(device, queue, &c.sim);
        speed * STEPS_PER_MS
    }

    fn alarm(&self) -> u32 {
        self.alarm
    }

    fn status(&mut self, _: &wgpu::Device, _: &wgpu::Queue, speed: u32) -> String {
        format!(
            "FlySOC cluster  |  {} / {} s  |  {}  |  {:.2} s per frame",
            self.now,
            self.labels.len(),
            self.describe(),
            speed as f32 / detect::WINDOW_MS as f32,
        )
    }

    fn key(&mut self, device: &wgpu::Device, queue: &wgpu::Queue, key: &str) {
        match key {
            "r" => self.restart(device, queue),
            "p" => {
                self.path = if self.path.is_some() { None } else { Some(Vec::new()) };
                self.glow = Some(Vec::new()); // cleared until the next second is traced
                eprintln!("alarm paths {}", if self.path.is_some() { "on: alarmed flies light their path (Phase 6)" } else { "off" });
            }
            _ => {}
        }
    }

    fn glow(&mut self) -> Option<Vec<f32>> {
        self.glow.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A shard's windows with these readout spikes per second.
    fn shard(spikes: &[u32]) -> Vec<detect::Window> {
        spikes
            .iter()
            .map(|&s| {
                let mut w = detect::Window { spikes: [0; detect::TRACED.len()], labels: vec![], suspects: vec![], reason: None };
                w.spikes[detect::DETECT_ON] = s;
                w
            })
            .collect()
    }

    fn readout(spikes: &[u32]) -> Vec<u32> {
        let mut w = shard(spikes);
        relative(&mut w);
        w.iter().map(|w| w.spikes[detect::DETECT_ON]).collect()
    }

    #[test]
    fn a_fly_without_fan_out_does_not_fire_but_keeps_its_evidence() {
        // O18: two flies, both far above threshold; fly 1's suspects show no fan-out
        let mut c = Coordinator::new(&[1.0, 1.0]);
        let sus = vec![vec!["C1".to_string()], vec!["C2".to_string()]];
        let mut now = vec![];
        for s in 0..100 {
            now = c.second(s, &[100, 100], &sus, &[2, 1]);
        }
        assert_eq!(now, [true, false], "the fly without fan-out must not fire");
        assert!(c.strength(1) > 10.0, "but its evidence still accumulates: {}", c.strength(1));
        // once its suspects show fan-out, it fires at once: no waiting for the average to refill
        assert_eq!(c.second(100, &[100, 100], &sus, &[2, 2]), [true, true]);
    }

    #[test]
    fn rules_f_and_g_need_a_second_episode_about_the_same_suspect_within_the_window() {
        // O38: one specialist fires briefly, again and again, about the same source
        let mut c = Coordinator::new(&[1.0; 5]);
        c.roster = vec![true; 5];
        c.persist_s = 600;
        let (net, quiet) = (vec![vec!["10.0.0.17".to_string()]; 5], [100, 0, 0, 0, 0]);
        let at = |c: &mut Coordinator, s: usize, mbon: [u32; 5]| {
            let now = c.second(s, &mbon, &net, &[2; 5]);
            assert!(c.incident(s, &now, &net, Rule::Escalating).is_none(), "O39: the same count is an echo");
            c.incident(s, &now, &net, Rule::Persistent)
        };
        let mut f = None;
        for s in 0..30 {
            f = at(&mut c, s, quiet);
        }
        assert!(f.is_none(), "one episode is not persistence");
        for s in 30..200 {
            at(&mut c, s, [0; 5]); // the evidence decays below threshold
        }
        let again = (200..260).find_map(|s| at(&mut c, s, quiet));
        assert_eq!(again.map(|x| x.1).as_deref(), Some("10.0.0.17"), "a second episode within 600 s raises it");
        assert!(c.incident(260, &[false; 5], &net, Rule::Persistent).is_none(), "and only while the fly fires");
        // O39: a third episode with a higher count than the second escalates
        let now = c.second(400, &[100, 0, 0, 0, 0], &net, &[3, 2, 2, 2, 2]);
        assert_eq!(c.incident(400, &now, &net, Rule::Escalating).map(|x| x.1).as_deref(), Some("10.0.0.17"));
        // too late: the earlier episode is out of the window
        c.persist_s = 10;
        assert!(c.incident(259, &[true, false, false, false, false], &net, Rule::Persistent).is_none());
    }

    #[test]
    fn the_fly_s_answer_reads_four_ways() {
        // Phase 11: what a counterfactual replay says about a suspect
        let v = |w, wo| verdict("network", "C9", (w, wo));
        assert!(v(2.0, 0.4).contains("confirmed: without it the fly stays below threshold"), "{}", v(2.0, 0.4));
        assert!(v(3.0, 1.2).contains("partly"), "{}", v(3.0, 1.2));
        assert!(v(2.0, 1.9).contains("not confirmed"), "{}", v(2.0, 1.9));
        assert!(v(0.8, 0.1).contains("does not reproduce the alarm"), "a replay below threshold cannot answer: {}", v(0.8, 0.1));
        assert!(v(2.0, 0.4).starts_with("network: 2.0x with C9, 0.4x without;"), "{}", v(2.0, 0.4));
    }

    #[test]
    fn removing_a_suspect_removes_every_event_it_takes_part_in() {
        let e: Event = serde_json::from_str(r#"{"ts":1,"kind":"auth","src":"C1","dst":"C2","user":"U3"}"#).unwrap();
        assert!(e.involves("C1") && e.involves("C2") && e.involves("U3"), "source, destination and user");
        assert!(!e.involves("C4") && !e.involves("C"), "nothing else, and no prefixes");
        let p: Event = serde_json::from_str(r#"{"ts":1,"kind":"proc","host":"C5","process":"P1"}"#).unwrap();
        assert!(p.involves("C5") && !p.involves("P1"), "a process event by its host, not its process name");
    }

    #[test]
    fn a_roster_of_one_raises_leads_alone_and_silences_the_rest() {
        let mut c = Coordinator::new(&[1.0; 5]);
        c.roster = vec![false, true, false, false, false];
        let sus = vec![vec!["C17693".to_string()]; 5];
        let (mut now, s) = (vec![], detect::WARMUP_S + 100);
        for t in 0..=s {
            now = c.second(t, &[100; 5], &sus, &[2; 5]);
        }
        assert_eq!(now, [false, true, false, false, false], "only the identity fly may fire");
        let (kind, _, entity, _) = c.alert(s, &now, &sus).expect("alone, it still raises an alert");
        assert_eq!((kind, entity.as_str()), ("lead", "C17693"), "uncorroborated: a lead, never an incident");
        // with everyone on the roster one fly alone still raises nothing (Lean `alert_corroborated`)
        let mut all = Coordinator::new(&[1.0; 5]);
        all.roster = vec![true; 5];
        let one = [false, true, false, false, false];
        for t in 0..=s {
            all.second(t, &[0, 100, 0, 0, 0], &sus, &[2; 5]);
        }
        assert!(all.alert(s, &one, &sus).is_none());
    }

    #[test]
    fn the_count_behind_no_suspect_is_zero() {
        let w = |reason| detect::Window { spikes: [0; detect::TRACED.len()], labels: vec![], suspects: vec![], reason };
        let r = |count| Some(detect::Reason { what: "src_failed_users", count });
        assert_eq!((count(&w(None)), count(&w(r(1))), count(&w(r(40)))), (0, 1, 40), "no suspect counts 0");
    }

    #[test]
    fn a_silent_shard_reads_zero() {
        assert!(readout(&[0; 600]).iter().all(|&r| r == 0), "no spikes, no evidence");
    }

    #[test]
    fn a_steady_background_reads_the_same_whatever_its_level() {
        // O15: a busy shard (100 spikes/s) and a quiet one (10/s) must settle near the same readout,
        // RELATIVE_SCALE x b / (b + 1), so one threshold serves both
        let settle = |b: u32| *readout(&vec![b; 3600]).last().unwrap() as f64;
        let (quiet, busy) = (settle(10), settle(100));
        let want = |b: f64| RELATIVE_SCALE * b / (b + 1.0);
        assert!((quiet - want(10.0)).abs() <= 1.0, "quiet shard settles at {quiet}, want ~{:.1}", want(10.0));
        assert!((busy - want(100.0)).abs() <= 1.0, "busy shard settles at {busy}, want ~{:.1}", want(100.0));
        assert!((busy - quiet).abs() <= 1.0, "busy {busy} vs quiet {quiet}: background level leaks into the readout");
    }

    #[test]
    fn a_burst_stands_out_from_its_own_background() {
        // an hour at 10 spikes/s, then 60 s at 100/s: the readout must rise well above where it sat,
        // and a busy shard at a steady 100/s must not read like that burst
        let mut s = vec![10u32; 3600];
        s.extend(vec![100u32; 60]);
        let r = readout(&s);
        let before = r[3599] as f64;
        let peak = *r[3600..].iter().max().unwrap() as f64;
        assert!(peak > 3.0 * before, "burst peak {peak} not well above background {before}");
        let steady_busy = *readout(&vec![100; 3660]).last().unwrap() as f64;
        assert!(peak > 3.0 * steady_busy, "a burst ({peak}) must outshine a shard that is always busy ({steady_busy})");
    }

    #[test]
    fn the_background_forgets_slowly_and_the_evidence_quickly() {
        // after a burst ends, the readout falls back within a few evidence windows, while the
        // background (BACKGROUND_S) has barely moved, so a second burst still stands out
        let mut s = vec![10u32; 3600];
        s.extend(vec![100u32; 60]);
        s.extend(vec![10u32; 6 * EVIDENCE_S as usize]);
        s.extend(vec![100u32; 60]);
        let r = readout(&s);
        let settled = r[3600 + 60 + 6 * EVIDENCE_S as usize - 1] as f64;
        let second = *r[r.len() - 60..].iter().max().unwrap() as f64;
        assert!(settled < 2.0 * r[3599] as f64, "readout {settled} has not fallen back after the burst");
        assert!(second > 3.0 * r[3599] as f64, "a second burst ({second}) no longer stands out");
    }
}
