# LinuxGuard — Machine Learning-Assisted Linux Intrusion Detection and Investigation System

**Group 17 — Final Technical Report**
National University of Computer and Emerging Sciences (FAST-NUCES), Lahore — Department of Computer Science
Course Instructor: Usman Aamer

| Team member | Roll number |
|---|---|
| Anees Hamid | 23L-0671 |
| Muhammad Qatada | 23L-0998 |
| Aliyan Bajwa | 23L-2512 |

---

## 1. Abstract

LinuxGuard is a lightweight security monitoring and investigation prototype for a single Linux
host. It collects Linux Audit telemetry from an isolated target VM, normalizes it into
structured events, and applies two complementary detectors: a small set of configurable rules
and an Isolation Forest anomaly detector. Alerts are stored with the exact audit events that
triggered them, presented in a Streamlit dashboard with a chronological timeline, and exported
as template-based incident reports — all without any AI dependency.

The project's primary contribution is a comparison of **rules alone against rules plus ML**
in two recorded experiments: an initial 210 labelled runs and a fresh 420-run experiment.
In the extended experiment, rules alone achieved **100.0% precision, 81.8% recall and 0.0%
false-positive rate**. Adding the original 59-window model raised recall to **85.5%**, with
**89.5% precision and 11.0% false-positive rate**. A separate provisional model trained on
237 windows from a two-hour scripted normal workload, combined with the rules, reduced the false-positive rate to
**4.0%** and achieved **95.7% precision**, but recall returned to **81.8%**: it added no malicious
run detections beyond the rules.

Longer training therefore produced a more conservative model on this test set, rather than
an overall detection improvement. These are scenario-run results under nearest-start alert
attribution; 60-second ML windows can contain several scenarios separated by 10 seconds.
The evidence supports a limited lab comparison, not a production detection guarantee.

## 2. Objectives and how they were met

| # | Proposal objective | Status | Component |
|---|---|---|---|
| 1 | Collect security-relevant events via Linux Audit | Done | `collector.py`, `reader.py`, `config/audit/linuxguard.rules` |
| 2 | Normalize and correlate events into a structured format | Done | `parser.py`, `storage.py` (`related_events`) |
| 3 | Configurable rules for predefined suspicious behaviour | Done | `rules.py`, `config/rules.yaml` (10 rules) |
| 4 | Isolation Forest on engineered features | Done (provisional 59- and 237-window baselines) | `features.py`, `ml.py` |
| 5 | Store alerts + evidence, chronological timeline | Done | `storage.py`, `dashboard/app.py` |
| 6 | Incident reports, optional AI explanations | Done; reports + **local AI explanations** (Ollama/Gemma) with template fallback; cloud off | `reports.py`, `ai.py` |
| 7 | Compare rule-only vs rule+ML with metrics | Done | `eval/evaluate.py`, `eval/sweep.py`, `scenarios/run.py` |

## 3. Architecture

LinuxGuard follows the proposal's six-step workflow, implemented as small Python modules over a
local SQLite database. The target VM runs `auditd`; everything else runs on the host.

![Architecture](figures/architecture.png)

1. **Event collection** — `collector.py`/`reader.py` read `/var/log/audit/audit.log` over SSH
   incrementally, tracking a cursor (device, inode, offset, content fingerprint) and handling
   log rotation. Evidence is flushed before the cursor advances, so a crash is detected as a
   size mismatch rather than silently skipping records.
2. **Event processing** — `parser.py` groups raw records by host, timestamp and serial into one
   normalized event each, decoding hex fields, reassembling `EXECVE` arguments, resolving user
   identity from `auid`/`uid`, and preserving every `PATH` entry and the raw bytes as evidence.
3. **Detection** — `rules.py` evaluates ten configurable rules (single-event `match` and
   sliding-window `threshold`); `ml.py` scores fixed per-user windows with an Isolation Forest.
   Rule and ML findings stay distinguishable (`source='rule'` vs `source='ml'`; ML alerts say
   "unusual activity", never "intrusion").
4. **Evidence storage** — `storage.py` (`EvidenceStore`) keeps events, alerts, and the
   many-to-many evidence links in SQLite, with stable event identity `(host, ts, serial)` and
   fingerprinted alerts so replaying evidence produces no duplicates.
5. **Investigation** — `dashboard/app.py` (Streamlit) shows alert counts, a filterable alert
   list with status setting, a correlated timeline (events sharing pid/ppid/user/src_ip within
   ±N minutes, evidence highlighted) and raw audit lines; `reports.py` exports a Markdown
   incident report.
6. **Optional AI explanation** — `ai.py` explains an alert in plain English via a local Ollama
   model (Gemma), with a strict evidence-only prompt and a guaranteed template fallback; cloud
   mode is intentionally off. The dashboard shows which mode produced each explanation.

Detection is a pure function of stored events, so it is deterministic and replay-safe. Because a
batch parser cannot tell when the newest live event is complete, detection applies a **settle
horizon**: events newer than a configurable window are deferred until a later poll, and offline
captures are run with `--settled`.

## 4. Setup and reproducibility

**Host** (Arch Linux, this machine): Python 3.12 via `uv`; dependencies pinned in
`code/uv.lock` (`requirements.txt` is also exported for reference). From `code/`:

```bash
uv sync --locked --inexact
uv run --locked --inexact python -m linuxguard check-config
uv run --locked --inexact pytest        # 160 passed; one optional live Ollama check skipped
```

**Target VM**: Debian 13 (`linuxguard-target`, `192.168.122.164`) under KVM/QEMU, reached by a
dedicated SSH key (alias `lg`). `auditd` is configured from `config/audit/linuxguard.rules`
(installed as `/etc/audit/rules.d/70-linuxguard.rules`) with seven keys covering process
execution, mode changes, identity/sudoers/SSH/persistence file activity, and shadow reads.
Two libvirt snapshots exist: `clean-install` and `rules-loaded` (rules + SSH/log access). The
unprivileged collector user (`bonzo`) is in group `adm` to read the audit log without root.
Full connection and setup detail is in [AGENT_HANDOFF.md](AGENT_HANDOFF.md).

**Pipeline command patterns** (replace the uppercase paths with actual evidence paths):

```bash
# collect + normalize + store (rules only)
uv run --locked --inexact python -m linuxguard pipeline --file CAPTURE --output OUT --state ST \
  --database test.db --host linuxguard-target --passwd-file target-passwd --detect --settled

# train the anomaly detector on a normal-only baseline, then score rules + ML
uv run --locked --inexact python -m linuxguard train --database baseline.db --model data/model.joblib
uv run --locked --inexact python -m linuxguard pipeline --file CAPTURE ... --detect --model data/model.joblib --settled

# labelled scenarios on the VM (root), then evaluate A vs B and sweep the ML threshold
sudo python3 scenarios/run.py --repeats 10 --gap 10
python eval/evaluate.py --test-db test.db --labels labels.csv
python eval/sweep.py --baseline-db baseline.db --test-db test.db --labels labels.csv --model data/model.joblib

# investigation dashboard
uv run --locked --inexact streamlit run linuxguard/dashboard/app.py
```

Raw audit captures, the trained model, and databases are **Git-ignored** (they can contain
sensitive host detail); the figures and the tables in this report are the shareable record.
Original figures regenerate using `eval/make_figures.py` with explicit evaluation
and sweep JSON inputs. The extended results and their reproduction command are in section 5.6.

## 5. Evaluation and results

**Original experiment (2026-11-28).** `scenarios/run.py` ran 21 scenarios × 10 repetitions = **210 labelled runs**
(110 malicious, 100 benign) inside the VM, each action inert, reversible and loopback-only, with
labels written from the catalogue (never from detector output). `auditctl -s` reported
`enabled 1 / lost 0` before and after, so no records were dropped. The **training baseline** is
separate: ~1 hour of scripted benign activity (59 feature windows) — a deliberately modest,
*provisional* baseline.

Nine malicious scenarios target a specific rule (R01–R10); two (`ML-ENUM` broad filesystem
enumeration, `ML-BINBURST` many distinct binaries) are deliberately **not** rule-targeted, to
see whether ML adds value where rules are silent. An alert is attributed to the scenario run
whose start is nearest the alert timestamp. A malicious run with ≥1 attributed alert is a true
positive; a benign run with any alert is a false positive.

### 5.1 Original 210-run experiment: rules (A) vs rules + ML (B)

![A vs B metrics](figures/metrics_ab.png)

| Configuration | Precision | Recall | False-positive rate | TP | FP | FN | Latency (median / max) |
|---|---|---|---|---|---|---|---|
| **A — rules only** | **1.00** | 0.80 | **0.00** | 88 | 0 | 22 | 0.0 s / 0.5 s |
| **B — rules + ML** | 0.89 | 0.82 | 0.11 | 90 | 11 | 20 | 0.0 s / 3.3 s |

Rules flagged every rule-targeted scenario type with **zero false positives** across 100 benign runs,
and (by design) missed the two ML-only scenarios entirely — those 20 runs plus two near-miss
runs (shadow-read and authorized-keys at 9/10) are the 22 false negatives. Adding ML recovered
**only 2** of the 20 ML-target runs (ENUM 1/10, BINBURST 1/10) while adding **11 benign false
positives**, so precision fell 1.00→0.89 and the false-positive rate rose to 0.11. The latency values are differences between recorded event and scenario timestamps;
they do not measure the full collection, detection and dashboard delay.

### 5.2 Original experiment: per-scenario detection

![Per-scenario detection](figures/per_scenario.png)

| Scenario | Label | A caught | B caught | Fired |
|---|---|---|---|---|
| MAL-SUDOERS (R03) | malicious | 10/10 | 10/10 | R03 (+ml) |
| MAL-IDENTITY (R02) | malicious | 10/10 | 10/10 | R02 (+ml) |
| MAL-SUID (R10) | malicious | 10/10 | 10/10 | R10 |
| MAL-TMPEXEC (R07) | malicious | 10/10 | 10/10 | R07 (+ml) |
| MAL-SVCSHELL / MAL-REVSHELL (R06) | malicious | 10/10 | 10/10 | R06 (+ml) |
| MAL-CRON (R08) | malicious | 10/10 | 10/10 | R08 (+ml) |
| MAL-SHADOW (R01) | malicious | 9/10 | 9/10 | R01 |
| MAL-AUTHKEYS (R09) | malicious | 9/10 | 9/10 | R09 |
| ML-ENUM / ML-BINBURST | malicious | 0/10 | 1/10 | ml only |
| 10 benign scenarios | benign | 0/10 | 0–4/10 | ml false positives |

### 5.3 Original experiment: ML threshold sweep

![Threshold sweep](figures/threshold_sweep.png)

| Threshold (baseline percentile) | ML alerts | Precision | Recall | FPR |
|---|---|---|---|---|
| 0.5 % | 20 | 0.89 | 0.82 | 0.11 |
| 1.0 % | 21 | 0.89 | 0.82 | 0.11 |
| 2.0 % | 23 | 0.88 | 0.82 | 0.12 |
| 5.0 % | 45 | 0.87 | 0.82 | 0.13 |
| 10.0 % | 58 | 0.83 | 0.82 | 0.19 |

Recall is **flat at 0.82 at every threshold** — loosening the cutoff never catches more attacks,
it only adds benign false positives. There is no operating point at which ML improves on rules
for this baseline.

### 5.4 Original experiment: resource consumption

On the host, scoring the 35-minute test capture (3,029 events) took **~1.7 s** end to end
(parse 0.25 s, store 0.10 s, rules 1.11 s, ML 0.27 s) at a peak of **~256 MiB** RSS — almost all
of it the scikit-learn/NumPy import, not the detection itself. Training on the 59-window
baseline took **0.12 s**. On the VM, `auditd` used **~2.3 MiB** RSS at ~0 % CPU idle. Database
sizes: `test.db` 13 MiB (full normalized events + raw evidence), `baseline.db` 3.3 MiB, model
0.6 MiB. The heavy components (ML, dashboard) run on the host; the VM footprint is negligible —
consistent with the proposal's lightweight, CPU-only design.

### 5.5 AI explanation quality (local Gemma)

On real alerts, the local model produced clear, grounded explanations: for the shadow-read rule
alert it noted that `cat` opened `/etc/shadow`, "typically only accessed by privileged
processes"; for an ML window it summarised the tar/gzip/shell executions and the sshd shadow read
as unusual activity. No invented files, users or IPs were observed, and it suggested no commands.
First call ~37 s (model load), ~5 s thereafter. The template fallback was confirmed for both an
unreachable endpoint and an empty model response — detection and reporting are unchanged whether
AI is on or off.

### 5.6 Extended experiment — completed 2026-12-08

We repeated the experiment on the same PC and Debian lab VM. A two-hour normal
workload was followed by **21 scenarios × 20 repetitions = 420 labelled runs**:
**220 malicious and 200 benign**, with scenario-order seed 7 and 10-second gaps.
VM actions ran from **23:08 on December 7 to 02:19 on December 8 (PKT)**;
collection and host-side scoring finished at approximately **02:22 PKT**.

The workload completed 683 commands successfully. Its selected training interval
contains **12,183 events / 55,093 audit records**, producing **237 per-user feature
windows**, compared with 59 in the original model. The last partial baseline minute
was reserved entirely for testing; training and test windows do not overlap. The
workload lasted two hours, with about 119 minutes 22 seconds retained for training.
The fresh test capture contains **9,657 events / 44,222 audit records**. Auditing
reported **enabled 1 / lost 0** before the workload, between phases and after the
scenarios. All three SQLite databases passed integrity and foreign-key checks.
There were zero rule findings in the selected normal interval; this screening does
not establish that the workload represents normal production use.

We evaluated three fixed configurations on the **same fresh test capture**. A uses
unchanged rules. B adds the unchanged original model. C adds a separately trained,
provisional model using the longer baseline. Both models use 200 Isolation Forest
trees, random state 42, and a threshold derived from the first percentile of their
own training scores. No threshold was selected using the new test results. The
original model file was preserved.

![Extended three-configuration comparison](figures/extended_metrics.png)

| Configuration | Precision | Recall | False-positive rate | TP | FP | FN |
|---|---:|---:|---:|---:|---:|---:|
| A — rules only | 100.0% | 81.8% | 0.0% | 180 | 0 | 40 |
| B — rules + original ML (59 training windows) | 89.5% | 85.5% | 11.0% | 188 | 22 | 32 |
| C — rules + retrained ML (237 training windows) | 95.7% | 81.8% | 4.0% | 180 | 8 | 40 |

These counts are **scenario runs flagged**, not individual alert counts. There
were 220 raw rule alerts, 83 original-model ML alert windows, and 14 retrained-model
ML alert windows. A run with several alerts is still counted only once.

**Interpretation.** Relative to B, retraining reduced benign runs flagged from
**22 to 8 (63.6% fewer)** and increased precision from **89.5% to 95.7%**. It also
reduced malicious runs detected from **188 to 180**, lowering recall by **3.6
percentage points**. This is a trade-off: the retrained model became more
conservative on the fresh test set, rather than better at discovering attacks.

Relative to A, C found **no additional malicious runs** and introduced eight false
positives. Rules alone therefore achieved the same recall with better precision
and false-positive rate in this experiment. B offers an alternative trade-off:
eight additional malicious runs at the cost of 22 benign runs flagged. Which
trade-off is acceptable depends on the cost of missed activity and analyst workload;
the experiment does not establish a universally best deployment configuration.

The rules flagged all **180 rule-targeted malicious runs** (nine types, 20 repeats
each), with no benign-run flags. The two misses seen in the original shadow-read
and authorized-keys trials were not reproduced; the rules were not changed.
Rules missed all 40 runs of the two ML-targeted types. Under the current attribution
method, B flagged **ML-ENUM 5/20** and **ML-BINBURST 3/20**; C flagged **0/20** of both.

![Extended per-scenario alert coverage](figures/extended_per_scenario.png)

| Scenario | Label | A: rules | B: original ML + rules | C: retrained ML + rules |
|---|---|---:|---:|---:|
| MAL-AUTHKEYS | malicious | 20/20 | 20/20 | 20/20 |
| MAL-CRON | malicious | 20/20 | 20/20 | 20/20 |
| MAL-IDENTITY | malicious | 20/20 | 20/20 | 20/20 |
| MAL-REVSHELL | malicious | 20/20 | 20/20 | 20/20 |
| MAL-SHADOW | malicious | 20/20 | 20/20 | 20/20 |
| MAL-SUDOERS | malicious | 20/20 | 20/20 | 20/20 |
| MAL-SUID | malicious | 20/20 | 20/20 | 20/20 |
| MAL-SVCSHELL | malicious | 20/20 | 20/20 | 20/20 |
| MAL-TMPEXEC | malicious | 20/20 | 20/20 | 20/20 |
| ML-BINBURST | malicious | 0/20 | 3/20 | 0/20 |
| ML-ENUM | malicious | 0/20 | 5/20 | 0/20 |
| BEN-CHMOD | benign | 0/20 | 1/20 | 1/20 |
| BEN-CP | benign | 0/20 | 3/20 | 0/20 |
| BEN-EXEC | benign | 0/20 | 2/20 | 1/20 |
| BEN-FIND | benign | 0/20 | 4/20 | 1/20 |
| BEN-KNOWNHOSTS | benign | 0/20 | 3/20 | 1/20 |
| BEN-PASSWDREAD | benign | 0/20 | 1/20 | 0/20 |
| BEN-SUDOERSLIST | benign | 0/20 | 2/20 | 0/20 |
| BEN-SYSTEMDLIST | benign | 0/20 | 2/20 | 1/20 |
| BEN-TAR | benign | 0/20 | 2/20 | 1/20 |
| BEN-USERSHELL | benign | 0/20 | 2/20 | 2/20 |

**Limits on interpreting this comparison.** Scenario runs are only 10 seconds
apart, whereas ML windows are 60 seconds. **82 of 83 original-model ML windows and
all 14 retrained-model ML windows contain more than one scenario start.** Nearest-start
attribution assigns each alert to one run; a window can also contain activity from
other benign or malicious runs. Consequently, these are results under that
attribution heuristic, not proof of causal detection of an individual action or
clean window-level false-positive rates. Scenario-run rates and alert-window rates
must not be interchanged.

The longer baseline uses the same limited scripted task catalogue, and the new
capture includes regular SSH collector polling. Duration, collection overhead and
baseline distribution changed together, so the difference cannot be attributed to
training duration alone. All repetitions use the same VM and scripted scenario
types; they are not independent hosts or real adversaries. We retain the original
210-run results in sections 5.1–5.5 rather than pooling different experiments into
one headline score. Further evaluation should use more varied legitimate activity,
separate held-out runs, and scenario spacing or evidence-based attribution aligned
with the ML window size. No new resource benchmark or threshold sweep was performed
for this extended run; sections 5.3–5.4 describe the original experiment only.

**Reproduce the completed results**, from `code/` with the local evidence available:

```bash
experiment_dir=data/experiments/extended-pc-20261207T180838-f3thu4cx
uv run --locked --inexact python eval/evaluate.py --test-db "$experiment_dir/original-model/test.db" --labels "$experiment_dir/labels.csv"
uv run --locked --inexact python eval/evaluate.py --test-db "$experiment_dir/candidate-model/test.db" --labels "$experiment_dir/labels.csv"
uv run --locked --inexact python eval/make_extended_figures.py "$experiment_dir"
```

The evidence interval boundaries and SHA-256 hashes are in the local
`intervals.json`; audit status and scenario provenance are in `remote-status.json`
and `scenario-run.json`. Candidate weights remain at `candidate-model.joblib` in
that experiment directory, not at the original model path.

## 6. Limitations

- **Single host, small and scripted scenario set.** 21 scenario types; actions are authorized,
  predefined and inert, not real adversaries or malware.
- **Provisional ML baselines.** The original and retrained models use 59 and 237 windows
  from approximately one and two hours of scripted activity. More minutes did not create
  representative human use; the new capture also contains frequent SSH polling. The models
  are not validated for production use.
- **Scenario attribution.** Ten-second scenario spacing is shorter than the 60-second ML
  window. Most flagged ML windows span multiple runs. Nearest-start attribution provides
  a reproducible lab score but can assign mixed evidence to a benign or malicious run;
  it does not establish which action caused the anomaly. Timestamp latency also omits the
  collector and dashboard delay.
- **Audit-rule coverage and known rule gaps.** Detection only sees what the seven audit keys
  capture. Documented rule gaps: an interpreted script run as `sh /tmp/x.sh` is not an `execve`
  target (so R07 relies on direct execution); `openat` paths relative to a directory fd are not
  resolved; only the enriched syscall name or a small x86-64 number table is decoded (32-bit
  calls may be missed); `/etc/ssh/sshd_config.d` is not watched. R06's "shell from /tmp" is
  covered by R07, and R10 fires on any successful SUID set (a "new file" cannot be proven from a
  single event).
- **Anomaly ≠ intrusion.** ML alerts indicate unusual activity only; they are advisory and kept
  distinct from rule alerts.
- **AI explanations are local only.** The local mode (Ollama/Gemma) is implemented with a strict
  evidence-only prompt and a guaranteed template fallback; cloud AI is intentionally off (it would
  require consent, redaction and disclosure per the proposal). The explanation is advisory text and
  never influences detection. Quality is bounded by the local model; the fallback always works.
- **Operational lesson.** An early version of the scenario runner shelled out to `ssh-keygen`,
  which hung and timed out; its cleanup then deleted the real `authorized_keys`, briefly breaking
  key-based SSH. This was fixed (generate the key line in-process, and never let a cleanup touch
  a file the scenario did not modify) and a regression test added — a concrete reminder that
  teardown code is as safety-critical as the action it reverses.

## 7. Conclusion and future work

LinuxGuard delivers collection, configurable detection, evidence investigation and
reporting, together with a reproducible comparison of rules and ML. Across an
initial 210-run study and a fresh 420-run study, rules retained zero benign-run
flags under the chosen attribution method. In the larger study they flagged all
180 rule-targeted malicious runs, while missing the 40 runs outside their scope.

Retraining on a longer scripted baseline reduced benign-run flags from 22 to 8,
but also removed the original model's eight additional malicious-run detections.
The retrained configuration matched rules-only recall and added false positives.
The evidence therefore supports **fewer false alarms after retraining, without an
overall detection improvement over rules alone** on this lab cohort. These results
remain conditional on mixed ML windows and the nearest-start attribution method.

Future work should prioritise representative normal activity, independent held-out
experiments and labels aligned to the ML window or its direct evidence. Broader
audit coverage and realistic workload variation matter more than adding repetitions
of the same actions. Local explanations remain advisory and optional; detection
and reporting operate without a language model.

## References

1. Linux Audit Project — *Linux Audit Userspace Documentation.* https://github.com/linux-audit/audit-userspace
2. Scikit-learn Developers — *IsolationForest Documentation.* https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html
3. NIST — *Guide to Computer Security Log Management,* SP 800-92. https://csrc.nist.gov/pubs/sp/800/92/final
4. NIST — *Guide to Integrating Forensic Techniques into Incident Response,* SP 800-86. https://csrc.nist.gov/pubs/sp/800/86/final
