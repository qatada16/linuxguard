# Evaluation (Phase 10)

`evaluate.py` compares **A = rules only** against **B = rules + ML** on one labelled
scenario capture (the test set produced by `scenarios/run.py`). It matches each alert to
the nearest scenario start (audit timestamps land a few milliseconds before the runner's
recorded `start_ts`, and scenarios are seconds apart, so exact-window matching misassigns),
then reports precision, recall, false-positive rate and detection latency per configuration,
plus a per-scenario table of which rules/sources fired.

```bash
# the test database holds rule and ML alerts (pipeline --detect --model); A filters source='rule', B is all
python3 eval/evaluate.py --test-db data/experiments/test.db --labels data/scenarios/<run_id>/labels.csv
python3 eval/evaluate.py --test-db ... --labels ... --json   # machine-readable metrics
```

Labels come from the scenario runner, never from detector output. Keep the baseline
(training) and the scenario (test) captures in separate databases. Resource sampling,
the original threshold sweep, and both experiments are documented in `../../docs/REPORT.md`.
Store generated results under `results/` or `data/experiments/` (Git-ignored).

## Results (2026-11-28, run 20261128T072137-d905c5, provisional model)

Per scenario run (210 runs: 110 malicious, 100 benign):

| Config | Precision | Recall | FPR | TP | FP | FN |
|---|---|---|---|---|---|---|
| A rules | 1.00 | 0.80 | 0.00 | 88 | 0 | 22 |
| B rules+ML | 0.89 | 0.82 | 0.11 | 90 | 11 | 20 |

Rules caught every rule-targeted scenario with zero false positives and missed the two
ML-only scenarios. ML recovered only 2 of those runs while adding 11 benign false positives.
On this provisional, scripted baseline **ML did not clearly help**; collect a richer
normal-only baseline (Phase 7.2) before final conclusions. See the handoff section 12.

## Extended results (completed 2026-12-08)

Fresh test cohort: **420 labelled runs**, 220 malicious and 200 benign. A separate
two-hour scripted normal workload produced 237 training windows; the original model
has 59. Rules, original weights and threshold percentile were held fixed for the
comparison; candidate weights remain a separate provisional artifact.

| Configuration | Precision | Recall | FPR | TP | FP | FN |
|---|---:|---:|---:|---:|---:|---:|
| Rules only | 100.0% | 81.8% | 0.0% | 180 | 0 | 40 |
| Rules + original ML | 89.5% | 85.5% | 11.0% | 188 | 22 | 32 |
| Rules + retrained ML | 95.7% | 81.8% | 4.0% | 180 | 8 | 40 |

Retraining reduced benign-run flags by 63.6% (22 to 8), while losing all eight
additional malicious-run detections from the original model. It did not improve
on rules alone for this cohort. The longer run uses the same scripted workloads
and additional collector polling, so this is not an isolated causal test of duration.

**Attribution limit:** 10-second scenario gaps are shorter than 60-second ML windows.
82/83 original-model windows and 14/14 candidate windows span multiple scenario starts.
Nearest-start run-level metrics do not establish which action caused an anomaly.
Do not treat these as independently labelled window-level detection results.

From `code/`, reproduce metrics and the three-configuration plots:

```bash
experiment_dir=data/experiments/extended-pc-20261207T180838-f3thu4cx
uv run --locked --inexact python eval/evaluate.py --test-db "$experiment_dir/original-model/test.db" --labels "$experiment_dir/labels.csv"
uv run --locked --inexact python eval/evaluate.py --test-db "$experiment_dir/candidate-model/test.db" --labels "$experiment_dir/labels.csv"
uv run --locked --inexact python eval/make_extended_figures.py "$experiment_dir"
```
