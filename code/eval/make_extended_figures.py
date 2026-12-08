#!/usr/bin/env python3
"""Plot the three fixed configurations from a completed extended experiment."""

import argparse
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import PercentFormatter

from make_figures import _save


def make_figures(experiment, out):
    experiment, out = Path(experiment), Path(out)
    summary = json.loads((experiment / "summary.json").read_text())
    original = json.loads((experiment / "original-model" / "evaluation.json").read_text())
    candidate = json.loads((experiment / "candidate-model" / "evaluation.json").read_text())
    assert original["A"] == candidate["A"] == summary["rules"], "Rule results must use the same test cohort"
    assert sum(r["runs"] for r in original["per_scenario"]) == summary["runs"]
    labels = ["Rules only", "Rules + original ML", "Rules + retrained ML"]
    colors = ["#1d4ed8", "#b45309", "#15803d"]
    configurations = [summary["rules"], summary["original_model"], summary["candidate_model"]]
    metrics = ["precision", "recall", "false_positive_rate"]
    fig, ax = plt.subplots(figsize=(9, 4.8))
    for i, (name, color, result) in enumerate(zip(labels, colors, configurations)):
        positions = [x + (i - 1) * 0.25 for x in range(3)]
        values = [result[key] for key in metrics]
        ax.bar(positions, values, width=0.24, label=name, color=color)
        for x, value in zip(positions, values):
            ax.text(x, value + 0.014, f"{value:.1%}", ha="center", fontsize=9)
    ax.set_xticks(range(3), ["Precision", "Recall", "False-positive rate"])
    ax.yaxis.set_major_formatter(PercentFormatter(1))
    ax.set_ylim(0, 1.13)
    ax.set_title(f"Extended evaluation: {summary['runs']} labelled scenario runs")
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, -0.32), frameon=False, fontsize=9)
    fig.tight_layout()
    _save(fig, out, "extended_metrics")

    old_per = {r["scenario_id"]: r for r in original["per_scenario"]}
    new_per = {r["scenario_id"]: r for r in candidate["per_scenario"]}
    names = sorted(old_per, key=lambda sid: (old_per[sid]["label"] != "malicious", sid))
    fig, ax = plt.subplots(figsize=(9, 10))
    for i, (name, color, field, rows) in enumerate(zip(
        labels, colors, ["A_caught", "B_caught", "B_caught"], [old_per, old_per, new_per]
    )):
        ax.barh([y + (i - 1) * 0.25 for y in range(len(names))],
                [rows[sid][field] / rows[sid]["runs"] for sid in names],
                height=0.24, label=name, color=color)
    ax.set_yticks(range(len(names)), names, fontsize=9)
    ax.invert_yaxis()
    ax.set_xlim(0, 1.05)
    ax.xaxis.set_major_formatter(PercentFormatter(1))
    ax.set_xlabel("Scenario runs flagged (benign flags are false positives)")
    ax.set_title("Extended evaluation: per-scenario alert coverage")
    ax.legend(loc="lower right", fontsize=8)
    fig.tight_layout()
    _save(fig, out, "extended_per_scenario")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("experiment", type=Path)
    parser.add_argument("--out", type=Path, default=Path("../docs/figures"))
    args = parser.parse_args()
    make_figures(args.experiment, args.out)
