#!/usr/bin/env python3
"""Collect a running VM experiment, then evaluate original and candidate models locally."""

import argparse
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import time

from linuxguard import ml
from linuxguard.collector import collect
from linuxguard.config import load_config
from linuxguard.parser import load_user_names, parse_lines
from linuxguard.pipeline import run_pipeline
from linuxguard.storage import EvidenceStore, utc_timestamp

ROOT = Path(__file__).resolve().parents[1]


def read_remote(path):
    result = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=5",
         "lg", "cat " + shlex.quote(str(path))], check=True, capture_output=True, timeout=30)
    return result.stdout


def save_json(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


def write_interval(events, path, start, end):
    start, end = utc_timestamp(start), utc_timestamp(end)
    if end <= start:
        raise ValueError("Empty or reversed evidence interval")
    selected = [e for e in events if start <= utc_timestamp(e["ts"]) < end]
    if not selected:
        raise ValueError("No audit events in the requested interval")
    raw = "".join(e["raw"] for e in selected).encode("utf-8", errors="surrogateescape")
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(raw)
    return {"start_ts": start, "end_ts": end, "events": len(selected),
            "records": sum(e["raw"].count("\n") for e in selected), "sha256": hashlib.sha256(raw).hexdigest()}


def finish(directory, remote_state, config, original):
    passwd = directory / "target-passwd"
    passwd.write_bytes(read_remote("/etc/passwd"))
    manifest_bytes = read_remote(remote_state["baseline_manifest"])
    (directory / "baseline-manifest.json").write_bytes(manifest_bytes)
    manifest = json.loads(manifest_bytes)
    scenario = Path(remote_state["scenario_run"]["work"])
    labels_bytes = read_remote(scenario / "labels.csv")
    (directory / "labels.csv").write_bytes(labels_bytes)
    (directory / "scenario-run.json").write_bytes(read_remote(scenario / "run.json"))
    labels = list(csv.DictReader(io.StringIO(labels_bytes.decode())))
    if len(labels) != 420:
        raise ValueError("Expected all 420 labelled scenario runs")
    stamp = lambda value: datetime.fromisoformat(value.replace("Z", "+00:00"))
    # Reserve the entire first scenario minute for testing, avoiding a shared training window.
    boundary = min(stamp(r["start_ts"]) for r in labels).replace(second=0, microsecond=0)
    train_end = min(boundary, stamp(manifest["end_ts"]))
    test_end = max(stamp(r["end_ts"]) for r in labels) + timedelta(seconds=120)
    with (directory / "full.audit").open(encoding="utf-8", errors="surrogateescape") as stream:
        parsed = parse_lines(stream, host="linuxguard-target", users=load_user_names(passwd))
    if parsed.malformed_lines:
        raise ValueError("Malformed audit evidence; raw capture preserved")
    baseline = write_interval(parsed.events, directory / "baseline.audit", manifest["start_ts"], train_end.isoformat())
    test = write_interval(parsed.events, directory / "scenario.audit", boundary.isoformat(), test_end.isoformat())
    assert baseline["end_ts"] <= test["start_ts"]
    save_json(directory / "intervals.json", {"baseline": baseline, "test": test,
              "selection": "Half-open event intervals; the boundary minute belongs only to testing.",
              "full_capture_sha256": hashlib.sha256((directory / "full.audit").read_bytes()).hexdigest()})

    def pipeline(source, folder, *, model=None, detect=False):
        folder.mkdir(exist_ok=True)
        return run_pipeline(file=source, output=folder / "replay.audit", state=folder / "replay-state.json",
                            database=folder / "test.db", host="linuxguard-target", passwd_file=passwd,
                            rules=config["detection"]["rules"] if detect else None, model=model, settled=detect)

    baseline_dir = directory / "baseline"
    pipeline(directory / "baseline.audit", baseline_dir, detect=True)
    module_spec = importlib.util.spec_from_file_location("evaluate", ROOT / "eval" / "evaluate.py")
    evaluator = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(evaluator)

    def evaluate(folder, bundle):
        pipeline(directory / "scenario.audit", folder, model=bundle, detect=True)
        (folder / "labels.csv").write_bytes(labels_bytes)
        with EvidenceStore(folder / "test.db") as store:
            a, b, per = evaluator.compare(labels, store.list_alerts())
        result = {"A": a, "B": b, "per_scenario": per}
        save_json(folder / "evaluation.json", result)
        return result

    original_results = evaluate(directory / "original-model", original)
    with EvidenceStore(baseline_dir / "test.db") as store:
        baseline_alerts = store.list_alerts()
        summary = {"status": "completed", "runs": len(labels), "baseline": baseline,
                   "rules": original_results["A"], "original_model": original_results["B"],
                   "baseline_rule_alerts": len(baseline_alerts),
                   "limitations": remote_state["limitations"],
                   "audit_loss_checks": "VM launcher required enabled 1 and lost 0 before, between, and after phases.",
                   "method": "Existing nearest-start attribution and fixed 1st-percentile baseline threshold; no test-based threshold tuning."}
        if baseline_alerts:
            summary["status"] = "needs_baseline_review"
            summary["candidate_skipped"] = "Rule findings in normal-workload evidence require review before training."
        else:
            bundle = ml.train(store, window_seconds=config["detection"]["window_seconds"],
                              n_estimators=config["ml"]["n_estimators"], random_state=config["ml"]["random_state"],
                              threshold_percentile=config["ml"]["threshold_percentile"], provisional=True)
            ml.save(bundle, directory / "candidate-model.joblib")
            summary["baseline_windows"] = bundle["n_windows"]
            summary["candidate_model"] = evaluate(directory / "candidate-model", bundle)["B"]
    save_json(directory / "summary.json", summary)
    return summary


def main(remote_directory, output):
    os.umask(0o077)
    directory = Path(output).resolve()
    directory.mkdir(parents=True, exist_ok=False)
    config = load_config(ROOT / "config" / "linuxguard.yaml")
    original = ml.load(config["ml"]["model_path"])
    status_path = directory / "host-status.json"
    status = {"status": "running", "phase": "collecting", "remote_directory": remote_directory,
              "original_model_sha256": hashlib.sha256(Path(config["ml"]["model_path"]).read_bytes()).hexdigest(),
              "rules_sha256": hashlib.sha256(Path(config["detection"]["rules_path"]).read_bytes()).hexdigest(),
              "ml_settings": {k: v for k, v in config["ml"].items() if k != "model_path"}}
    save_json(status_path, status)
    deadline = time.monotonic() + 5 * 3600
    try:
        while time.monotonic() < deadline:
            remote = json.loads(read_remote(Path(remote_directory) / "status.json"))
            save_json(directory / "remote-status.json", remote)
            collect(output=directory / "full.audit", state=directory / "collector-state.json", ssh_host="lg")
            status["phase"] = remote["phase"]
            save_json(status_path, status)
            if remote["status"] == "failed":
                raise RuntimeError("VM experiment failed: " + remote.get("error", "inspect VM logs"))
            if remote["status"] == "completed":
                break
            time.sleep(45)
        else:
            raise TimeoutError("Experiment did not complete within five hours; evidence preserved")
        # Keep collecting while the final minute and its trailing records settle.
        for _ in range(4):
            time.sleep(35)
            collect(output=directory / "full.audit", state=directory / "collector-state.json", ssh_host="lg")
        status["phase"] = "evaluating"
        save_json(status_path, status)
        summary = finish(directory, remote, config, original)
        status["phase"] = "complete"
        status["status"] = summary["status"]
    except BaseException as exc:
        status["status"] = "failed"
        status["error"] = str(exc)
        raise
    finally:
        save_json(status_path, status)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("remote_directory")
    parser.add_argument("output")
    args = parser.parse_args()
    main(args.remote_directory, args.output)
