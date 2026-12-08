"""Check interval isolation and safe SSH file arguments without a live experiment."""

import importlib.util
import csv
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import subprocess

import pytest

from linuxguard.config import load_config
from linuxguard.parser import parse_lines
from linuxguard.storage import EvidenceStore

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "finish-extended-experiment.py"
SPEC = importlib.util.spec_from_file_location("finish_extended", SCRIPT)
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


def test_training_and_test_boundary_events_do_not_overlap(tmp_path):
    events = [{"ts": f"2026-12-07T18:{minute}:00Z", "raw": f"event-{minute}\n"} for minute in ("00", "01", "02")]
    train = tmp_path / "baseline.audit"
    test = tmp_path / "scenario.audit"
    a = runner.write_interval(events, train, "2026-12-07T18:00:00Z", "2026-12-07T18:01:00Z")
    b = runner.write_interval(events, test, "2026-12-07T18:01:00Z", "2026-12-07T18:03:00Z")
    assert train.read_text() == "event-00\n" and test.read_text() == "event-01\nevent-02\n"
    assert a["events"] == 1 and b["events"] == 2 and a["end_ts"] == b["start_ts"]
    assert train.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        runner.write_interval(events, train, "2026-12-07T18:00:00Z", "2026-12-07T18:01:00Z")


def test_empty_interval_does_not_create_output(tmp_path):
    path = tmp_path / "empty.audit"
    with pytest.raises(ValueError, match="No audit events"):
        runner.write_interval([], path, "2026-12-07T18:00:00Z", "2026-12-07T18:01:00Z")
    assert not path.exists()


def test_remote_path_is_quoted_and_ssh_errors_propagate(monkeypatch):
    calls = []
    def run(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout=b"evidence")
    monkeypatch.setattr(runner.subprocess, "run", run)
    assert runner.read_remote("/lab/log; touch /tmp/no") == b"evidence"
    assert calls[0][-1] == "cat '/lab/log; touch /tmp/no'"
    assert "StrictHostKeyChecking=yes" in calls[0]
    def fail(*a, **k):
        raise subprocess.CalledProcessError(255, a[0])
    monkeypatch.setattr(runner.subprocess, "run", fail)
    with pytest.raises(subprocess.CalledProcessError):
        runner.read_remote("/lab/log")


@pytest.mark.parametrize("baseline_finding", [False, True])
def test_finalize_preserves_separation_and_only_trains_reviewed_baseline(tmp_path, monkeypatch, baseline_finding):
    config = load_config(SCRIPT.parents[1] / "config" / "linuxguard.yaml")
    start = datetime(2026, 12, 7, 18, 0, tzinfo=timezone.utc)
    stamp = lambda value: value.isoformat().replace("+00:00", "Z")
    def event(at, serial, suspicious=False):
        raw = (f'type=SYSCALL msg=audit({at.timestamp():.3f}:{serial}): arch=c000003e syscall=59 '
               f'uid=1000 auid=1000 pid={serial} ppid=1 success=yes exe="/usr/bin/ls" key="lg_exec"\n')
        if suspicious:
            raw += f'type=PATH msg=audit({at.timestamp():.3f}:{serial}): item=0 name="/dev/shm/synthetic-probe" nametype=NORMAL\n'
        return raw
    normal = [event(start + timedelta(minutes=i), i + 1, baseline_finding and i == 1) for i in range(30)]
    labels, trials = [], []
    for i in range(420):
        at = start + timedelta(minutes=31, seconds=i * 10)
        malicious = i % 21 < 11
        labels.append({"scenario_id": f"{'MAL' if malicious else 'BEN'}-{i % 21}",
                       "repetition": str(i // 21 + 1), "label": "malicious" if malicious else "benign",
                       "start_ts": stamp(at), "end_ts": stamp(at)})
        trials.append(event(at, 1000 + i, malicious))
    output = tmp_path / "experiment"
    output.mkdir()
    (output / "full.audit").write_text("".join(normal + trials))
    csv_stream = io.StringIO()
    writer = csv.DictWriter(csv_stream, fieldnames=list(labels[0]))
    writer.writeheader()
    writer.writerows(labels)
    manifest = {"start_ts": stamp(start), "end_ts": stamp(start + timedelta(minutes=30, seconds=30)), "status": "completed"}
    remote_files = {"/etc/passwd": b"bonzo:x:1000:1000::/home/bonzo:/bin/sh\n",
                    "/lab/manifest.json": json.dumps(manifest).encode(),
                    "/lab/scenarios/labels.csv": csv_stream.getvalue().encode(),
                    "/lab/scenarios/run.json": b"{}"}
    monkeypatch.setattr(runner, "read_remote", lambda path: remote_files[str(path)])
    with EvidenceStore(tmp_path / "original-baseline.db") as store:
        store.insert_events(parse_lines("".join(normal).splitlines(keepends=True), host="linuxguard-target").events)
        original = runner.ml.train(store, window_seconds=60, n_estimators=10,
                                   random_state=42, threshold_percentile=1, provisional=True)
    remote_state = {"baseline_manifest": "/lab/manifest.json", "scenario_run": {"work": "/lab/scenarios"},
                    "limitations": ["Synthetic test evidence only"]}
    result = runner.finish(output, remote_state, config, original)
    assert result["runs"] == 420
    assert result["rules"]["tp"] == 220 and result["rules"]["fp"] == 0
    assert result["rules"]["n_benign"] == 200
    intervals = json.loads((output / "intervals.json").read_text())
    assert intervals["baseline"]["end_ts"] <= intervals["test"]["start_ts"]
    if baseline_finding:
        assert result["status"] == "needs_baseline_review"
        assert not (output / "candidate-model.joblib").exists()
    else:
        assert result["status"] == "completed" and result["baseline_windows"] >= 30
        assert (output / "candidate-model" / "labels.csv").read_bytes() == remote_files["/lab/scenarios/labels.csv"]
        assert "candidate_model" in result
