"""Exercise experiment sequencing and failure handling with no VM/root actions."""

import importlib.util
import json
from pathlib import Path
import subprocess

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "extended-experiment.py"
SPEC = importlib.util.spec_from_file_location("extended_experiment", SCRIPT)
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


@pytest.fixture
def lab(tmp_path, monkeypatch):
    setup = tmp_path / "setup"
    setup.mkdir()
    for name in ("benign-workload.py", "scenario-run.py"):
        (setup / name).touch()
    monkeypatch.setattr(runner.os, "geteuid", lambda: 0)
    monkeypatch.setattr(runner.socket, "gethostname", lambda: "linuxguard-target")
    monkeypatch.setattr(runner, "audit_status", lambda: "enabled 1\nlost 0\n")
    calls = []
    def run(argv, **kwargs):
        calls.append(argv)
        if argv[0] == "/usr/sbin/runuser":
            manifest = tmp_path / "manifest.json"
            manifest.write_text(json.dumps({"status": "completed"}))
            kwargs["stdout"].write(json.dumps({"manifest": str(manifest)}) + "\n")
        else:
            kwargs["stdout"].write(json.dumps({"rows": 420, "work": "/lab/test-run"}))
        return subprocess.CompletedProcess(argv, 0)
    monkeypatch.setattr(runner.subprocess, "run", run)
    return setup, tmp_path / "experiments", calls


def test_sequence_runs_normal_work_as_bonzo_before_scenarios(lab):
    setup, parent, calls = lab
    state = runner.run_experiment(setup, parent)
    assert calls[0][:4] == ["/usr/sbin/runuser", "-u", "bonzo", "--"]
    assert calls[0][-2:] == ["--duration", "7200"]
    assert calls[1][-6:] == ["--repeats", "20", "--gap", "10", "--seed", "7"]
    assert state["status"] == "completed" and state["scenario_run"]["rows"] == 420
    saved, = parent.glob("*/status.json")
    assert json.loads(saved.read_text()) == state


def test_wrong_host_is_rejected_before_any_work(lab, monkeypatch):
    setup, parent, calls = lab
    monkeypatch.setattr(runner.socket, "gethostname", lambda: "laptop")
    with pytest.raises(RuntimeError, match="only"):
        runner.run_experiment(setup, parent)
    assert calls == [] and not parent.exists()


def test_failed_baseline_prevents_scenarios_and_preserves_status(lab, monkeypatch):
    setup, parent, calls = lab
    def fail(argv, **kwargs):
        calls.append(argv)
        raise subprocess.CalledProcessError(1, argv)
    monkeypatch.setattr(runner.subprocess, "run", fail)
    with pytest.raises(subprocess.CalledProcessError):
        runner.run_experiment(setup, parent)
    assert len(calls) == 1
    status, = parent.glob("*/status.json")
    state = json.loads(status.read_text())
    assert state["status"] == "failed" and state["phase"] == "baseline"


def test_audit_loss_stops_before_scenarios(lab, monkeypatch):
    setup, parent, calls = lab
    checks = iter(["enabled 1\nlost 0\n", RuntimeError("lost 1")])
    def audit():
        result = next(checks)
        if isinstance(result, Exception):
            raise result
        return result
    monkeypatch.setattr(runner, "audit_status", audit)
    with pytest.raises(RuntimeError, match="lost 1"):
        runner.run_experiment(setup, parent)
    assert len(calls) == 1
