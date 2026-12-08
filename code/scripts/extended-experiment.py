#!/usr/bin/env python3
"""Run a separate two-hour normal workload followed by 420 labelled VM trials.

Start as a transient system service on the designated lab VM. The normal workload
runs as bonzo; only the existing reversible scenario catalogue runs as root.
"""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile

BASELINE_SECONDS = 7200
REPEATS = 20
GAP_SECONDS = 10
SEED = 7


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def audit_status():
    result = subprocess.run(["/usr/sbin/auditctl", "-s"], check=True, capture_output=True,
                            text=True, timeout=15, stdin=subprocess.DEVNULL)
    fields = dict(line.split(None, 1) for line in result.stdout.splitlines() if " " in line)
    if fields.get("enabled") != "1" or fields.get("lost") != "0":
        raise RuntimeError("Auditing must be enabled with lost 0: " + result.stdout)
    return result.stdout


def run_experiment(setup, parent):
    if os.geteuid() != 0 or socket.gethostname() != "linuxguard-target":
        raise RuntimeError("Run as root only on the linuxguard-target lab VM.")
    setup, parent = Path(setup), Path(parent)
    for name in ("benign-workload.py", "scenario-run.py"):
        if not (setup / name).is_file():
            raise ValueError("Missing staged script: " + name)
    before = audit_status()
    os.umask(0o022)
    parent.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="extended-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "-", dir=parent))
    directory.chmod(0o755)
    state = {"status": "running", "phase": "baseline", "start_ts": utc_now(),
             "baseline_seconds": BASELINE_SECONDS, "repeats": REPEATS, "gap_seconds": GAP_SECONDS,
             "seed": SEED, "audit_before": before,
             "limitations": ["Scripted normal activity remains a limited baseline.",
                             "10-second scenario gaps retain the previous experiment's methodology; ML windows can span multiple runs."]}

    def save():
        temporary = directory / ".status.json"
        temporary.write_text(json.dumps(state, indent=2) + "\n")
        temporary.replace(directory / "status.json")

    save()
    print(json.dumps({"experiment": str(directory), "status": "running"}), flush=True)
    try:
        with (directory / "baseline-progress.jsonl").open("w") as log:
            subprocess.run(["/usr/sbin/runuser", "-u", "bonzo", "--", "/usr/bin/python3",
                            str(setup / "benign-workload.py"), "--duration", str(BASELINE_SECONDS)],
                           check=True, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                           timeout=BASELINE_SECONDS + 600)
        first = (directory / "baseline-progress.jsonl").read_text().splitlines()[0]
        state["baseline_manifest"] = json.loads(first)["manifest"]
        manifest = json.loads(Path(state["baseline_manifest"]).read_text())
        if manifest.get("status") != "completed":
            raise RuntimeError("The normal workload did not complete; scenarios were not started.")
        state["audit_after_baseline"] = audit_status()
        state["phase"] = "scenarios"
        save()
        with (directory / "scenario-result.json").open("w") as log:
            subprocess.run(["/usr/bin/python3", str(setup / "scenario-run.py"),
                            "--repeats", str(REPEATS), "--gap", str(GAP_SECONDS), "--seed", str(SEED)],
                           check=True, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        state["scenario_run"] = json.loads((directory / "scenario-result.json").read_text())
        if state["scenario_run"]["rows"] != 21 * REPEATS:
            raise RuntimeError("Unexpected scenario count; inspect the saved labels and logs.")
        state["audit_after"] = audit_status()
        state["phase"] = "complete"
        state["status"] = "completed"
    except BaseException as exc:
        state["status"] = "failed"
        state["error"] = str(exc)
        raise
    finally:
        state["end_ts"] = utc_now()
        save()
    return state


if __name__ == "__main__":
    run_experiment(Path(__file__).resolve().parent, Path("/home/bonzo/linuxguard-experiments"))
