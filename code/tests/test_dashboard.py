"""Portable dashboard interaction checks using synthetic evidence, never VM access."""

import csv
from pathlib import Path

import pytest

from linuxguard import ai
from linuxguard.parser import parse_lines
from linuxguard.storage import EvidenceStore

AppTest = pytest.importorskip("streamlit.testing.v1").AppTest
APP = Path(__file__).resolve().parents[1] / "linuxguard" / "dashboard" / "app.py"


@pytest.fixture
def evidence(tmp_path):
    def create(name="first"):
        directory = tmp_path / name
        directory.mkdir()
        database = directory / "test.db"
        labels = []
        with EvidenceStore(database) as store:
            for i, (sid, label, source) in enumerate([
                ("MAL-RULE", "malicious", "rule"),
                ("MAL-ML", "malicious", "ml"),
                ("BEN-EXEC", "benign", "ml"),
            ], 1):
                epoch = 1700000000 + (i - 1) * 10
                event = parse_lines([
                    f'type=SYSCALL msg=audit({epoch}.0:{i}): uid=1000 auid=1000 pid={i} success=yes exe="/usr/bin/tee" key="lg_priv"\n',
                    f'type=PATH msg=audit({epoch}.0:{i}): item=0 name="/etc/sudoers.d/probe" nametype=CREATE mode=0100440\n',
                ], host="synthetic-lab").events[0]
                store.insert_events([event])
                store.insert_alert({"ts": event["ts"], "source": source,
                                    "rule_id": "R03" if source == "rule" else None,
                                    "severity": "high" if source == "rule" else "medium",
                                    "title": f"{name} finding {i}", "reason": f"Synthetic {sid} evidence",
                                    "anomaly_score": -0.1 if source == "ml" else None}, [i])
                labels.append({"scenario_id": sid, "label": label,
                               "start_ts": event["ts"], "end_ts": event["ts"]})
        with (directory / "labels.csv").open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(labels[0]))
            writer.writeheader()
            writer.writerows(labels)
        return database
    return create


def open_app(database, page="Overview"):
    at = AppTest.from_file(str(APP)).run(timeout=30)
    at.sidebar.text_input[0].set_value(str(database))
    at.sidebar.radio[0].set_value(page)
    at.run(timeout=30)
    assert not at.exception
    return at


def control(elements, label):
    return next(element for element in elements if element.label == label)


def test_workspace_discovery_keeps_completed_models_distinct(tmp_path, monkeypatch):
    import json
    from linuxguard.dashboard import app
    monkeypatch.setattr(app, "_ROOT", tmp_path)
    experiments = tmp_path / "data" / "experiments"
    finished = experiments / "extended-pc-20261207"
    for model in ("original-model", "candidate-model"):
        folder = finished / model
        folder.mkdir(parents=True)
        (folder / "test.db").touch()
        (folder / "labels.csv").touch()
    (finished / "summary.json").write_text(json.dumps({"status": "completed", "runs": 420}))
    incomplete = experiments / "extended-pc-20261208"
    incomplete.mkdir()
    (incomplete / "summary.json").write_text(json.dumps({"status": "running", "runs": 420}))
    recorded = experiments / "scenario-10x-20261128" / "test.db"
    recorded.parent.mkdir()
    recorded.touch()
    choices = app._workspaces()
    assert choices["420 runs · original ML"] == str(finished / "original-model" / "test.db")
    assert choices["420 runs · retrained ML"] == str(finished / "candidate-model" / "test.db")
    assert choices["Recorded evaluation"] == str(recorded)
    assert list(choices)[0] == "420 runs · original ML"


def test_missing_database_is_reported_without_creating_it(tmp_path):
    path = tmp_path / "missing.db"
    at = open_app(path)
    assert any("not found" in item.value for item in at.error)
    assert not path.exists()


def test_invalid_database_is_reported_without_modifying_it(tmp_path):
    path = tmp_path / "invalid.db"
    path.write_bytes(b"not a SQLite database")
    at = open_app(path)
    assert any("Could not open" in item.value for item in at.error)
    assert path.read_bytes() == b"not a SQLite database"


def test_empty_file_is_not_initialized_as_a_database(tmp_path):
    path = tmp_path / "empty.db"
    path.touch()
    at = open_app(path)
    assert at.error
    assert path.stat().st_size == 0


def test_overview_counts_and_navigation(evidence):
    at = open_app(evidence())
    assert {m.label: m.value for m in at.metric} == {
        "Audit events": "3", "Total alerts": "3", "Rule detections": "1", "ML anomalies": "2"}
    control(at.button, "Investigate alerts").click().run(timeout=30)
    assert not at.exception
    assert at.sidebar.radio[0].value == "Alerts"
    assert at.query_params["view"] == "Alerts"


def test_alert_filter_search_status_and_report(evidence):
    database = evidence()
    at = open_app(database, "Alerts")
    control(at.selectbox, "Detection source").set_value("rule").run(timeout=30)
    assert len(at.dataframe[0].value) == 1
    assert list(at.dataframe[0].value["title"]) == ["first finding 1"]
    control(at.selectbox, "Update investigation status").set_value("investigating")
    control(at.button, "Save status").click().run(timeout=30)
    assert not at.exception
    with EvidenceStore(database) as store:
        assert store.get_alert(1)["status"] == "investigating"
    assert any("Incident report: first finding 1" in item.value for item in at.markdown)
    control(at.text_input, "Search findings").set_value("no match").run(timeout=30)
    assert not at.exception
    assert any("No findings match" in item.value for item in at.info)


def test_explanations_are_scoped_to_database_and_mode(evidence, monkeypatch):
    monkeypatch.setattr(ai, "explain", lambda alert, events, **kw: (f"Explanation for {alert['title']}", kw["mode"]))
    first, second = evidence("first"), evidence("second")
    at = open_app(first, "Alerts")
    control(at.button, "Generate explanation").click().run(timeout=30)
    assert any("Explanation for first finding 3" in item.value for item in at.markdown)
    control(at.radio, "Explanation mode").set_value("local").run(timeout=30)
    assert not any("Explanation for first" in item.value for item in at.markdown)
    at.sidebar.text_input[0].set_value(str(second)).run(timeout=30)
    assert not at.exception
    assert not any("Explanation for first" in item.value for item in at.markdown)
    control(at.button, "Generate explanation").click().run(timeout=30)
    assert any("Explanation for second finding 3" in item.value for item in at.markdown)


def test_evaluation_uses_sibling_labels_and_shows_real_metrics(evidence):
    at = open_app(evidence(), "Evaluation")
    assert {m.label: m.value for m in at.metric}["Labelled runs"] == "3"
    results = at.dataframe[0].value
    assert list(results["Precision"]) == ["100.0%", "66.7%"]
    assert list(results["Recall"]) == ["50.0%", "100.0%"]
    assert list(results["False-positive rate"]) == ["0.0%", "100.0%"]


@pytest.mark.parametrize("bad_labels", ["directory", "empty", "missing_columns", "bad_time", "duplicates"])
def test_evaluation_handles_invalid_labels(evidence, bad_labels):
    database = evidence()
    labels = database.parent / "labels.csv"
    if bad_labels == "directory":
        labels.unlink()
        labels.mkdir()
    elif bad_labels == "empty":
        labels.write_text("")
    elif bad_labels == "missing_columns":
        labels.write_text("wrong\nvalue\n")
    elif bad_labels == "bad_time":
        labels.write_text("scenario_id,label,start_ts,end_ts\nM,malicious,bad,bad\n")
    else:
        labels.write_text("scenario_id,label,start_ts,end_ts\nM,malicious,2023-11-14T22:13:20Z,2023-11-14T22:13:20Z\nM,malicious,2023-11-14T22:13:30Z,2023-11-14T22:13:30Z\n")
    at = open_app(database, "Evaluation")
    assert at.info if bad_labels == "directory" else at.error
