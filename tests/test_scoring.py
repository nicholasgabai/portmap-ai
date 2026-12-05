import copy
import json
import os
import runpy
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest

from ai_agent import ml_data_logger, retrain_model
import ai_agent.scoring as scoring
from ai_agent.interface import AIAnalysisResult
from ai_agent.scoring import explain_score, get_score, heuristic_score


@pytest.fixture(autouse=True)
def isolated_connection_logs(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ml_data_logger, "LOG_FILE", tmp_path / "training.jsonl")
    monkeypatch.setattr(scoring, "get_autolearn_setting", lambda: False)


def test_heuristic_score_is_deterministic_for_same_connection():
    connection = {
        "program": "postgres",
        "pid": 101,
        "port": 5432,
        "payload": "",
        "flags": "L",
        "protocol": "TCP",
        "status": "LISTEN",
        "direction": "incoming",
        "local": "127.0.0.1:5432",
        "remote": "-",
    }

    score_a, factors_a = heuristic_score(connection)
    score_b, factors_b = heuristic_score(connection)

    assert score_a == score_b
    assert factors_a == factors_b


def test_public_remote_connection_scores_higher_than_loopback():
    base = {
        "program": "python",
        "pid": 202,
        "port": 8080,
        "payload": "",
        "flags": "E",
        "protocol": "HTTP",
        "status": "ESTABLISHED",
        "direction": "outgoing",
        "local": "203.0.113.5:54000",
    }

    public_score, public_factors = heuristic_score({**base, "remote": "8.8.8.8:443"})
    loopback_score, loopback_factors = heuristic_score({**base, "remote": "127.0.0.1:443"})

    assert public_score > loopback_score
    assert "public_remote_ip" in public_factors
    assert "loopback_remote" in loopback_factors


def test_get_score_persists_factors_without_ml(monkeypatch):
    monkeypatch.setattr(scoring, "load_settings", lambda defaults=None: {"expected_services": []})

    connection = {
        "program": "unknown",
        "pid": 0,
        "port": 3306,
        "payload": "SELECT 1",
        "flags": "",
        "protocol": "MySQL",
        "status": "ESTABLISHED",
        "direction": "outgoing",
        "local": "203.0.113.5:3306",
        "remote": "44.55.66.77:5000",
    }

    score = get_score(connection, use_ml=False)

    assert isinstance(score, float)
    assert score >= 0.75
    assert "score_factors" in connection
    assert "public_remote_ip" in connection["score_factors"]
    assert "risk_explanation" in connection
    assert "Risk score" in connection["risk_explanation"]


def test_expected_service_reduces_score_and_explains_factor():
    connection = {
        "program": "mysqld",
        "pid": 303,
        "port": 3306,
        "payload": "",
        "flags": "L",
        "protocol": "MySQL",
        "status": "LISTEN",
        "direction": "incoming",
        "local": "127.0.0.1:3306",
        "remote": "-",
    }

    baseline_score, baseline_factors = heuristic_score(connection)
    expected_score, expected_factors = heuristic_score(
        connection,
        expected_services=[
            {"port": 3306, "protocol": "MySQL", "program": "mysql", "reason": "local dev database"}
        ],
    )

    assert expected_score < baseline_score
    assert "sensitive_port:3306" in baseline_factors
    assert "expected_service:local dev database" in expected_factors


def test_known_risky_port_adds_service_severity_factor():
    connection = {
        "program": "rdp-service",
        "pid": 404,
        "port": 3389,
        "payload": "",
        "flags": "L",
        "protocol": "TCP",
        "status": "LISTEN",
        "direction": "incoming",
        "local": "0.0.0.0:3389",
        "remote": "-",
    }

    score, factors = heuristic_score(connection)

    assert score >= 0.75
    assert "risky_port:3389:RDP:critical" in factors
    assert "binds_all_interfaces" in factors


def test_explain_score_turns_factors_into_reasoning():
    explanation = explain_score(
        0.91,
        ["risky_port:3389:RDP:critical", "binds_all_interfaces", "public_remote_ip"],
    )

    assert "RDP on port 3389 is classified as critical risk" in explanation
    assert "listening on all interfaces" in explanation


def test_get_score_uses_injected_ai_provider(monkeypatch):
    monkeypatch.setattr(scoring, "load_settings", lambda defaults=None: {"expected_services": []})

    class StubProvider:
        name = "stub"

        def analyze(self, connection, context=None):
            return AIAnalysisResult(
                score=0.42,
                factors=["stub_factor"],
                explanation="Risk score 0.420: stub factor.",
                provider="stub",
                label="normal",
            )

    connection = {"program": "demo", "port": 8080, "protocol": "TCP"}

    try:
        scoring.set_ai_provider(StubProvider())
        score = get_score(connection, use_ml=False)
    finally:
        scoring.reset_ai_provider()

    assert score == 0.42
    assert connection["score"] == 0.42
    assert connection["score_factors"] == ["stub_factor"]
    assert connection["risk_explanation"] == "Risk score 0.420: stub factor."
    assert connection["ai_provider"] == "stub"
    assert connection["ml_flag"] == "normal"


def test_get_score_falls_back_when_ai_provider_fails(monkeypatch):
    monkeypatch.setattr(scoring, "load_settings", lambda defaults=None: {"expected_services": []})

    class BrokenProvider:
        name = "broken"

        def analyze(self, connection, context=None):
            raise RuntimeError("provider unavailable")

    connection = {
        "program": "unknown",
        "pid": 0,
        "port": 23,
        "payload": "",
        "flags": "",
        "protocol": "Telnet",
        "status": "LISTEN",
        "direction": "incoming",
        "local": "0.0.0.0:23",
        "remote": "-",
    }

    try:
        scoring.set_ai_provider(BrokenProvider())
        score = get_score(connection, use_ml=False)
    finally:
        scoring.reset_ai_provider()

    assert score > 0
    assert connection["ai_provider"] == "heuristic_fallback"
    assert "ai_provider_failed" in connection["score_factors"]
    assert connection["ai_metadata"]["failed_provider"] == "broken"


def test_connection_log_is_one_json_object_per_physical_line_and_appends(tmp_path):
    records = [
        {"observation_id": "observation-one", "flow_key": "flow-one", "session_id": "session-one",
         "event_timestamp": "2026-07-05T02:19:22Z", "ingested_at": "2026-07-05T02:19:52Z",
         "payload": "line one\nline two\r\n\tbraces: {}", "metadata": {"description": "quoted \"text\""}},
        {"observation_id": "observation-two", "protocol": "UDP", "port": 53},
    ]
    original = copy.deepcopy(records)
    scoring.log_connection(records[0])
    path = tmp_path / "logs/connection_log.jsonl"
    prefix = path.read_bytes()
    scoring.log_connection(records[1])
    assert path.read_bytes().startswith(prefix)
    assert path.read_bytes().endswith(b"\n")
    assert [json.loads(line) for line in path.read_text().splitlines()] == records
    assert records == original


def test_connection_log_keeps_existing_payload_sanitization_and_circular_handling(tmp_path):
    connection = {"payload": "x" * 400, "numpy_value": np.float64(0.42), "nested": {"value": "kept"}}
    connection["cycle"] = connection
    scoring.log_connection(connection)
    lines = (tmp_path / "logs/connection_log.jsonl").read_text().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["payload"] == "x" * 300 + "..."
    assert record["numpy_value"] == 0.42
    assert record["nested"] == {"value": "kept"}
    assert record["cycle"] == "<circular_ref>"
    assert connection["payload"] == "x" * 400 and connection["cycle"] is connection


def test_connection_log_accepts_an_explicit_filename_without_parent(tmp_path):
    scoring.log_connection({"observation_id": "explicit-path"}, file_path="selected.jsonl")
    assert json.loads((tmp_path / "selected.jsonl").read_text()) == {"observation_id": "explicit-path"}


@pytest.mark.parametrize("pretty", [False, True])
def test_append_preserves_legacy_prefix_and_compatible_read_is_non_destructive(tmp_path, pretty):
    path = tmp_path / "history.jsonl"
    history = {"timestamp": "2026-07-04 22:19:22", "nested": {"legacy": "retained"}}
    prefix = (json.dumps(history, indent=2 if pretty else None) + "\n").encode()
    path.write_bytes(prefix)
    current = {"observation_id": "current-observation", "timestamp": "2026-07-05T02:19:52Z"}
    scoring.log_connection(current, file_path=path)
    contents = path.read_bytes()
    assert contents[:len(prefix)] == prefix
    assert len(contents[len(prefix):].splitlines()) == 1
    assert list(ml_data_logger.iter_connection_records(path)) == [history, current]
    assert path.read_bytes() == contents


def test_compatible_reader_handles_chunk_boundaries_whitespace_and_escaped_braces(tmp_path):
    path = tmp_path / "mixed.jsonl"
    records = [{"text": "{\"escaped\": true}\n" + "x" * 70000}, {"tail": "last"}]
    text = "\n  " + json.dumps(records[0], indent=2) + "\n\n" + json.dumps(records[1])
    path.write_text(text)
    assert list(ml_data_logger.iter_connection_records(path)) == records
    assert path.read_text() == text


@pytest.mark.parametrize("chunk_size", [7, 65536])
def test_compatible_reader_preserves_nested_objects_and_escaped_string_boundaries(tmp_path, monkeypatch, chunk_size):
    path = tmp_path / "nested.jsonl"
    records = [
        {"nested": {"items": [{"text": 'quotes: " brace: }{ slash: \\ newline:\n'}]}},
        {"plain": "JSONL"},
        {"last": {"nested": [True, None, 42]}},
    ]
    text = json.dumps(records[0], indent=2) + "\n" + json.dumps(records[1]) + "\n" + json.dumps(records[2], indent=2)
    path.write_text(text)
    @contextmanager
    def chunked_open(source, mode, *, encoding):
        with open(source, mode, encoding=encoding) as handle:
            yield SimpleNamespace(read=lambda size: handle.read(min(size, chunk_size)))
    monkeypatch.setattr(ml_data_logger, "open", chunked_open, raising=False)
    assert list(ml_data_logger.iter_connection_records(path)) == records
    assert path.read_text() == text


@pytest.mark.parametrize("tail", ['{"unfinished":', 'not-json', '[1, 2]'])
def test_compatible_reader_reports_invalid_records_without_rewriting_or_skipping(tmp_path, tail):
    path = tmp_path / "invalid.jsonl"
    text = json.dumps({"valid": "prefix"}) + "\n" + tail
    path.write_text(text)
    records = ml_data_logger.iter_connection_records(path)
    assert next(records) == {"valid": "prefix"}
    with pytest.raises(ValueError):
        list(records)
    assert path.read_text() == text


def test_compatible_reader_rejects_oversized_records_with_an_explicit_limit(tmp_path):
    path = tmp_path / "large.jsonl"
    text = json.dumps({"text": "x" * 200})
    path.write_text(text)
    with pytest.raises(ValueError, match="max_record_chars"):
        list(ml_data_logger.iter_connection_records(path, max_record_chars=100))
    assert list(ml_data_logger.iter_connection_records(path, max_record_chars=1000)) == [{"text": "x" * 200}]
    assert path.read_text() == text


@pytest.mark.parametrize("n", [2, 0, -1])
def test_training_reader_returns_recent_complete_records_without_readlines_or_training(tmp_path, monkeypatch, n):
    path = tmp_path / "training.jsonl"
    records = [{"port": port} for port in (22, 53, 443)]
    text = "\n".join(json.dumps(record, indent=2) for record in records) + "\n"
    path.write_text(text)
    monkeypatch.setattr(retrain_model, "LOG_FILE", path)
    @contextmanager
    def bounded_open(source, mode, *, encoding):
        assert mode == "r"
        with open(source, mode, encoding=encoding) as handle:
            def read(size):
                assert size == 65536
                return handle.read(size)
            yield SimpleNamespace(read=read)
    monkeypatch.setattr(ml_data_logger, "open", bounded_open, raising=False)
    assert retrain_model.load_recent_data(n) == records[-n:]
    assert path.read_text() == text


def test_connection_logging_failure_remains_best_effort_without_changing_score(tmp_path, monkeypatch, capsys):
    destination = tmp_path / "directory-not-a-log"
    destination.mkdir()
    write_log = scoring.log_connection
    monkeypatch.setattr(scoring, "log_connection", lambda connection: write_log(connection, file_path=destination))
    monkeypatch.setattr(scoring, "load_settings", lambda defaults=None: {"expected_services": []})
    connection = {"program": "service-example", "port": 8080, "protocol": "TCP"}
    expected = heuristic_score(connection)[0]
    assert get_score(connection, use_ml=False) == expected
    assert "Failed to log connection" in capsys.readouterr().out
    assert list(destination.iterdir()) == []


def test_empty_and_missing_training_logs_are_safe(tmp_path, monkeypatch, capsys):
    path = tmp_path / "empty.jsonl"
    path.write_text("\n \t\n")
    monkeypatch.setattr(retrain_model, "LOG_FILE", path)
    assert list(ml_data_logger.iter_connection_records(path)) == []
    assert retrain_model.load_recent_data() == []
    monkeypatch.setattr(retrain_model, "LOG_FILE", tmp_path / "missing.jsonl")
    assert retrain_model.load_recent_data() == []
    assert "Failed to read training log" in capsys.readouterr().out


@pytest.mark.parametrize("mode", ["script", "module"])
def test_retraining_entry_points_read_empty_private_log_without_importing_trainer(tmp_path, mode):
    home = tmp_path / "home"
    data = home / ".portmap-ai/data"
    data.mkdir(parents=True)
    path = data / "connection_log.jsonl"
    path.write_text("")
    script = Path(retrain_model.__file__).resolve()
    args = [str(script)] if mode == "script" else ["-m", "ai_agent.retrain_model"]
    env = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
    env.update(HOME=str(home), USERPROFILE=str(home))
    # No site/installed packages: empty metadata must not import the ML dependency stack.
    result = subprocess.run([sys.executable, "-B", "-S", *args],
                            cwd=tmp_path if mode == "script" else script.parents[1],
                            env=env, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert "No data to retrain on" in result.stdout
    assert path.read_bytes() == b""
    assert not (home / ".portmap-ai/models").exists()


@pytest.mark.parametrize("mode", ["script", "module"])
def test_retraining_entry_points_pass_private_records_to_stub_trainer(tmp_path, mode):
    home = tmp_path / "home"
    data = home / ".portmap-ai/data"
    data.mkdir(parents=True)
    path = data / "connection_log.jsonl"
    contents = json.dumps({"port": 22}, indent=2) + "\n" + json.dumps({"port": 443}) + "\n"
    path.write_text(contents)
    script = Path(retrain_model.__file__).resolve()
    trainer_name = "anomaly_trainer" if mode == "script" else "ai_agent.anomaly_trainer"
    bootstrap = "\n".join([
        "import runpy, sys, types",
        f"trainer = types.ModuleType({trainer_name!r})",
        "def train_model(records):",
        "    assert records == [{'port': 22}, {'port': 443}]",
        "    print('STUB_TRAINER_OK')",
        "trainer.train_model = train_model",
        f"sys.modules[{trainer_name!r}] = trainer",
        f"sys.path.insert(0, {str(script.parent)!r})" if mode == "script" else "",
        f"runpy.run_path({str(script)!r}, run_name='__main__')" if mode == "script"
        else "runpy.run_module('ai_agent.retrain_model', run_name='__main__')",
    ])
    env = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
    env.update(HOME=str(home), USERPROFILE=str(home))
    result = subprocess.run([sys.executable, "-B", "-S", "-c", bootstrap],
                            cwd=tmp_path if mode == "script" else script.parents[1],
                            env=env, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "STUB_TRAINER_OK"
    assert path.read_text() == contents
    assert not (home / ".portmap-ai/models").exists()


def test_legacy_risk_assessor_logs_to_both_destinations_without_changing_scoring(tmp_path, monkeypatch):
    monkeypatch.setattr(scoring, "load_settings", lambda defaults=None: {"expected_services": []})
    monkeypatch.setitem(sys.modules, "behavior_profiler", SimpleNamespace(detect_behavioral_anomaly=lambda *args, **kwargs: None))
    risk_path = Path(scoring.__file__).resolve().parents[1] / "core_engine/modules/risk_assessor.py"
    calculate = runpy.run_path(str(risk_path))["calculate_risk_score"]
    connection = {"program": "service-example", "port": 8080, "protocol": "TCP",
                  "observation_id": "observation-example", "event_timestamp": "2026-07-05T02:19:22Z"}
    result = calculate(connection, autolearn=False)
    scoring_records = list(ml_data_logger.iter_connection_records(tmp_path / "logs/connection_log.jsonl"))
    training_records = list(ml_data_logger.iter_connection_records(ml_data_logger.LOG_FILE))
    assert result is connection
    assert len(scoring_records) == len(training_records) == 1
    assert scoring_records[0]["score"] == training_records[0]["score"] == connection["score"]
    assert scoring_records[0]["observation_id"] == training_records[0]["observation_id"] == "observation-example"
    assert training_records[0]["event_timestamp"] == "2026-07-05T02:19:22Z"
    assert "timestamp" in training_records[0] and "timestamp" not in connection
