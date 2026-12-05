# ai_agent/ml_data_logger.py

import json
from pathlib import Path
from datetime import datetime

LOG_FILE = Path.home() / ".portmap-ai" / "data" / "connection_log.jsonl"


def iter_connection_records(path, *, max_record_chars=2 * 1024 * 1024):
    """Read JSONL or legacy pretty-printed objects without modifying the file."""
    if max_record_chars <= 0:
        raise ValueError("max_record_chars must be positive")
    decoder = json.JSONDecoder()
    pending = ""
    with open(path, "r", encoding="utf-8") as handle:
        while chunk := handle.read(65536):
            pending += chunk
            while pending.strip():
                pending = pending.lstrip()
                try:
                    record, end = decoder.raw_decode(pending)
                except json.JSONDecodeError:
                    if len(pending) > max_record_chars:
                        raise ValueError("Connection log record exceeds max_record_chars") from None
                    break
                if end > max_record_chars:
                    raise ValueError("Connection log record exceeds max_record_chars")
                if not isinstance(record, dict):
                    raise ValueError("Connection log records must be JSON objects")
                yield record
                pending = pending[end:]
            if not pending.strip():
                pending = ""
    if pending.strip():
        raise ValueError("Malformed or incomplete connection log record")


def log_connection(connection):
    try:
        connection = connection.copy()
        connection["timestamp"] = datetime.utcnow().isoformat()
        with open(LOG_FILE, "a") as f:
            f.write(json.dumps(connection) + "\n")
    except Exception as e:
        print(f"⚠️ Failed to log connection: {e}")

