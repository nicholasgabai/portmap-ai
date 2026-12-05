# ai_agent/retrain_model.py

from collections import deque
from pathlib import Path

if __package__:
    from .ml_data_logger import iter_connection_records
else:
    from ml_data_logger import iter_connection_records

LOG_FILE = Path.home() / ".portmap-ai" / "data" / "connection_log.jsonl"

def load_recent_data(n=1000):
    try:
        records = iter_connection_records(LOG_FILE)
        if n > 0:
            return list(deque(records, maxlen=n))
        return list(records)[-n:]
    except OSError as e:
        print(f"⚠️ Failed to read training log: {e}")
        return []

if __name__ == "__main__":
    data = load_recent_data()
    if not data:
        print("❌ No data to retrain on.")
    else:
        if __package__:
            from .anomaly_trainer import train_model
        else:
            from anomaly_trainer import train_model

        train_model(data)

