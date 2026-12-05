# Logging and Audit

Phase 6 standardizes PortMap-AI audit records as JSON Lines files under `~/.portmap-ai/logs`.

Primary audit files:

- `audit_events.jsonl` - normalized cross-component audit stream.
- `command_events.jsonl` - worker command receipt/outcome records.
- `remediation_events.jsonl` - remediation decisions and enforcement context.
- `master_events.log` - worker telemetry snapshots written as JSON lines.

Common normalized fields:

- `timestamp` - UTC ISO-8601 timestamp ending in `Z`.
- `event_type` - stable event category, such as `command_event` or `remediation_decision`.
- `node_id` - node involved in the event when available.
- `action` - command or remediation action when applicable.
- `status` - event outcome, such as `received`, `applied`, `failed`, `ignored`, or `decided`.
- `risk_score` - risk/remediation score when applicable.
- `source` - component that emitted the normalized event.
- `details` - source-specific structured payload.

Current event coverage:

- Worker and background-agent command events are written to `command_events.jsonl` and mirrored into `audit_events.jsonl`.
- Remediation decisions are written to `remediation_events.jsonl` and mirrored into `audit_events.jsonl`.
- Master worker telemetry snapshots include `event_type`, `timestamp`, `node_id`, `risk_score`, sampled ports, anomalies, and score factors.

Export logs:

```bash
portmap logs --output-dir ./artifacts
portmap-export-logs --output-dir ./artifacts
```

Filter audit events without creating an archive:

```bash
portmap logs --filter-node worker-001 --tail 20
portmap logs --filter-event-type remediation_decision
portmap-export-logs --filter-event-type command_event --tail 10
```

Archives include `.log`, rotated `.log.*`, `.jsonl`, and state `.json` files unless `--no-state` is passed.

## TEST 9 Phase 2F: Connection Logging

This focused remediation follows operator-reported Raspberry Pi recovery
validation. The reported roughly 1.3 GB connection log was not inspected or
modified by the development host. No physical validation is claimed here.

### Writers And Call Paths

| Stream | Actual writer and default destination | Meaning |
| --- | --- | --- |
| Scoring connection log | `ai_agent/scoring.py:log_connection`, `logs/connection_log.jsonl` relative to the process working directory | Sanitized scored connection dictionaries; written by every successful `get_score` call, even with ML/autolearn disabled. |
| Legacy training log | `ai_agent/ml_data_logger.py:log_connection`, `~/.portmap-ai/data/connection_log.jsonl` | A shallow copy of the connection with a newly assigned logging `timestamp`; intended input to `retrain_model.load_recent_data`. It does not itself train a model. |
| Distributed telemetry | `worker_node.build_payload` -> framed TCP -> `master_node` -> `dispatcher.dispatch_alert` -> `~/.portmap-ai/logs/master_events.log` | Bounded worker snapshots and reconstructed metadata, with canonical source references and event/ingestion times. Not a copy of either connection-log file. |
| Audit/command/decision logs | `core_engine/audit_events.py` and existing command/decision callers under `~/.portmap-ai/logs` | Operator/control-plane activity and advisory decision context, not training samples or measured packet counters. |

The active worker calls `get_score` directly: one scoring-log attempt per
connection scored, not a call to the legacy training logger. The legacy path
`core_engine/ai_firewall.py` -> `modules.dispatcher.process_packet_batch` ->
`risk_assessor.calculate_risk_score` calls `get_score` and then the training
logger. That path therefore logs the same assessment to two distinct default
destinations. Other decision helpers also call `get_score`, and consequently
have its logging side effect. No call path is consolidated or disabled here.
The legacy firewall/capture entry point was inspected only, not activated.

The `LOG_FILE` constant in `scoring.py` names the home-data location, but the
function's explicit relative `file_path` default is what its writer actually
uses. Changing that constant does not redirect scoring output. Defaults and
destination separation remain unchanged to avoid moving historical evidence.
Normal log exports cover home-log files and optional home-data `*.json`, not
the relative scoring `*.jsonl` or home-data training `*.jsonl`; do not assume
those connection logs are already archived by `portmap logs`.

### Fixed In Phase 2F

The scoring writer used `json.dumps(..., indent=2)` plus a newline. Each object
was valid JSON but occupied multiple physical lines, so the file was not JSONL.
New writes now append one serialized sanitized object and its newline in one
text write. Embedded newlines in strings are escaped by the JSON serializer.
Explicit bare filenames also work without attempting to create an empty parent
path. UTF-8 output, existing fields, sanitization, scoring, and best-effort error
behavior are preserved; no new timestamps or evidence references are fabricated.

The shared read-only `ml_data_logger.iter_connection_records(path)` accepts
JSONL, legacy indented objects, and mixed files. It streams 64 KiB character
chunks, defaults to a maximum of 2,097,152 characters per object, and rejects
malformed, incomplete, oversized, or non-object records explicitly. The caller
can raise `max_record_chars` for an unusually large valid historical object.
It does not skip corruption, guess missing data, infer legacy timezones, or
write to the source. Read a consistent snapshot, or stop its writer first;
a partially appended record is reported rather than silently repaired.

`retrain_model.load_recent_data` now keeps the last `n` complete records rather
than the last `n` physical lines, using a bounded deque for positive `n`. It no
longer reads the entire file into memory before slicing. Parsing still scans
the source from the beginning. The existing non-positive `n` slice behavior is
retained and can retain the whole input; use a positive limit for large logs.
Imports support both `python -m ai_agent.retrain_model` and direct execution
with `python ai_agent/retrain_model.py` from a source checkout, without requiring
an installed package. The trainer import remains lazy; reading records alone
does not import or execute training. Final review caught and corrected a
package-only import regression in the initial patch, with isolated subprocess
tests for both entry points and stubbed (not real) training on nonempty logs.
Training remains an explicit standalone action, not part of this remediation.

Memory is bounded by retained record count for positive `n`, not by a fixed
total byte budget. The parser's pending text is limited to the per-record cap
plus one chunk, but decoded objects and Unicode strings add allocation overhead.
The default 1,000 retained records could exceed 2 GB of text at the record limit
even before Python object overhead; this is not a hard Raspberry Pi RAM bound.
Use a small positive `n` appropriate to actual record sizes. Non-positive `n`
retains the historical slice behavior and is unsuitable for large logs.

Finding the latest records requires reading and parsing the entire source on
every call: a 1.3 GB log incurs at least 1.3 GB of input, not a tail seek. For
scale only, 1.3 GB at an effective 10 MB/s is about 130 seconds; this is not a
Pi measurement, and parsing, media, cache, and concurrent writes change elapsed
time. No reverse index or background reader is added. Read an offline consistent
copy for maintenance; do not schedule repeated whole-log reads in the runtime.

Tests in `tests/test_scoring.py` cover record-per-line validity, append behavior,
legacy-prefix preservation, bounded mixed-format reads, failure reporting,
existing payload truncation/circular handling, caller non-mutation, complete
recent records, unchanged best-effort scoring, and the legacy dual-writer call
path. Scoring tests write to temporary directories, not live connection logs.

No historical file is rewritten, truncated, deleted, migrated, or automatically
rotated. Existing multiline prefixes remain multiline; appending JSONL does not
make the entire historical file strict JSONL. The compatibility reader is the
non-destructive path. If strict JSONL conversion is later approved, use a stopped
writer or consistent copy, preserve the original and its checksum, decode whole
objects into a separately named exclusive-create output, validate counts and
identity/time fields, and require explicit operator approval before selecting
that output. Never perform in-place conversion or delete the source on failure.

### Growth And Proposed Retention

Repeated socket samples and rescoring legitimately produce more records; these
logs are not deduplicated delivery stores. Pretty printing increased bytes per
sample, but removing indentation does not bound growth. Estimate daily growth as
`observations_per_scan * 86400 / scan_interval * average_serialized_record_bytes`,
measuring the streams separately. Multiple workers sharing a working directory
can also share the relative scoring log. No cross-process append/rotation lock
or atomic/durable record guarantee is introduced by using one text write.

`configure_logger` supports rotation for service log handlers, but its
`log_max_bytes`/backup settings do not apply to either direct connection writer
or automatically to the raw telemetry/audit appenders. Reusing a finite-backup
handler blindly would delete evidence and is not an acceptable default here.

Proposed TEST 9B configuration, not implemented or recognized settings yet:

- Explicit per-stream/per-node paths, keeping current paths as compatibility
  defaults until the operator approves a change.
- An opt-in size threshold and coordinated rotation at complete-record boundaries.
- Immutable uniquely named archives with record counts, source ranges, and hashes.
- Automatic deletion disabled by default; independent age/byte/count policies
  require explicit retention approval and an auditable export/verification step.
- Disk-budget warnings and a defined write-failure/backpressure policy, rather
  than silent loss, implicit compression/deletion, or a claim of safe capacity.

The existing sanitizer truncates long string payloads to 300 characters and
handles cycles/NumPy values. It is not comprehensive credential redaction and
can mark repeated shared values as circular. The legacy training writer does
not use it, may retain full supplied payload fields, and adds an unlabelled
`datetime.utcnow()` logging timestamp. These privacy/schema/time issues need a
separate reviewed TEST 9B policy; they are not silently changed by a framing fix.
No new payload collection, model mutation, or retention permission is introduced.

### Master ACK Semantics And TEST 9B

In `master_node.start_master_server`, a successful ACK is attempted only after
the frame reader returned a JSON object, dispatch returned, and any applicable
command construction/queue attempt returned without an uncaught exception. A
successful `sendall` only establishes that the local socket accepted the ACK
bytes, not that the worker consumed them or that an end-to-end commit occurred.

`dispatch_alert` attempts a JSONL append and closes its file handle on the normal
path, but catches and prints master-log write failures. It also catches bridge
and advisory-decision failures. Command-queue helpers catch some HTTP/connection
failures. A successful ACK can therefore follow a logged failure, an empty bridge
fallback, or a failed append. The persisted master record is a bounded derived
snapshot, not a transactional copy of every original field/observation.

There is no explicit evidence `fsync`, SQLite transaction commit, durable worker
outbox, persist-confirmed ACK, or global deduplication transaction in this handler.
Registry atomic persistence is separate and does not make evidence ACKs durable.
Scoring-log failures are also best-effort and do not stop a worker sending scores.
No ACK or transport behavior is changed in Phase 2F, and no exactly-once or
durable-delivery claim is made.

Deferred to TEST 9B: define receipt versus durable-commit acknowledgements,
negative acknowledgements and disk-full behavior, durable retry/outbox semantics,
replay-safe commits, writer concurrency, approved rotation/retention, and the
privacy/time contract for the legacy training path. Preserve master/worker
terminology, authorization boundaries, and advisory-only defaults throughout.
