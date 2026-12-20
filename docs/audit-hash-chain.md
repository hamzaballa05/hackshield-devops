# Tamper-Evident Audit Log (E3 - SHA-256 Hash Chain)

## 1. Objective

The autonomous agent writes operational decisions (LLM extractions, rejections, deployments, evictions, destroys, and failures) to an append-only JSONL audit file (`agent/data/audit.jsonl`). To satisfy requirement E3 (tamper-evident compliance audit), every log line is cryptographically chained to the previous entry with SHA-256 so any post-hoc modification, deletion, insertion, or reordering is immediately detectable.

Existing fields (`ts`, `event`, `work_item_id`, and event-specific attributes) remain unchanged for backward compatibility.

## 2. Canonical SHA-256 Hash Chain

Each JSONL entry includes two integrity fields:

- `prev_hash`: the `entry_hash` of the immediately preceding non-empty line, or `GENESIS_HASH` (`"0" * 64`) for the first entry.
- `entry_hash`: the lowercase hex SHA-256 digest of the canonical JSON representation of the entry excluding `entry_hash`.

Formula implemented in `agent/src/audit.py`:

```python
payload = {k: v for k, v in entry.items() if k != "entry_hash"}
canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
entry_hash = hashlib.sha256(canonical).hexdigest()
```

Key properties:

- **Deterministic hashing**: `sort_keys=True` and compact separators `("," , ":")` guarantee identical hashes regardless of key insertion order.
- **Restart continuity**: on startup, `AuditLogger.__init__` reads the last non-empty JSONL line from `log_path` and resumes `_last_hash` from its `entry_hash` (falling back to `GENESIS_HASH` if the file does not exist or is empty).
- **Tamper detection**: altering any field breaks `entry_hash`; recomputing a single line's `entry_hash` breaks the next line's `prev_hash`; deleting or swapping lines breaks `prev_hash` continuity.

## 3. File Permissions (0600)

Audit records can include operational metadata and ticket identifiers. `AuditLogger` enforces owner-only read/write permissions (`0600`) on `log_path` during initialization (if the file exists) and after every append via `os.chmod(path, 0o600)`. Filesystem errors on non-POSIX mounts (such as Windows or restricted WSL mounts) are caught safely so logging never fails.

## 4. Verification CLI

`agent/src/audit.py` exposes `verify_integrity(log_path)` and a standalone CLI entrypoint:

```bash
python -m agent.src.audit --verify --log-path agent/data/audit.jsonl
```

When `--log-path` is omitted, the CLI falls back to `AUDIT_LOG_PATH` or `agent/data/audit.jsonl`.

Output format (JSON on stdout):

```json
{
  "valid": true,
  "total_entries": 12,
  "error": null,
  "last_hash": "<64-char-sha256-hex>"
}
```

Exit codes:

- `0`: chain is valid (including empty or non-existent audit files).
- `1`: tampering, missing hash fields, chain mismatch, or corrupted JSON detected (the `error` field reports the 1-indexed offending line number).

## 5. Test Coverage

Unit tests live in `agent/tests/test_audit_chain.py` and cover:

1. Empty, whitespace-only, and non-existent audit files verifying valid with `GENESIS_HASH`.
2. Canonical hashing determinism across key orders and exclusion of `entry_hash`.
3. Multi-entry hash chain construction and full verification.
4. Cross-restart continuity across separate `AuditLogger` instances on the same file.
5. Detection of single-field tampering in a middle entry, both with and without attacker hash recomputation.
6. Detection of first-line deletion, middle-line deletion, and line reordering.
7. Detection of truncated JSON, missing hash fields, and non-object JSON lines.
8. Enforcement of `0600` POSIX permissions on Linux `/tmp`, `os.chmod` invocation tracking, and safe handling of `OSError`.
9. CLI `--verify` returning exit code `0` on a valid log and `1` on a tampered log.

Run the full agent test suite:

```bash
~/.venvs/hssasbi-agent/bin/python -m pytest agent/tests -v
```

Result: 33 passed (9 new audit chain tests + 24 existing agent tests).
