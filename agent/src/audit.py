import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Azure Retail baseline (Germany West Central, Pay-As-You-Go Linux):
# Standard_D2als_v6 (~0.078 EUR/h) + Standard_LRS 30GB OS disk (~0.003 EUR/h) + Standard Static Public IP (~0.005 EUR/h)
AZURE_HOURLY_EUR_PER_APP = 0.086
AZURE_MONTHLY_EUR_PER_APP = round(AZURE_HOURLY_EUR_PER_APP * 730, 2)

# DeepSeek Flash approximate token pricing (USD per 1M tokens)
LLM_INPUT_USD_PER_1M = 0.14
LLM_OUTPUT_USD_PER_1M = 0.28

GENESIS_HASH = "0" * 64


def estimate_llm_cost_usd(prompt_tokens: int, completion_tokens: int) -> float:
    cost = (prompt_tokens / 1_000_000) * LLM_INPUT_USD_PER_1M + (
        completion_tokens / 1_000_000
    ) * LLM_OUTPUT_USD_PER_1M
    return round(cost, 6)


def estimate_azure_app_cost() -> dict[str, float]:
    return {
        "hourly_eur": AZURE_HOURLY_EUR_PER_APP,
        "monthly_eur": AZURE_MONTHLY_EUR_PER_APP,
    }


def compute_entry_hash(entry: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest of an audit entry excluding entry_hash."""
    payload = {key: value for key, value in entry.items() if key != "entry_hash"}
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _enforce_restrictive_permissions(path: Path) -> None:
    """Apply owner-only 0600 permissions where supported by the host filesystem."""
    try:
        os.chmod(path, 0o600)
    except (OSError, NotImplementedError):
        pass


class AuditLogger:
    def __init__(self, log_path: Path) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._last_hash = self._load_last_hash()
        if self.log_path.exists():
            _enforce_restrictive_permissions(self.log_path)

    def _load_last_hash(self) -> str:
        if not self.log_path.exists():
            return GENESIS_HASH

        last_non_empty: str | None = None
        with self.log_path.open("r", encoding="utf-8") as fh:
            for raw_line in fh:
                stripped = raw_line.strip()
                if stripped:
                    last_non_empty = stripped

        if last_non_empty is None:
            return GENESIS_HASH

        try:
            last_entry = json.loads(last_non_empty)
        except json.JSONDecodeError:
            return GENESIS_HASH

        if isinstance(last_entry, dict):
            entry_hash = last_entry.get("entry_hash")
            if isinstance(entry_hash, str) and entry_hash:
                return entry_hash

        return GENESIS_HASH

    def log(self, event: str, work_item_id: int | None = None, **fields: Any) -> dict[str, Any]:
        """Append a hash-chained audit entry to the JSONL log and return it."""
        entry: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "work_item_id": work_item_id,
            "prev_hash": self._last_hash,
        }
        entry.update(fields)
        entry["prev_hash"] = self._last_hash
        entry.pop("entry_hash", None)
        entry["entry_hash"] = compute_entry_hash(entry)

        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            fh.flush()

        _enforce_restrictive_permissions(self.log_path)
        self._last_hash = entry["entry_hash"]
        return entry


def verify_integrity(log_path: Path) -> dict[str, Any]:
    """Validate SHA-256 hash-chain continuity and entry hashes across a JSONL audit log."""
    path = Path(log_path)
    if not path.exists():
        return {
            "valid": True,
            "total_entries": 0,
            "error": None,
            "last_hash": GENESIS_HASH,
        }

    expected_prev = GENESIS_HASH
    count = 0

    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            if not raw_line.strip():
                continue

            try:
                entry = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                return {
                    "valid": False,
                    "total_entries": count,
                    "error": f"Line {line_no}: invalid JSON ({exc.msg})",
                    "last_hash": expected_prev,
                }

            if not isinstance(entry, dict):
                return {
                    "valid": False,
                    "total_entries": count,
                    "error": f"Line {line_no}: entry must be a JSON object",
                    "last_hash": expected_prev,
                }

            prev_hash = entry.get("prev_hash")
            entry_hash = entry.get("entry_hash")
            if not isinstance(prev_hash, str) or not isinstance(entry_hash, str):
                return {
                    "valid": False,
                    "total_entries": count,
                    "error": f"Line {line_no}: missing or non-string prev_hash/entry_hash",
                    "last_hash": expected_prev,
                }

            if prev_hash != expected_prev:
                return {
                    "valid": False,
                    "total_entries": count,
                    "error": f"Line {line_no}: prev_hash mismatch (expected {expected_prev}, got {prev_hash})",
                    "last_hash": expected_prev,
                }

            computed_hash = compute_entry_hash(entry)
            if computed_hash != entry_hash:
                return {
                    "valid": False,
                    "total_entries": count,
                    "error": f"Line {line_no}: entry_hash mismatch (expected {computed_hash}, got {entry_hash})",
                    "last_hash": expected_prev,
                }

            expected_prev = entry_hash
            count += 1

    return {
        "valid": True,
        "total_entries": count,
        "error": None,
        "last_hash": expected_prev,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify hash-chained audit log integrity.")
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify SHA-256 hash chain integrity of the audit JSONL file.",
    )
    parser.add_argument(
        "--log-path",
        default=os.getenv("AUDIT_LOG_PATH", "agent/data/audit.jsonl"),
        help="Path to the audit JSONL file (default: AUDIT_LOG_PATH or agent/data/audit.jsonl).",
    )
    args = parser.parse_args(argv)

    if not args.verify:
        parser.print_help()
        return 2

    result = verify_integrity(Path(args.log_path))
    print(json.dumps(result, indent=2))
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
