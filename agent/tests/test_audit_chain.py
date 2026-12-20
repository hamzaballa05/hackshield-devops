import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from agent.src.audit import GENESIS_HASH, AuditLogger, compute_entry_hash, verify_integrity


def test_empty_and_nonexistent_log_verify_valid(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.jsonl"
    result_missing = verify_integrity(missing)
    assert result_missing == {
        "valid": True,
        "total_entries": 0,
        "error": None,
        "last_hash": GENESIS_HASH,
    }

    empty = tmp_path / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    assert verify_integrity(empty) == {
        "valid": True,
        "total_entries": 0,
        "error": None,
        "last_hash": GENESIS_HASH,
    }

    whitespace = tmp_path / "whitespace.jsonl"
    whitespace.write_text("\n   \n\t\n", encoding="utf-8")
    assert verify_integrity(whitespace) == {
        "valid": True,
        "total_entries": 0,
        "error": None,
        "last_hash": GENESIS_HASH,
    }


def test_compute_entry_hash_is_canonical_and_excludes_entry_hash() -> None:
    entry_a = {
        "ts": "2026-01-01T00:00:00+00:00",
        "event": "deploy",
        "work_item_id": 42,
        "prev_hash": GENESIS_HASH,
        "app_name": "app-alpha",
        "team": "equipe-finance",
    }
    entry_b = {
        "team": "equipe-finance",
        "app_name": "app-alpha",
        "prev_hash": GENESIS_HASH,
        "work_item_id": 42,
        "event": "deploy",
        "ts": "2026-01-01T00:00:00+00:00",
        "entry_hash": "ignored-value",
    }
    hash_a = compute_entry_hash(entry_a)
    hash_b = compute_entry_hash(entry_b)
    assert hash_a == hash_b
    assert len(hash_a) == 64
    assert all(ch in "0123456789abcdef" for ch in hash_a)


def test_multi_entry_chain_links_and_verifies(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path)

    e1 = logger.log("llm_extracted", work_item_id=101, app_name="inv-compta", region="germanywestcentral")
    e2 = logger.log("deployment_succeeded", work_item_id=101, app_name="inv-compta", duration_sec=140)
    e3 = logger.log("app_destroyed", work_item_id=102, app_name="inv-compta", note="nettoyage equipe")

    assert e1["prev_hash"] == GENESIS_HASH
    assert e2["prev_hash"] == e1["entry_hash"]
    assert e3["prev_hash"] == e2["entry_hash"]

    for entry in (e1, e2, e3):
        assert entry["entry_hash"] == compute_entry_hash(entry)

    result = verify_integrity(log_path)
    assert result == {
        "valid": True,
        "total_entries": 3,
        "error": None,
        "last_hash": e3["entry_hash"],
    }


def test_restart_continuity_preserves_hash_chain(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"

    first_logger = AuditLogger(log_path)
    e1 = first_logger.log("ticket_received", work_item_id=1)
    e2 = first_logger.log("llm_extracted", work_item_id=1, tokens=200)

    second_logger = AuditLogger(log_path)
    e3 = second_logger.log("deployment_succeeded", work_item_id=1, app_name="app-one")
    e4 = second_logger.log("app_destroyed", work_item_id=2, app_name="app-one")

    assert e3["prev_hash"] == e2["entry_hash"]
    assert e4["prev_hash"] == e3["entry_hash"]
    assert e1["prev_hash"] == GENESIS_HASH

    result = verify_integrity(log_path)
    assert result == {
        "valid": True,
        "total_entries": 4,
        "error": None,
        "last_hash": e4["entry_hash"],
    }


def test_tampering_middle_entry_is_detected(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path)
    logger.log("event_one", work_item_id=1, app_name="app-a")
    logger.log("event_two", work_item_id=2, app_name="app-b")
    logger.log("event_three", work_item_id=3, app_name="app-c")

    lines = log_path.read_text(encoding="utf-8").splitlines()
    middle = json.loads(lines[1])
    middle["app_name"] = "app-tampered"
    lines[1] = json.dumps(middle, ensure_ascii=False)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = verify_integrity(log_path)
    assert result["valid"] is False
    assert result["error"] is not None
    assert "2" in result["error"]

    # Even if an attacker recomputes line 2's entry_hash, line 3's prev_hash breaks the chain.
    middle["entry_hash"] = compute_entry_hash(middle)
    lines[1] = json.dumps(middle, ensure_ascii=False)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result_rehashed = verify_integrity(log_path)
    assert result_rehashed["valid"] is False
    assert result_rehashed["error"] is not None
    assert "3" in result_rehashed["error"]


def test_deletion_and_reordering_are_detected(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path)
    logger.log("first", work_item_id=1)
    logger.log("second", work_item_id=2)
    logger.log("third", work_item_id=3)
    original_lines = log_path.read_text(encoding="utf-8").splitlines()

    # Delete line 1
    deleted_first = tmp_path / "deleted_first.jsonl"
    deleted_first.write_text("\n".join(original_lines[1:]) + "\n", encoding="utf-8")
    res_del = verify_integrity(deleted_first)
    assert res_del["valid"] is False
    assert res_del["error"] is not None

    # Delete middle line
    deleted_middle = tmp_path / "deleted_middle.jsonl"
    deleted_middle.write_text(
        "\n".join([original_lines[0], original_lines[2]]) + "\n",
        encoding="utf-8",
    )
    res_mid = verify_integrity(deleted_middle)
    assert res_mid["valid"] is False
    assert res_mid["error"] is not None

    # Swap lines 1 and 2
    swapped = tmp_path / "swapped.jsonl"
    swapped.write_text(
        "\n".join([original_lines[1], original_lines[0], original_lines[2]]) + "\n",
        encoding="utf-8",
    )
    res_swap = verify_integrity(swapped)
    assert res_swap["valid"] is False
    assert res_swap["error"] is not None


def test_truncated_corrupted_and_malformed_lines_are_detected(tmp_path: Path) -> None:
    log_path = tmp_path / "corrupt.jsonl"
    logger = AuditLogger(log_path)
    logger.log("ok_one", work_item_id=1)
    logger.log("ok_two", work_item_id=2)

    with log_path.open("a", encoding="utf-8") as fh:
        fh.write('{"ts": "2026-01-01", "event": "truncated"\n')

    res_corrupt = verify_integrity(log_path)
    assert res_corrupt["valid"] is False
    assert res_corrupt["error"] is not None
    assert "3" in res_corrupt["error"]

    missing_hashes = tmp_path / "missing_hashes.jsonl"
    missing_hashes.write_text('{"ts": "2026-01-01", "event": "legacy"}\n', encoding="utf-8")
    res_missing = verify_integrity(missing_hashes)
    assert res_missing["valid"] is False
    assert res_missing["error"] is not None

    non_dict = tmp_path / "non_dict.jsonl"
    non_dict.write_text("[1, 2, 3]\n", encoding="utf-8")
    res_non_dict = verify_integrity(non_dict)
    assert res_non_dict["valid"] is False
    assert res_non_dict["error"] is not None


def test_file_permissions_enforced_0600_and_chmod_errors_safe(tmp_path: Path, monkeypatch) -> None:
    if os.name == "posix" and Path("/tmp").is_dir():
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp_dir:
            posix_log = Path(tmp_dir) / "audit.jsonl"
            logger = AuditLogger(posix_log)
            logger.log("perm_test", work_item_id=1)
            assert stat.S_IMODE(posix_log.stat().st_mode) == 0o600

            # Loosen mode and confirm re-init restores 0600
            os.chmod(posix_log, 0o644)
            AuditLogger(posix_log)
            assert stat.S_IMODE(posix_log.stat().st_mode) == 0o600

    chmod_calls: list[tuple[Path, int]] = []

    def tracking_chmod(path: Path | str, mode: int) -> None:
        chmod_calls.append((Path(path), mode))

    monkeypatch.setattr(os, "chmod", tracking_chmod)
    log_path = tmp_path / "tracked.jsonl"
    logger = AuditLogger(log_path)
    logger.log("tracked_event", work_item_id=5)
    assert any(p == log_path and m == 0o600 for p, m in chmod_calls)

    def failing_chmod(path: Path | str, mode: int) -> None:
        raise OSError("chmod not supported on filesystem")

    monkeypatch.setattr(os, "chmod", failing_chmod)
    resilient = AuditLogger(log_path)
    entry = resilient.log("still_works", work_item_id=6)
    assert entry["event"] == "still_works"
    assert verify_integrity(log_path)["valid"] is True


def test_cli_verify_exits_0_on_valid_and_1_on_tampered(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    log_path = tmp_path / "cli_audit.jsonl"
    logger = AuditLogger(log_path)
    logger.log("deploy_started", work_item_id=10, app_name="demo-app")
    logger.log("deploy_finished", work_item_id=10, app_name="demo-app")

    valid_proc = subprocess.run(
        [sys.executable, "-m", "agent.src.audit", "--verify", "--log-path", str(log_path)],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert valid_proc.returncode == 0
    valid_payload = json.loads(valid_proc.stdout)
    assert valid_payload["valid"] is True
    assert valid_payload["total_entries"] == 2
    assert valid_payload["error"] is None

    # Tamper with the first entry
    lines = log_path.read_text(encoding="utf-8").splitlines()
    first = json.loads(lines[0])
    first["app_name"] = "forged-app"
    lines[0] = json.dumps(first, ensure_ascii=False)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    tampered_proc = subprocess.run(
        [sys.executable, "-m", "agent.src.audit", "--verify", "--log-path", str(log_path)],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert tampered_proc.returncode == 1
    tampered_payload = json.loads(tampered_proc.stdout)
    assert tampered_payload["valid"] is False
    assert tampered_payload["error"] is not None
