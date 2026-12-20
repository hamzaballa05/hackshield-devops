from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from agent.src.state_db import StateDB
from dashboard.app import (
    AZURE_HOURLY_EUR_PER_APP,
    AZURE_MONTHLY_EUR_PER_APP,
    GENESIS_HASH,
    _open_readonly_db,
    _sqlite_readonly_uri,
    compute_entry_hash,
    create_app,
    estimate_llm_cost_usd,
    validate_loopback_host,
    verify_integrity,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _write_chained_audit_log(log_path: Path, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Write a valid SHA-256 hash-chained audit.jsonl matching the E3 contract."""
    prev_hash = GENESIS_HASH
    written: list[dict[str, Any]] = []
    with log_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            entry = dict(ev)
            entry["prev_hash"] = prev_hash
            entry["entry_hash"] = compute_entry_hash(entry)
            prev_hash = entry["entry_hash"]
            written.append(entry)
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return written


def _seed_state_db(db_path: Path) -> None:
    """Populate a realistic agent_state.db using the real StateDB schema."""
    db = StateDB(db_path)
    try:
        # 7 total checks, 6 cache hits -> 85.7% cache hit rate
        db.record_ticket_check(cache_hit=False)
        for _ in range(6):
            db.record_ticket_check(cache_hit=True)

        # Ticket #101: active deployment with LLM usage
        db.record_llm_usage(
            work_item_id=101,
            content_hash="hash-101",
            prompt_tokens=1200,
            completion_tokens=400,
        )
        db.upsert_ticket(
            work_item_id=101,
            last_hash="hash-101",
            status="deployed",
            app_name="app-alpha",
            pipeline_run_id=501,
            front_url="http://20.1.2.3:8080",
            api_url="http://20.1.2.3:8000",
        )
        db.mark_deployed(
            app_name="app-alpha",
            work_item_id=101,
            public_ip="20.1.2.3",
            front_url="http://20.1.2.3:8080",
            api_url="http://20.1.2.3:8000",
        )

        # Ticket #100: older deployment that was destroyed
        db.upsert_ticket(
            work_item_id=100,
            last_hash="hash-100",
            status="destroyed",
            app_name="app-legacy",
            pipeline_run_id=499,
            front_url="http://20.9.9.9:8080",
            api_url="http://20.9.9.9:8000",
        )
        db.mark_deployed(
            app_name="app-legacy",
            work_item_id=100,
            public_ip="20.9.9.9",
            front_url="http://20.9.9.9:8080",
            api_url="http://20.9.9.9:8000",
        )
        db.mark_destroyed("app-legacy")

        # Make ticket #101 explicitly newer than #100 for deterministic DESC ordering
        with db._conn:
            db._conn.execute(
                "UPDATE tickets SET updated_at = ? WHERE work_item_id = ?",
                ("2026-12-20T09:00:00+00:00", 100),
            )
            db._conn.execute(
                "UPDATE tickets SET updated_at = ? WHERE work_item_id = ?",
                ("2026-12-20T10:30:00+00:00", 101),
            )
    finally:
        db.close()


def test_readonly_sqlite_uri_and_write_rejection(tmp_path: Path) -> None:
    db_path = tmp_path / "agent_state.db"
    _seed_state_db(db_path)

    uri = _sqlite_readonly_uri(db_path)
    assert uri.startswith("file:")
    assert uri.endswith("?mode=ro")

    conn = _open_readonly_db(db_path)
    assert conn is not None
    try:
        # Reading succeeds
        count = conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0]
        assert count == 2

        # Any write attempt MUST fail because SQLite is opened strictly read-only
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("DELETE FROM tickets")
    finally:
        conn.close()


def test_missing_db_returns_200_with_clean_empty_state(tmp_path: Path) -> None:
    missing_db = tmp_path / "does_not_exist.db"
    missing_audit = tmp_path / "does_not_exist.jsonl"
    app = create_app(db_path=missing_db, audit_path=missing_audit, max_active_vms=2)

    with TestClient(app) as client:
        res = client.get("/api/overview")
        assert res.status_code == 200
        body = res.json()
        assert body["db_available"] is False
        assert body["quota"] == {
            "active_vms": 0,
            "max_active_vms": 2,
            "active_vcpus": 0,
            "max_vcpus": 4,
            "utilization_pct": 0.0,
        }
        assert body["finops"]["hourly_eur"] == 0.0
        assert body["finops"]["monthly_eur"] == 0.0
        assert body["finops"]["checks_total"] == 0
        assert body["finops"]["total_tokens"] == 0
        assert body["deployments"] == []
        assert body["tickets"] == []
        assert body["audit_integrity"]["valid"] is True
        assert body["audit_integrity"]["total_entries"] == 0
        assert not missing_db.exists()


@pytest.mark.parametrize(
    "method,path",
    [
        ("POST", "/"),
        ("DELETE", "/"),
        ("POST", "/api/overview"),
        ("PUT", "/api/overview"),
        ("PATCH", "/api/overview"),
        ("DELETE", "/api/overview"),
        ("POST", "/api/audit"),
        ("DELETE", "/api/audit"),
        ("POST", "/api/health-probe"),
        ("PUT", "/api/health-probe"),
    ],
)
def test_zero_mutation_routes_return_405(tmp_path: Path, method: str, path: str) -> None:
    app = create_app(db_path=tmp_path / "missing.db", audit_path=tmp_path / "missing.jsonl")
    with TestClient(app) as client:
        res = client.request(method, path)
        assert res.status_code == 405


def test_overview_metrics_quota_finops_tickets_and_deployments(tmp_path: Path) -> None:
    db_path = tmp_path / "agent_state.db"
    audit_path = tmp_path / "audit.jsonl"
    _seed_state_db(db_path)
    _write_chained_audit_log(
        audit_path,
        [
            {"ts": "2026-12-20T10:00:00+00:00", "event": "ticket_detected", "work_item_id": 101},
            {"ts": "2026-12-20T10:05:00+00:00", "event": "pipeline_succeeded", "work_item_id": 101},
        ],
    )

    app = create_app(db_path=db_path, audit_path=audit_path, max_active_vms=2)
    with TestClient(app) as client:
        res = client.get("/api/overview")
        assert res.status_code == 200
        body = res.json()

        assert body["db_available"] is True
        assert body["quota"] == {
            "active_vms": 1,
            "max_active_vms": 2,
            "active_vcpus": 2,
            "max_vcpus": 4,
            "utilization_pct": 50.0,
        }

        finops = body["finops"]
        assert finops["hourly_eur"] == AZURE_HOURLY_EUR_PER_APP
        assert finops["monthly_eur"] == AZURE_MONTHLY_EUR_PER_APP
        assert finops["checks_total"] == 7
        assert finops["cache_hits"] == 6
        assert finops["cache_hit_rate_pct"] == 85.7
        assert finops["llm_calls_total"] == 1
        assert finops["prompt_tokens"] == 1200
        assert finops["completion_tokens"] == 400
        assert finops["total_tokens"] == 1600
        assert finops["estimated_llm_usd"] == estimate_llm_cost_usd(1200, 400)

        # Active deployment listed before destroyed deployment
        deps = body["deployments"]
        assert len(deps) == 2
        assert deps[0]["app_name"] == "app-alpha"
        assert deps[0]["status"] == "active"
        assert deps[1]["app_name"] == "app-legacy"
        assert deps[1]["status"] == "destroyed"

        # Tickets ordered by updated_at DESC
        tickets = body["tickets"]
        assert [t["work_item_id"] for t in tickets] == [101, 100]

        assert body["audit_integrity"]["valid"] is True
        assert body["audit_integrity"]["total_entries"] == 2
        assert body["generated_at"]


def test_audit_chain_integrity_valid_and_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "agent_state.db"
    audit_path = tmp_path / "audit.jsonl"
    _seed_state_db(db_path)

    written = _write_chained_audit_log(
        audit_path,
        [
            {"ts": "2026-12-20T10:00:00+00:00", "event": "agent_started", "work_item_id": None},
            {"ts": "2026-12-20T10:01:00+00:00", "event": "deploy_triggered", "work_item_id": 101},
            {"ts": "2026-12-20T10:02:00+00:00", "event": "healthcheck_ok", "work_item_id": 101},
        ],
    )

    # 1. Valid chain
    direct = verify_integrity(audit_path)
    assert direct["valid"] is True
    assert direct["total_entries"] == 3
    assert direct["error"] is None
    assert direct["last_hash"] == written[-1]["entry_hash"]

    app = create_app(db_path=db_path, audit_path=audit_path)
    with TestClient(app) as client:
        audit_res = client.get("/api/audit?limit=2")
        assert audit_res.status_code == 200
        audit_body = audit_res.json()
        assert audit_body["integrity"]["valid"] is True
        assert audit_body["total_returned"] == 2
        # Reverse chronological order (newest first)
        assert [e["event"] for e in audit_body["entries"]] == ["healthcheck_ok", "deploy_triggered"]

        # 2. Tamper line 2 in-place (modify event without recomputing hash)
        lines = audit_path.read_text(encoding="utf-8").splitlines()
        tampered_obj = json.loads(lines[1])
        tampered_obj["event"] = "deploy_tampered"
        lines[1] = json.dumps(tampered_obj)
        audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        overview_res = client.get("/api/overview")
        assert overview_res.status_code == 200
        integrity = overview_res.json()["audit_integrity"]
        assert integrity["valid"] is False
        assert integrity["error"] is not None
        assert "Line 2" in integrity["error"]


def test_health_probe_only_targets_active_sqlite_deployments_no_ssrf(tmp_path: Path) -> None:
    db_path = tmp_path / "agent_state.db"
    audit_path = tmp_path / "audit.jsonl"
    _seed_state_db(db_path)

    probed_urls: list[str] = []

    def fake_probe(url: str) -> dict[str, Any]:
        probed_urls.append(url)
        return {"ok": True, "status_code": 200, "latency_ms": 14.2, "error": None}

    app = create_app(db_path=db_path, audit_path=audit_path, probe_fn=fake_probe)
    with TestClient(app) as client:
        # Attempt SSRF via query parameters: must be completely ignored
        res = client.get(
            "/api/health-probe",
            params={
                "url": "http://169.254.169.254/latest/meta-data/",
                "target": "http://127.0.0.1:22/",
            },
        )
        assert res.status_code == 200
        body = res.json()

        assert body["total_active"] == 1
        assert probed_urls == ["http://20.1.2.3:8000/health"]
        assert len(body["results"]) == 1
        assert body["results"][0]["app_name"] == "app-alpha"
        assert body["results"][0]["ok"] is True
        assert body["results"][0]["status_code"] == 200
        assert body["results"][0]["latency_ms"] == 14.2


def test_e7_static_security_guarantees() -> None:
    app_source = (REPO_ROOT / "dashboard" / "app.py").read_text(encoding="utf-8")
    for forbidden in (
        "dotenv",
        "load_dotenv",
        "ADO_PAT",
        "OPENAI_API_KEY",
        "ARM_CLIENT_SECRET",
        "ARM_SUBSCRIPTION_ID",
        "ARM_TENANT_ID",
        "ARM_CLIENT_ID",
    ):
        assert forbidden not in app_source, f"Forbidden secret/loader reference in app.py: {forbidden}"

    runner_source = (REPO_ROOT / "dashboard" / "run_dashboard.sh").read_text(encoding="utf-8")
    assert "--host 127.0.0.1" in runner_source
    assert "0.0.0.0" not in runner_source.replace("# Strictly loopback-only read-only dashboard: never load any secret file or bind 0.0.0.0.", "")
    assert ".env" not in runner_source
    assert "load_dotenv" not in runner_source

    # Loopback host validator rejects external bindings
    assert validate_loopback_host("127.0.0.1") == "127.0.0.1"
    assert validate_loopback_host("localhost") == "localhost"
    with pytest.raises(ValueError):
        validate_loopback_host("0.0.0.0")
    with pytest.raises(ValueError):
        validate_loopback_host("192.168.1.10")


def test_index_html_serves_offline_mission_control_ui(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "missing.db", audit_path=tmp_path / "missing.jsonl")
    with TestClient(app) as client:
        res = client.get("/")
        assert res.status_code == 200
        assert "text/html" in res.headers["content-type"]
        html = res.text

        assert "Mission Control" in html
        assert "audit-integrity-badge" in html
        assert "Azure Quota Gauge" in html
        assert "Cloud FinOps Burn Rate" in html
        assert "AI Cache Efficiency" in html
        assert "AI Token Spend" in html
        assert "Probe Now" in html
        assert "/api/overview" in html
        assert "/api/audit" in html
        assert "/api/health-probe" in html
        # Offline-first: zero external CDN links
        assert "https://cdn." not in html
        assert "unpkg.com" not in html
        assert "fonts.googleapis.com" not in html


def test_audit_broken_prev_hash_and_corrupt_json_handled_gracefully(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    # Entry with bad prev_hash even though entry_hash matches payload
    bad_link = {"ts": "2026-12-20T10:00:00+00:00", "event": "boot", "work_item_id": None, "prev_hash": "f" * 64}
    bad_link["entry_hash"] = compute_entry_hash(bad_link)
    audit_path.write_text(json.dumps(bad_link) + "\n", encoding="utf-8")

    result = verify_integrity(audit_path)
    assert result["valid"] is False
    assert "prev_hash mismatch" in (result["error"] or "")

    # Corrupt JSON line must not crash /api/audit
    audit_path.write_text("{not-valid-json\n", encoding="utf-8")
    app = create_app(db_path=tmp_path / "missing.db", audit_path=audit_path)
    with TestClient(app) as client:
        res = client.get("/api/audit")
        assert res.status_code == 200
        body = res.json()
        assert body["integrity"]["valid"] is False
        assert "invalid JSON" in (body["integrity"]["error"] or "")
        assert body["entries"][0]["event"] == "corrupt_entry"


def test_security_headers_and_empty_sqlite_file(tmp_path: Path) -> None:
    empty_db = tmp_path / "empty.db"
    empty_db.write_bytes(b"")
    app = create_app(db_path=empty_db, audit_path=tmp_path / "missing.jsonl")

    with TestClient(app) as client:
        res = client.get("/api/overview")
        assert res.status_code == 200
        assert res.headers["x-content-type-options"] == "nosniff"
        assert res.headers["x-frame-options"] == "DENY"
        assert res.headers["referrer-policy"] == "no-referrer"
        assert res.headers["cache-control"] == "no-store"
        body = res.json()
        assert body["quota"]["active_vms"] == 0
        assert body["tickets"] == []

