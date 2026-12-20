from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, Query, Request
from fastapi.responses import FileResponse, JSONResponse

# Azure Retail baseline (Germany West Central, Pay-As-You-Go Linux):
# Standard_D2als_v6 (~0.078 EUR/h) + Standard_LRS 30GB OS disk (~0.003 EUR/h) + Static IP (~0.005 EUR/h)
AZURE_HOURLY_EUR_PER_APP = 0.086
AZURE_MONTHLY_EUR_PER_APP = round(AZURE_HOURLY_EUR_PER_APP * 730, 2)

# DeepSeek Flash approximate token pricing (USD per 1M tokens)
LLM_INPUT_USD_PER_1M = 0.14
LLM_OUTPUT_USD_PER_1M = 0.28
VCPUS_PER_VM = 2

GENESIS_HASH = "0" * 64
ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})
DEFAULT_DB_PATH = Path("agent/data/agent_state.db")
DEFAULT_AUDIT_PATH = Path("agent/data/audit.jsonl")
DEFAULT_MAX_ACTIVE_VMS = 2
STATIC_DIR = Path(__file__).resolve().parent / "static"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def validate_loopback_host(host: str) -> str:
    """Ensure the dashboard server binds exclusively to a local loopback interface."""
    normalized = host.strip().lower()
    if normalized not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"Dashboard host must be loopback ({sorted(ALLOWED_LOOPBACK_HOSTS)}), got: {host!r}"
        )
    return normalized


def compute_entry_hash(entry: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hash for an audit log entry excluding entry_hash."""
    payload = {k: v for k, v in entry.items() if k != "entry_hash"}
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _builtin_verify_integrity(log_path: Path) -> dict[str, Any]:
    """Verify sequential SHA-256 hash-chain integrity across an audit JSONL file."""
    if not log_path.exists():
        return {
            "valid": True,
            "total_entries": 0,
            "error": None,
            "last_hash": GENESIS_HASH,
        }

    expected_prev = GENESIS_HASH
    total_entries = 0

    try:
        with log_path.open("r", encoding="utf-8") as fh:
            for line_num, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError as exc:
                    return {
                        "valid": False,
                        "total_entries": total_entries,
                        "error": f"Line {line_num}: invalid JSON ({exc.msg})",
                        "last_hash": expected_prev,
                    }

                if not isinstance(entry, dict):
                    return {
                        "valid": False,
                        "total_entries": total_entries,
                        "error": f"Line {line_num}: expected JSON object",
                        "last_hash": expected_prev,
                    }

                prev_hash = entry.get("prev_hash")
                if prev_hash != expected_prev:
                    return {
                        "valid": False,
                        "total_entries": total_entries,
                        "error": f"Line {line_num}: prev_hash mismatch",
                        "last_hash": expected_prev,
                    }

                recorded_hash = entry.get("entry_hash")
                computed_hash = compute_entry_hash(entry)
                if not isinstance(recorded_hash, str) or recorded_hash != computed_hash:
                    return {
                        "valid": False,
                        "total_entries": total_entries,
                        "error": f"Line {line_num}: entry_hash mismatch",
                        "last_hash": expected_prev,
                    }

                expected_prev = recorded_hash
                total_entries += 1
    except OSError as exc:
        return {
            "valid": False,
            "total_entries": total_entries,
            "error": f"Unable to read audit log: {exc}",
            "last_hash": expected_prev,
        }

    return {
        "valid": True,
        "total_entries": total_entries,
        "error": None,
        "last_hash": expected_prev,
    }


def verify_integrity(log_path: Path) -> dict[str, Any]:
    """Delegate to agent.src.audit.verify_integrity when available, else use built-in verifier."""
    try:
        from agent.src.audit import verify_integrity as agent_verify_integrity  # type: ignore[attr-defined]
    except (ImportError, AttributeError):
        return _builtin_verify_integrity(log_path)
    return agent_verify_integrity(log_path)


def estimate_llm_cost_usd(prompt_tokens: int, completion_tokens: int) -> float:
    cost = (prompt_tokens / 1_000_000) * LLM_INPUT_USD_PER_1M + (
        completion_tokens / 1_000_000
    ) * LLM_OUTPUT_USD_PER_1M
    return round(cost, 6)


def _sqlite_readonly_uri(db_path: Path) -> str:
    """Build a strict SQLite read-only file URI (?mode=ro) safe on POSIX and Windows."""
    return f"{db_path.resolve().as_uri()}?mode=ro"


def _open_readonly_db(db_path: Path) -> sqlite3.Connection | None:
    """Open SQLite strictly in read-only URI mode; return None if the DB file does not exist."""
    if not db_path.exists() or not db_path.is_file():
        return None
    uri = _sqlite_readonly_uri(db_path)
    conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON;")
    return conn


def _read_state_snapshot(db_path: Path) -> tuple[bool, dict[str, Any]]:
    """Read tickets, deployments, and poll_metrics from SQLite without mutating state."""
    empty_state: dict[str, Any] = {
        "checks_total": 0,
        "cache_hits": 0,
        "llm_calls_total": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "deployments": [],
        "tickets": [],
    }

    conn: sqlite3.Connection | None = None
    try:
        conn = _open_readonly_db(db_path)
        if conn is None:
            return False, empty_state

        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }

        poll = {"checks_total": 0, "cache_hits": 0, "llm_calls_total": 0}
        if "poll_metrics" in tables:
            poll_row = conn.execute(
                "SELECT checks_total, cache_hits, llm_calls_total FROM poll_metrics WHERE id = 1"
            ).fetchone()
            if poll_row is not None:
                poll = dict(poll_row)

        prompt_tokens = 0
        completion_tokens = 0
        tickets: list[dict[str, Any]] = []
        if "tickets" in tables:
            tok_row = conn.execute(
                """
                SELECT COALESCE(SUM(prompt_tokens), 0) AS prompt_tokens,
                       COALESCE(SUM(completion_tokens), 0) AS completion_tokens
                FROM tickets
                """
            ).fetchone()
            if tok_row is not None:
                prompt_tokens = int(tok_row["prompt_tokens"])
                completion_tokens = int(tok_row["completion_tokens"])

            ticket_rows = conn.execute(
                """
                SELECT work_item_id, last_hash, status, app_name, pipeline_run_id,
                       front_url, api_url, llm_calls, prompt_tokens, completion_tokens, updated_at
                FROM tickets
                ORDER BY updated_at DESC
                LIMIT 100
                """
            ).fetchall()
            tickets = [dict(r) for r in ticket_rows]

        deployments: list[dict[str, Any]] = []
        if "deployments" in tables:
            dep_rows = conn.execute(
                """
                SELECT app_name, work_item_id, public_ip, front_url, api_url,
                       status, deployed_at, destroyed_at
                FROM deployments
                ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, deployed_at DESC
                """
            ).fetchall()
            deployments = [dict(r) for r in dep_rows]

        return True, {
            "checks_total": int(poll["checks_total"]),
            "cache_hits": int(poll["cache_hits"]),
            "llm_calls_total": int(poll["llm_calls_total"]),
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "deployments": deployments,
            "tickets": tickets,
        }
    except sqlite3.Error:
        return False, empty_state
    finally:
        if conn is not None:
            conn.close()


def _read_audit_entries(log_path: Path, limit: int) -> list[dict[str, Any]]:
    """Read the latest N entries from audit.jsonl in reverse chronological order."""
    if not log_path.exists() or not log_path.is_file():
        return []

    parsed: list[dict[str, Any]] = []
    try:
        with log_path.open("r", encoding="utf-8") as fh:
            for line_num, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    if isinstance(entry, dict):
                        parsed.append(entry)
                    else:
                        parsed.append(
                            {
                                "ts": None,
                                "event": "corrupt_entry",
                                "work_item_id": None,
                                "entry_hash": None,
                                "line": line_num,
                            }
                        )
                except json.JSONDecodeError:
                    parsed.append(
                        {
                            "ts": None,
                            "event": "corrupt_entry",
                            "work_item_id": None,
                            "entry_hash": None,
                            "line": line_num,
                        }
                    )
    except OSError:
        return []

    parsed.reverse()
    return parsed[:limit]


def _default_probe_health(url: str) -> dict[str, Any]:
    """Probe a single recorded /health endpoint with a strict 3-second timeout."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return {
            "ok": False,
            "status_code": None,
            "latency_ms": 0.0,
            "error": "invalid target url",
        }

    started = time.perf_counter()
    try:
        with httpx.Client(timeout=3.0, follow_redirects=False) as client:
            response = client.get(url)
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        return {
            "ok": 200 <= response.status_code < 300,
            "status_code": response.status_code,
            "latency_ms": elapsed_ms,
            "error": None if 200 <= response.status_code < 300 else f"HTTP {response.status_code}",
        }
    except httpx.HTTPError as exc:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        return {
            "ok": False,
            "status_code": None,
            "latency_ms": elapsed_ms,
            "error": exc.__class__.__name__,
        }


def _resolve_runtime_paths(
    db_path: Path | None,
    audit_path: Path | None,
    max_active_vms: int | None,
) -> tuple[Path, Path, int]:
    resolved_db = (
        Path(db_path)
        if db_path is not None
        else Path(os.getenv("STATE_DB_PATH", str(DEFAULT_DB_PATH)))
    )
    resolved_audit = (
        Path(audit_path)
        if audit_path is not None
        else Path(os.getenv("AUDIT_LOG_PATH", str(DEFAULT_AUDIT_PATH)))
    )
    if max_active_vms is not None:
        resolved_max_vms = max(1, int(max_active_vms))
    else:
        raw_vms = os.getenv("MAX_ACTIVE_VMS", str(DEFAULT_MAX_ACTIVE_VMS))
        try:
            resolved_max_vms = max(1, int(raw_vms))
        except ValueError:
            resolved_max_vms = DEFAULT_MAX_ACTIVE_VMS
    return resolved_db, resolved_audit, resolved_max_vms


def create_app(
    db_path: Path | None = None,
    audit_path: Path | None = None,
    max_active_vms: int | None = None,
    probe_fn: Callable[[str], dict[str, Any]] | None = None,
) -> FastAPI:
    """Create a strictly read-only local Mission Control FastAPI application."""
    state_db_path, audit_log_path, max_vms = _resolve_runtime_paths(
        db_path=db_path,
        audit_path=audit_path,
        max_active_vms=max_active_vms,
    )
    health_probe = probe_fn or _default_probe_health

    api = FastAPI(
        title="HackShield Mission Control (Read-Only)",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @api.middleware("http")
    async def add_security_headers(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @api.get("/")
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html", media_type="text/html; charset=utf-8")

    @api.get("/api/overview")
    def overview() -> JSONResponse:
        db_available, snapshot = _read_state_snapshot(state_db_path)
        deployments: list[dict[str, Any]] = snapshot["deployments"]
        active_deployments = [d for d in deployments if d.get("status") == "active"]
        active_vms = len(active_deployments)
        active_vcpus = active_vms * VCPUS_PER_VM
        max_vcpus = max_vms * VCPUS_PER_VM
        utilization_pct = round((active_vcpus / max_vcpus) * 100, 1) if max_vcpus > 0 else 0.0

        checks_total = snapshot["checks_total"]
        cache_hits = snapshot["cache_hits"]
        cache_hit_rate_pct = round((cache_hits / checks_total) * 100, 1) if checks_total else 0.0
        prompt_tokens = snapshot["prompt_tokens"]
        completion_tokens = snapshot["completion_tokens"]
        total_tokens = prompt_tokens + completion_tokens

        payload = {
            "quota": {
                "active_vms": active_vms,
                "max_active_vms": max_vms,
                "active_vcpus": active_vcpus,
                "max_vcpus": max_vcpus,
                "utilization_pct": utilization_pct,
            },
            "finops": {
                "hourly_eur": round(active_vms * AZURE_HOURLY_EUR_PER_APP, 3),
                "monthly_eur": round(active_vms * AZURE_HOURLY_EUR_PER_APP * 730, 2),
                "checks_total": checks_total,
                "cache_hits": cache_hits,
                "cache_hit_rate_pct": cache_hit_rate_pct,
                "llm_calls_total": snapshot["llm_calls_total"],
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": total_tokens,
                "estimated_llm_usd": estimate_llm_cost_usd(prompt_tokens, completion_tokens),
            },
            "deployments": deployments,
            "tickets": snapshot["tickets"],
            "audit_integrity": verify_integrity(audit_log_path),
            "db_available": db_available,
            "metadata": {
                "team": "equipe-hssasbi",
                "region": "germanywestcentral",
                "read_only": True,
                "bind_scope": "127.0.0.1",
            },
            "generated_at": _utc_now(),
        }
        return JSONResponse(content=payload)

    @api.get("/api/audit")
    def audit_stream(limit: int = Query(default=50, ge=1, le=500)) -> JSONResponse:
        entries = _read_audit_entries(audit_log_path, limit=limit)
        payload = {
            "entries": entries,
            "total_returned": len(entries),
            "limit": limit,
            "integrity": verify_integrity(audit_log_path),
            "generated_at": _utc_now(),
        }
        return JSONResponse(content=payload)

    @api.get("/api/health-probe")
    def probe_active_deployments() -> JSONResponse:
        # Targets come strictly from active deployments stored in read-only SQLite (zero SSRF).
        db_available, snapshot = _read_state_snapshot(state_db_path)
        active = [d for d in snapshot["deployments"] if d.get("status") == "active"]
        results: list[dict[str, Any]] = []

        for dep in active:
            raw_api_url = (dep.get("api_url") or "").strip()
            if not raw_api_url:
                results.append(
                    {
                        "app_name": dep["app_name"],
                        "work_item_id": dep["work_item_id"],
                        "target_url": None,
                        "ok": False,
                        "status_code": None,
                        "latency_ms": 0.0,
                        "error": "missing api_url",
                    }
                )
                continue

            target_url = f"{raw_api_url.rstrip('/')}/health"
            probe_result = health_probe(target_url)
            results.append(
                {
                    "app_name": dep["app_name"],
                    "work_item_id": dep["work_item_id"],
                    "target_url": target_url,
                    "ok": bool(probe_result.get("ok", False)),
                    "status_code": probe_result.get("status_code"),
                    "latency_ms": float(probe_result.get("latency_ms", 0.0)),
                    "error": probe_result.get("error"),
                }
            )

        payload = {
            "db_available": db_available,
            "total_active": len(active),
            "results": results,
            "checked_at": _utc_now(),
        }
        return JSONResponse(content=payload)

    return api


app = create_app()


if __name__ == "__main__":
    import uvicorn

    bind_host = validate_loopback_host(os.getenv("DASHBOARD_HOST", "127.0.0.1"))
    bind_port = int(os.getenv("DASHBOARD_PORT", "8088"))
    uvicorn.run("dashboard.app:app", host=bind_host, port=bind_port, reload=False)
