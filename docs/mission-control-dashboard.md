# Mission Control Read-Only Local Observability Dashboard (E7 + E3)

Local observability console for the HackShield autonomous DevOps agent (`equipe-hssasbi`, `germanywestcentral`). It provides live visibility into Azure vCPU quota usage, FinOps spend, SHA-256 cache efficiency, ticket lifecycle, active deployment `/health` latency, and cryptographic audit-chain verification without exposing any mutation capability or secret access.

## 1. Security Isolation Guarantees (E7)

The dashboard runs as an isolated, read-only local process with strict attack-surface minimization:

- **Loopback-only binding**: `dashboard/run_dashboard.sh` binds Uvicorn strictly to `127.0.0.1` (default port `8088`, overridable via `DASHBOARD_PORT`). `validate_loopback_host()` rejects any non-loopback host such as `0.0.0.0`.
- **Zero secret access**: `dashboard/app.py` never imports `python-dotenv`, never loads `.env`, and never reads `ADO_PAT`, `OPENAI_API_KEY`, or `ARM_*` variables. It only reads non-sensitive paths (`STATE_DB_PATH`, `AUDIT_LOG_PATH`, `MAX_ACTIVE_VMS`).
- **Read-only SQLite URI**: SQLite is opened exclusively with `sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)` plus `PRAGMA query_only = ON`. If `agent_state.db` does not exist yet, the API returns HTTP 200 with `db_available: false` and zeroed metrics without creating any file.
- **GET-only HTTP surface**: Only `GET /`, `GET /api/overview`, `GET /api/audit`, and `GET /api/health-probe` exist. Any `POST`, `PUT`, `PATCH`, or `DELETE` request returns HTTP `405 Method Not Allowed`.
- **Zero SSRF on health probing**: `GET /api/health-probe` ignores all user-supplied query parameters and probes only `api_url + "/health"` for deployments currently marked `status = 'active'` in the read-only SQLite database (3-second timeout, no redirect following).
- **Offline-ready UI**: `dashboard/static/index.html` is fully self-contained with zero external CDN dependencies and defensive headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on `/api/*`).

## 2. Cryptographic Audit Chain Verification (E3)

`dashboard/app.py` verifies `agent/data/audit.jsonl` against the canonical SHA-256 hash-chain contract:

- Genesis anchor: `GENESIS_HASH = "0" * 64`.
- Canonical hash: `compute_entry_hash(entry)` removes `entry_hash`, serializes with `json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")`, and computes SHA-256 hex digest.
- Delegated verifier: imports `agent.src.audit.verify_integrity` when present, and falls back to an identical built-in verifier returning `{"valid", "total_entries", "error", "last_hash"}`.
- UI badge: displays `AUDIT CHAIN: VERIFIED (<count>)` when intact, or switches to a red `AUDIT CHAIN: TAMPERED` badge plus an alert banner with the exact failing line and reason when any entry is modified or corrupted.

## 3. API Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/` | Serves the offline-ready Mission Control HTML interface. |
| `GET` | `/api/overview` | Returns quota gauge (`vCPU`, `VMs`, `%`), FinOps burn rate (`EUR/h`, `EUR/mo`, cache hit rate, tokens, `USD`), deployments, recent tickets, `audit_integrity`, and `db_available`. |
| `GET` | `/api/audit?limit=50` | Returns the latest `N` audit entries in reverse chronological order alongside the `integrity` verification result. |
| `GET` | `/api/health-probe` | Probes `/health` on active SQLite deployments only and returns HTTP status, reachability, and latency in milliseconds. |

## 4. Local Startup

Install dashboard dependencies in a dedicated virtualenv (or reuse an existing environment containing `fastapi`, `uvicorn`, and `httpx`):

```bash
python3 -m venv ~/.venvs/hssasbi-dashboard
~/.venvs/hssasbi-dashboard/bin/pip install -r dashboard/requirements.txt
```

Start the dashboard on loopback:

```bash
bash dashboard/run_dashboard.sh
```

Open `http://127.0.0.1:8088` in a local browser.

Optional non-secret environment variables:

- `DASHBOARD_PORT` (default `8088`)
- `STATE_DB_PATH` (default `agent/data/agent_state.db`)
- `AUDIT_LOG_PATH` (default `agent/data/audit.jsonl`)
- `MAX_ACTIVE_VMS` (default `2`)
- `DASHBOARD_VENV_PYTHON` (optional explicit Python binary path)

## 5. Verification

Run the automated test suite:

```bash
pytest dashboard/tests/test_dashboard.py -v
```

Covered assertions:

- Strict read-only SQLite URI (`?mode=ro`) and write rejection (`sqlite3.OperationalError`).
- Graceful empty state (`db_available: false`) when `agent_state.db` is absent.
- `405 Method Not Allowed` across all mutation HTTP verbs on every route.
- Exact FinOps calculations (`0.086 EUR/h`, `62.78 EUR/mo`, `85.7%` cache hit rate, token USD cost) and vCPU quota gauge (`2/4 vCPU`).
- SHA-256 hash-chain validation on intact logs and tamper detection on modified entries.
- SSRF prevention on `/api/health-probe` (ignores arbitrary query parameters, probes active SQLite targets only).
- Static E7 checks confirming zero secret references, zero `.env` loading, and strict loopback binding.
