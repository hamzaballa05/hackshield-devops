# Zero-Trust Secret Hygiene, Entra Bearer Readiness, and Bounded Retry

Hardening controls in the Python ticket orchestrator (`agent/src/`) to prevent credential leakage in logs and audit trails, prepare keyless Microsoft Entra / Managed Identity authentication, and recover cleanly from transient pipeline failures without infinite retry loops.

## 1. Secret Redaction in Logs, Tracebacks, and Audit Trails (E5)

Module: `agent/src/security.py`

- `collect_secret_values(settings)` collects every non-empty configured credential (`ADO_PAT`, `ADO_BEARER_TOKEN`, `OPENAI_API_KEY`) plus the Base64-encoded HTTP Basic Auth representation of `:<ADO_PAT>`, ordered longest-first to avoid partial replacement remnants.
- `SecretRedactingFilter(logging.Filter)` is installed at startup (`_install_secret_redaction`) on the root logger, the `hssasbi-agent` logger, and every attached handler. It scrubs:
  - `record.msg` (raw log message)
  - `record.args` (positional tuple args and mapping dict args)
  - `record.exc_text` and formatted `record.exc_info` stack traces
  - `record.stack_info`
- `redact_text(text, secrets)` also sanitizes exception text and healthcheck details before writing to `audit.jsonl` or posting error feedback to Azure Boards work items.

## 2. Startup Hygiene Checks

Executed automatically in `main()` via `_run_startup_security_checks(settings, audit)`:

### 2.1 `.env` File Permission Guard (`0600`)
- `AgentSettings.from_env()` records the exact `.env` file path loaded in `loaded_env_file`.
- On POSIX hosts, `check_env_file_permissions(env_path)` inspects `(stat.S_IMODE(st_mode) & 0o077)`.
- If group or world read/write/execute bits are set (for example `0644`), the agent logs a warning recommending `chmod 600 <path>` and writes a `security_env_perm_warning` entry to `audit.jsonl`. Mode `0600` or `0400` passes silently.

### 2.2 PAT Expiration Governance
- Optional environment variables:
  - `ADO_PAT_EXPIRES_AT`: `YYYY-MM-DD` or ISO-8601 UTC timestamp (e.g. `2026-06-30` or `2026-06-30T18:00:00Z`).
  - `ADO_PAT_WARN_DAYS`: warning lead time in days (default `7`, minimum `1`).
- When `ADO_AUTH_MODE=pat` and `ADO_PAT_EXPIRES_AT` is configured, `check_pat_expiration()` classifies the token as `expired`, `expiring_soon`, `invalid_format`, or valid (`None`).
- Non-valid results trigger a startup warning and a `security_pat_expiry_alert` audit event with `severity` and remediation guidance.

## 3. Microsoft Entra / Managed Identity Readiness (`ADO_AUTH_MODE`)

`AzureDevOpsClient` supports two authentication modes controlled by `ADO_AUTH_MODE`:

| `ADO_AUTH_MODE` | Required Variable | HTTP Authorization Header | Intended Usage |
| :--- | :--- | :--- | :--- |
| `pat` (default) | `ADO_PAT` | `Basic <base64(:ADO_PAT)>` | Local workstation / hackathon lab |
| `bearer` | `ADO_BEARER_TOKEN` | `Bearer <ADO_BEARER_TOKEN>` | Production with Entra ID / Managed Identity |

Invalid values for `ADO_AUTH_MODE` fail fast via Pydantic `Literal["pat", "bearer"]` validation. Missing credentials for the active mode exit immediately with code `1`.

### Production Migration Path (Keyless Entra ID)
1. Assign a User-Assigned or System-Assigned Managed Identity to the host running the agent (Azure VM, Container Apps, or AKS Workload Identity) and grant it the required Azure DevOps project permissions.
2. Obtain short-lived Azure DevOps resource tokens (`499b84ac-1321-427f-aa17-267ca6975798/.default`) via Azure Instance Metadata Service (IMDS) or `DefaultAzureCredential`.
3. Inject the token into `ADO_BEARER_TOKEN` and set `ADO_AUTH_MODE=bearer` with no static PAT stored on disk.

## 4. Bounded Pipeline Retry

Controlled by:
- `MAX_PIPELINE_RETRIES` (default `1`, allowed range `0..2`)
- `PIPELINE_RETRY_DELAY_SEC` (default `2` in code, `5` recommended in `.env.example`, minimum `0`)

Behavior in `TicketOrchestrator._handle_deploy`:
1. On a retryable `PipelineExecutionError` (see [auto-rollback, section 2.4](auto-rollback.md#24-when-a-vm-may-remain)), if `attempt < max_pipeline_retries`:
   - Logs a warning with the redacted error string.
   - Emits `pipeline_retry_scheduled` to `audit.jsonl` (including `attempt`, `max_retries`, `previous_run_id`, `rolled_back`, and redacted `error`).
   - Waits `pipeline_retry_delay_sec` via injectable `retry_sleep_fn` and triggers one retry.
2. If the retry succeeds, normal post-deploy healthcheck and strict `FRONT_URL` / `API_URL` publication proceed.
3. If retries are exhausted, the ticket transitions to terminal `failed` or `rolled_back` for the current content hash, preventing infinite retry loops or quota churn on subsequent polling cycles.
4. Setting `MAX_PIPELINE_RETRIES=0` disables retries completely (strictly one attempt).

## 5. Verification

Run the full agent test suite (existing 28 tests + 12 zero-trust and bounded-retry tests):

```bash
~/.venvs/hssasbi-agent/bin/python -m pytest agent/tests -v
```

Covered scenarios in `agent/tests/test_zero_trust.py`:
- Log redaction of raw `ADO_PAT`, `OPENAI_API_KEY`, `ADO_BEARER_TOKEN`, and Base64 Basic Auth across messages, tuple/dict args, and exception tracebacks.
- Redaction of secrets inside `audit.jsonl` error records and Azure Boards failure comments.
- POSIX `.env` mode validation (`0644` warns with `chmod 600`; `0600` and `0400` pass).
- PAT expiration classification (`expired`, `expiring_soon`, valid, `invalid_format`).
- `AzureDevOpsClient` `Basic` vs `Bearer` header selection and startup credential enforcement.
- Bounded retry recovery on transient error, bounded cap on persistent error, and zero-retry mode.
