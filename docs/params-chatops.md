# Optional Ticket Parameters and Zero-Token ChatOps (Phase 2 - Feature 4/8)

Extends ticket interactivity with safe optional parameters (`environment`, `ttl_hours`) and deterministic slash-command ChatOps (`/status`, `/health`, `/destroy`, `/help`) while keeping all Phase 1 mandatory fields and security locks intact.

## 1. Backward-Compatible Parameter Contract

### Mandatory Fields (Unchanged)
Every deployment ticket still requires:
- `app_name` (3 to 24 lowercase alphanumeric/hyphen slug)
- `region` (`germanywestcentral` or accepted aliases)
- `team` (FinOps ownership tag)

### Optional Parameters
- `environment`: `dev`, `staging`, or `prod` (default: `prod`).
  - Propagated end-to-end: Azure Boards ticket -> `guardrails.py` -> `azure-pipelines.yml` -> Terraform FinOps tag (`environment = var.environment`) + Ansible (`app_env` rendered into `frontend/config.js`).
  - Accepts human aliases (`development`, `developpement`, `preprod`, `recette`, `production`) and rejects unknown or hazardous strings.
- `ttl_hours`: optional integer between `1` and `72` (default: `null`).
  - Safe by default: when omitted (`null`), `expires_at` stays `NULL` in SQLite and the VM is never automatically destroyed.
  - When explicitly set, `StateDB` stores `expires_at` and the orchestrator's FinOps TTL sweeper automatically triggers `terraform destroy` once expired, freeing 2 vCPU and commenting on the ticket.

### Security Policy Locks
- `expose_api_port_8000` remains hardcoded to `false` in `azure-pipelines.yml` and is never exposed to untrusted tickets (Nginx `:80` reverse-proxy only).
- `fault_injection` (test-only pipeline parameter) is strictly excluded from `AzureDevOpsClient.trigger_pipeline`.
- `AUTO_EVICT_OLDEST` is locked to `false` by default in `AgentSettings.from_env()` so active VMs are never silently evicted unless explicitly unlocked.

## 2. Deterministic Zero-Token ChatOps

Before invoking `DeepSeek-V4-Flash`, `agent/src/chatops.py` parses leading slash commands on the latest human comment (or ticket description/title if no comments exist). Matching commands execute in Python with **0 LLM calls and 0 tokens**:

| Command | Action | LLM Tokens |
|---|---|---|
| `/help` | Posts accepted mandatory/optional parameters, security policy locks, and ChatOps usage. | `0` |
| `/status` | Reports active VMs, `X/4 vCPU` quota, EUR/h FinOps burn rate, SHA-256 cache hit rate, LLM spend, and live `audit.jsonl` integrity status (`VERIFIED` / `TAMPERED`). | `0` |
| `/health <app>` | Probes `GET /` and `GET /health` for an active app recorded in SQLite (zero SSRF: never probes arbitrary URLs). | `0` |
| `/destroy <app>` | Validates `<app>` deterministically (blocks shell metacharacters) and triggers `action=destroy` directly to free 2 vCPU. The author must be listed in `DESTROY_ALLOWED_AUTHORS` (empty = nobody, `*` = anyone). With a restricted list, only a command typed in a comment counts: titles, descriptions and free text are refused. Only apps active in the agent state are accepted (manual or unknown apps are refused); the author and the originating ticket are written to the audit log. The same rule applies to free-text destroy requests analysed by the LLM. | `0` |

## 3. Verification

- `pytest agent/tests` (`75 passed`): covers environment normalization, TTL bounds & sweeper isolation, 0-token ChatOps execution, `AUTO_EVICT_OLDEST=false` lock, and pipeline/Terraform wiring.
- `unittest discover -s ansible/tests` (`9 passed`) + `ansible-playbook --syntax-check` with `-e app_env=staging`.
- `pytest dashboard/tests` (`19 passed`).
- `yaml.safe_load` + `bash -n` on all 13 bash blocks in `azure-pipelines.yml`.
