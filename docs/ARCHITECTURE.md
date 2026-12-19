# Architecture - Inventaire Autonomous DevOps Chain

Team `equipe-hssasbi` (Hamza BALLA, Youssef FATIMI).

## Overview

End-to-end flow triggered from an Azure Boards work item (`app_name`, `region`, `team`) with zero manual intervention:

```text
Azure Boards ticket
  -> AI Agent (agent/, WSL Python 3.12, DeepSeek-V4-Flash + deterministic guardrails)
     -> incomplete ticket: comment missing fields (< 10 min), auto-resume on edit/comment
     -> valid ticket: trigger Azure Pipeline (azure-pipelines.yml on pool-equipe-hssasbi)
        -> Terraform (infra/, remote state apps/<app_name>.tfstate, Standard_D2als_v6)
        -> Ansible (ansible/, PostgreSQL localhost + FastAPI systemd + Nginx :80 + CRUD smoke test)
        -> Artifact deploy-output/deploy-output.json
  -> Agent HTTP healthcheck (/ and /health)
  -> Ticket reply: FinOps summary + FRONT_URL / API_URL + Agile state update (< 45 min)
```

## Key Design Decisions

- **Resource group & region policy:** `rg-equipe-hssasbi` is read via `data "azurerm_resource_group"` in `germanywestcentral`. Both the AI agent and the pipeline reject any other region before Terraform runs.
- **Database on VM:** Managed Azure PostgreSQL is outside the allowed resource types, so Ansible provisions PostgreSQL locally bound strictly to `127.0.0.1` with a daily `pg_dump` backup cron.
- **Reverse-proxy on port 80:** Nginx serves the static frontend at `/` and proxies `/api/` and `/health` to `127.0.0.1:8000`, keeping port `8000` closed by default (`expose_api_port_8000=false`) and avoiding CORS issues (`window.API_URL = ""`).
- **State isolation & quota (4 vCPU / 2 VMs):** Each app uses its own remote state blob (`apps/<app_name>.tfstate`) in the shared Storage Account, enabling independent `deploy` and `destroy` runs.
- **Secrets management:** No secret is stored in Git. Pipeline secrets come from pipeline definition variables (`ARM_*`) and Azure Key Vault (`ssh-private-key`, `db-password`); agent secrets live in a local gitignored `.env` file (`chmod 600`).
- **Deterministic guardrails & AI FinOps:** `DeepSeek-V4-Flash` runs at `temperature=0` only to extract structured JSON. Python guardrails enforce region, slug syntax, prompt-injection blocking, and 2-VM quota. Unchanged tickets hit the SQLite SHA-256 cache and consume 0 tokens.

## Verification Commands

```bash
# Backend unit tests
pytest backend/tests -v

# Agent unit & E2E orchestrator tests
pytest agent/tests -v

# Ansible syntax & template tests
ansible-playbook --syntax-check -i "127.0.0.1," ansible/site.yml \
  -e "app_name=demo" -e "public_ip=127.0.0.1" -e "db_password=ExampleStrongPassword123!"
python3 -m unittest discover -s ansible/tests -v
```
