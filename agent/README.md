# AI Orchestrator Agent (`agent/`)

Polls Azure Boards tickets, extracts deployment parameters with `DeepSeek-V4-Flash`, validates region/quota/security guardrails, triggers the Azure DevOps pipeline, verifies HTTP health, and replies with `FRONT_URL` and `API_URL`.

## Setup (from the repo root)

```bash
python3 -m venv .venv
.venv/bin/pip install -r agent/requirements.txt
cp agent/.env.example agent/.env && chmod 600 agent/.env   # then fill in the values
```

## Run

```bash
# Test LLM connection
.venv/bin/python -m agent.src.llm_client --self-test --env-file agent/.env

# Single poll cycle
.venv/bin/python -m agent.src.main --once --env-file agent/.env

# Continuous daemon with auto-restart
AGENT_VENV_PYTHON="$PWD/.venv/bin/python" AGENT_ENV_FILE="$PWD/agent/.env" bash agent/run_agent.sh

# FinOps and quota summary
.venv/bin/python -m agent.src.main --stats --env-file agent/.env
```

## Tests

```bash
.venv/bin/pytest agent/tests -v
```

## Who can destroy an application

`DESTROY_ALLOWED_AUTHORS` lists the Azure DevOps sign-in addresses allowed to run `/destroy`, separated by
commas. It is empty by default, so nobody can. With a restricted list, the command must be typed in a comment:
a title, a description or free text read by the LLM cannot be tied to a person. `*` lets anyone destroy.
