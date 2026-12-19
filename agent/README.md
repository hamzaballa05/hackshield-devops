# AI Orchestrator Agent (`agent/`)

Polls Azure Boards tickets, extracts deployment parameters with `DeepSeek-V4-Flash`, validates region/quota/security guardrails, triggers the Azure DevOps pipeline, verifies HTTP health, and replies with `FRONT_URL` and `API_URL`.

## Setup (WSL Ubuntu)

```bash
python3 -m venv ~/.venvs/hssasbi-agent
~/.venvs/hssasbi-agent/bin/pip install -r agent/requirements.txt
```

## Run

```bash
# Test LLM connection
~/.venvs/hssasbi-agent/bin/python -m agent.src.llm_client --self-test --env-file ~/.config/hssasbi/agent.env

# Single poll cycle
~/.venvs/hssasbi-agent/bin/python -m agent.src.main --once --env-file ~/.config/hssasbi/agent.env

# Continuous daemon with auto-restart
bash agent/run_agent.sh

# FinOps and quota summary
~/.venvs/hssasbi-agent/bin/python -m agent.src.main --stats --env-file ~/.config/hssasbi/agent.env
```

## Tests

```bash
~/.venvs/hssasbi-agent/bin/pytest agent/tests -v
```
