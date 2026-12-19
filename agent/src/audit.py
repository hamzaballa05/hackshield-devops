import json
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


class AuditLogger:
    def __init__(self, log_path: Path) -> None:
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, event: str, work_item_id: int | None = None, **fields: Any) -> None:
        entry: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "work_item_id": work_item_id,
        }
        entry.update(fields)
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
