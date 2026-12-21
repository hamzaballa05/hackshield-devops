import os
from pathlib import Path
from typing import Literal

from dotenv import find_dotenv, load_dotenv
from pydantic import BaseModel, Field


def _normalize_chat_url(raw_url: str) -> str:
    cleaned = raw_url.strip().rstrip("/")
    if not cleaned:
        return ""
    if cleaned.endswith("/chat/completions"):
        return cleaned
    return f"{cleaned}/chat/completions"


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


class AgentSettings(BaseModel):
    ado_org_url: str = Field(default="https://dev.azure.com/Hackshield-DevOps")
    ado_project: str = Field(default="equipe-hssasbi")
    ado_auth_mode: Literal["pat", "bearer"] = Field(default="pat")
    ado_pat: str = Field(default="", repr=False)
    ado_bearer_token: str = Field(default="", repr=False)
    ado_pat_expires_at: str = Field(default="")
    ado_pat_warn_days: int = Field(default=7, ge=1)
    ado_pipeline_id: int = Field(default=0)
    ado_pipeline_branch: str = Field(default="main")

    openai_chat_url: str = Field(
        default="https://ai-hackshield-shared.services.ai.azure.com/openai/v1/chat/completions"
    )
    openai_model: str = Field(default="DeepSeek-V4-Flash")
    openai_api_key: str = Field(default="", repr=False)

    pipeline_mode: str = Field(default="mock")
    allowed_region: str = Field(default="germanywestcentral")
    poll_interval_sec: int = Field(default=25, ge=5)
    pipeline_timeout_sec: int = Field(default=2100, ge=30)
    pipeline_poll_sec: int = Field(default=15, ge=2)
    healthcheck_retries: int = Field(default=15, ge=1)
    healthcheck_delay_sec: int = Field(default=4, ge=1)
    max_pipeline_retries: int = Field(default=1, ge=0, le=2)
    pipeline_retry_delay_sec: int = Field(default=2, ge=0)

    max_active_vms: int = Field(default=2, ge=1)
    auto_evict_oldest: bool = Field(default=False)
    auto_evict_override_blocked: bool = Field(default=False)
    max_llm_calls_per_ticket: int = Field(default=5, ge=1)
    update_ticket_state: bool = Field(default=True)
    # Identities (uniqueName) allowed to destroy an app. Empty = nobody, "*" = anyone.
    destroy_allowed_authors: list[str] = Field(default_factory=list)

    state_db_path: Path = Field(default=Path("agent/data/agent_state.db"))
    audit_log_path: Path = Field(default=Path("agent/data/audit.jsonl"))
    loaded_env_file: Path | None = Field(default=None)

    def can_destroy(self, author_id: str | None) -> bool:
        allowed = {a.strip().lower() for a in self.destroy_allowed_authors if a.strip()}
        if "*" in allowed:
            return True
        return bool(author_id) and author_id.strip().lower() in allowed

    @classmethod
    def from_env(cls, env_file: str | Path | None = None) -> "AgentSettings":
        chosen_env = env_file or os.getenv("AGENT_ENV_FILE")
        loaded_env_path: Path | None = None
        if chosen_env:
            candidate = Path(chosen_env)
            load_dotenv(dotenv_path=candidate, override=False)
            if candidate.exists():
                loaded_env_path = candidate
        else:
            found = find_dotenv(usecwd=True)
            if found:
                load_dotenv(dotenv_path=found, override=False)
                loaded_env_path = Path(found)
            else:
                load_dotenv(override=False)

        raw_chat_url = os.getenv(
            "OPENAI_BASE_URL",
            "https://ai-hackshield-shared.services.ai.azure.com/openai/v1/chat/completions",
        )
        raw_auth_mode = os.getenv("ADO_AUTH_MODE", "pat").strip().lower()
        requested_auto_evict = _parse_bool(os.getenv("AUTO_EVICT_OLDEST"), False)
        allow_unsafe_evict = _parse_bool(os.getenv("ALLOW_UNSAFE_AUTO_EVICT"), False)
        effective_auto_evict = requested_auto_evict and allow_unsafe_evict
        evict_blocked = requested_auto_evict and not allow_unsafe_evict
        return cls(
            ado_org_url=os.getenv("ADO_ORG_URL", "https://dev.azure.com/Hackshield-DevOps").rstrip("/"),
            ado_project=os.getenv("ADO_PROJECT", "equipe-hssasbi").strip(),
            ado_auth_mode=raw_auth_mode,  # type: ignore[arg-type]
            ado_pat=os.getenv("ADO_PAT", "").strip(),
            ado_bearer_token=os.getenv("ADO_BEARER_TOKEN", "").strip(),
            ado_pat_expires_at=os.getenv("ADO_PAT_EXPIRES_AT", "").strip(),
            ado_pat_warn_days=int(os.getenv("ADO_PAT_WARN_DAYS", "7")),
            ado_pipeline_id=int(os.getenv("ADO_PIPELINE_ID", "0")),
            ado_pipeline_branch=os.getenv("ADO_PIPELINE_BRANCH", "main").strip(),
            openai_chat_url=_normalize_chat_url(raw_chat_url),
            openai_model=os.getenv("OPENAI_MODEL", "DeepSeek-V4-Flash").strip(),
            openai_api_key=os.getenv("OPENAI_API_KEY", "").strip(),
            pipeline_mode=os.getenv("PIPELINE_MODE", "mock").strip().lower(),
            allowed_region=os.getenv("ALLOWED_REGION", "germanywestcentral").strip().lower(),
            poll_interval_sec=int(os.getenv("POLL_INTERVAL_SEC", "25")),
            pipeline_timeout_sec=int(os.getenv("PIPELINE_TIMEOUT_SEC", "2100")),
            pipeline_poll_sec=int(os.getenv("PIPELINE_POLL_SEC", "15")),
            healthcheck_retries=int(os.getenv("HEALTHCHECK_RETRIES", "15")),
            healthcheck_delay_sec=int(os.getenv("HEALTHCHECK_DELAY_SEC", "4")),
            max_pipeline_retries=int(os.getenv("MAX_PIPELINE_RETRIES", "1")),
            pipeline_retry_delay_sec=int(os.getenv("PIPELINE_RETRY_DELAY_SEC", "2")),
            max_active_vms=int(os.getenv("MAX_ACTIVE_VMS", "2")),
            auto_evict_oldest=effective_auto_evict,
            auto_evict_override_blocked=evict_blocked,
            max_llm_calls_per_ticket=int(os.getenv("MAX_LLM_CALLS_PER_TICKET", "5")),
            update_ticket_state=_parse_bool(os.getenv("UPDATE_TICKET_STATE"), True),
            destroy_allowed_authors=[
                a.strip() for a in os.getenv("DESTROY_ALLOWED_AUTHORS", "").split(",") if a.strip()
            ],
            state_db_path=Path(os.getenv("STATE_DB_PATH", "agent/data/agent_state.db")),
            audit_log_path=Path(os.getenv("AUDIT_LOG_PATH", "agent/data/audit.jsonl")),
            loaded_env_file=loaded_env_path,
        )
