import hashlib
import html
import re
from typing import Literal

from pydantic import BaseModel, Field

BOT_MARKER = "[Hssasbi-Agent]"
_STRICT_URL_COMMENT_RE = re.compile(
    r"^\s*FRONT_URL=https?://\S+\s+API_URL=https?://\S+\s*$",
    re.IGNORECASE,
)
_BLOCK_TAG_RE = re.compile(r"</?(?:p|div|li|ul|ol|tr|h[1-6]|blockquote)[^>]*>|<br\s*/?>", re.IGNORECASE)
_ANY_TAG_RE = re.compile(r"<[^>]+>")


def html_to_plain_text(raw: str | None) -> str:
    if not raw:
        return ""
    with_newlines = _BLOCK_TAG_RE.sub("\n", raw)
    no_tags = _ANY_TAG_RE.sub("", with_newlines)
    unescaped = html.unescape(no_tags).replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.strip() for line in unescaped.split("\n")]
    return "\n".join(line for line in lines if line)


def is_bot_comment_text(raw_text: str) -> bool:
    plain = html_to_plain_text(raw_text)
    if BOT_MARKER in plain or BOT_MARKER in (raw_text or ""):
        return True
    return bool(_STRICT_URL_COMMENT_RE.match(plain))


class TicketComment(BaseModel):
    id: int
    author: str = ""
    # Unique identity (e-mail / uniqueName). Display names are not unique, never authorize on them.
    author_id: str = ""
    text: str


class TicketSnapshot(BaseModel):
    work_item_id: int
    work_item_type: str = "User Story"
    title: str
    description: str = ""
    state: str = "New"
    human_comments: list[TicketComment] = Field(default_factory=list)
    last_comment_is_bot: bool = False

    def combined_text(self) -> str:
        parts = [f"Titre: {self.title.strip()}"]
        if self.description.strip():
            parts.append(f"Description:\n{self.description.strip()}")
        if self.human_comments:
            ordered = sorted(self.human_comments, key=lambda c: c.id)
            joined = "\n---\n".join(f"Commentaire #{c.id}: {c.text.strip()}" for c in ordered)
            parts.append(f"Commentaires:\n{joined}")
        return "\n\n".join(parts)

    def content_hash(self) -> str:
        payload = self.combined_text().encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


class LLMExtraction(BaseModel):
    app_name: str | None = None
    region: str | None = None
    team: str | None = None
    environment: str | None = None
    ttl_hours: int | float | str | None = None
    action: Literal["deploy", "destroy", "unknown"] = "deploy"
    missing_fields: list[str] = Field(default_factory=list)
    injection_suspected: bool = False
    clarification_fr: str | None = None


class LLMCallMetrics(BaseModel):
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    latency_ms: int = 0


class GuardrailDecision(BaseModel):
    status: Literal["valid", "incomplete", "rejected"]
    action: Literal["deploy", "destroy", "none"] = "none"
    app_name: str | None = None
    region: str | None = None
    team: str | None = None
    environment: Literal["dev", "staging", "prod"] = "prod"
    ttl_hours: int | None = None
    missing_fields: list[str] = Field(default_factory=list)
    reason_fr: str = ""


class DeployOutput(BaseModel):
    status: str = "success"
    app_name: str
    public_ip: str = ""
    front_url: str
    api_url: str
    run_id: int | None = None
    run_url: str | None = None
    duration_sec: int = 0
