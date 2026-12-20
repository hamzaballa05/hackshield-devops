import base64
import io
import json
import logging
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from agent.src.ado_client import AzureDevOpsClient
from agent.src.audit import AuditLogger
from agent.src.config import AgentSettings
from agent.src.main import (
    TicketOrchestrator,
    _install_secret_redaction,
    _run_startup_security_checks,
)
from agent.src.models import (
    DeployOutput,
    LLMCallMetrics,
    LLMExtraction,
    TicketComment,
    TicketSnapshot,
    is_bot_comment_text,
)
from agent.src.pipeline_runner import PipelineExecutionError
from agent.src.security import (
    SecretRedactingFilter,
    check_env_file_permissions,
    check_pat_expiration,
    collect_secret_values,
    redact_text,
)
from agent.src.state_db import StateDB


class _FakeADO:
    def __init__(self) -> None:
        self.tickets: dict[int, dict] = {}
        self._next_comment_id = 100

    def add_ticket(self, wid: int, title: str, description: str) -> None:
        self.tickets[wid] = {
            "id": wid,
            "type": "User Story",
            "title": title,
            "description": description,
            "state": "New",
            "comments": [],
        }

    def list_candidate_work_item_ids(self) -> list[int]:
        return list(self.tickets.keys())

    def get_ticket_snapshot(
        self, work_item_id: int, known_bot_comment_ids: set[int] | None = None
    ) -> TicketSnapshot:
        known = known_bot_comment_ids or set()
        t = self.tickets[work_item_id]
        humans = []
        last_is_bot = False
        for c in t["comments"]:
            is_bot = (c["id"] in known) or is_bot_comment_text(c["text"])
            last_is_bot = is_bot
            if not is_bot:
                humans.append(TicketComment(id=c["id"], author=c["author"], text=c["text"]))
        return TicketSnapshot(
            work_item_id=work_item_id,
            work_item_type=t["type"],
            title=t["title"],
            description=t["description"],
            state=t["state"],
            human_comments=humans,
            last_comment_is_bot=last_is_bot,
        )

    def add_comment(self, work_item_id: int, text: str) -> int:
        self._next_comment_id += 1
        cid = self._next_comment_id
        self.tickets[work_item_id]["comments"].append({"id": cid, "author": "Bot", "text": text})
        return cid

    def transition_state(self, work_item_id: int, work_item_type: str, target_phase: str = "done") -> bool:
        self.tickets[work_item_id]["state"] = "Active" if target_phase == "active" else "Resolved"
        return True


class _FixedLLM:
    def __init__(self, app_name: str = "inv-zt") -> None:
        self._app_name = app_name
        self.calls = 0

    def extract_ticket_params(self, ticket_text: str) -> tuple[LLMExtraction, LLMCallMetrics]:
        self.calls += 1
        return (
            LLMExtraction(app_name=self._app_name, region="germanywestcentral", team="secops"),
            LLMCallMetrics(prompt_tokens=100, completion_tokens=30, total_tokens=130, latency_ms=120),
        )


class _SequenceRunner:
    def __init__(self, outcomes: list[DeployOutput | Exception], live_hc: bool = False) -> None:
        self._outcomes = list(outcomes)
        self._live_hc = live_hc
        self.calls = 0

    @property
    def requires_live_healthcheck(self) -> bool:
        return self._live_hc

    def run_deploy(self, app_name: str, region: str, team: str) -> DeployOutput:
        self.calls += 1
        idx = min(self.calls - 1, len(self._outcomes) - 1)
        outcome = self._outcomes[idx]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def run_destroy(self, app_name: str, region: str, team: str) -> None:
        return None


def _read_audit(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_collect_secret_values_longest_first_and_basic_auth():
    pat = "pat-secret-value-12345"
    longer_key = "pat-secret-value-12345-extended-openai-key"
    bearer = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.fake-bearer-token"
    expected_basic = base64.b64encode(f":{pat}".encode("utf-8")).decode("ascii")

    settings = AgentSettings(
        ado_pat=pat,
        ado_bearer_token=bearer,
        openai_api_key=longer_key,
    )
    secrets = collect_secret_values(settings)
    assert pat in secrets
    assert longer_key in secrets
    assert bearer in secrets
    assert expected_basic in secrets
    assert secrets == sorted(secrets, key=len, reverse=True)

    # Longest-first ordering prevents partial replacement remnants
    scrubbed = redact_text(f"key={longer_key} pat={pat}", secrets)
    assert scrubbed == "key=[REDACTED] pat=[REDACTED]"


def test_secret_redacting_filter_scrubs_messages_args_and_tracebacks():
    pat = "super-secret-ado-pat-9988"
    openai_key = "sk-fake-openai-secret-7766"
    bearer = "entra-bearer-token-5544"
    basic_b64 = base64.b64encode(f":{pat}".encode("utf-8")).decode("ascii")

    settings = AgentSettings(
        ado_pat=pat,
        ado_bearer_token=bearer,
        openai_api_key=openai_key,
    )
    redactor = SecretRedactingFilter(collect_secret_values(settings))

    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    handler.addFilter(redactor)

    test_logger = logging.getLogger("test.zero_trust.redaction")
    test_logger.handlers.clear()
    test_logger.setLevel(logging.DEBUG)
    test_logger.propagate = False
    test_logger.addHandler(handler)

    test_logger.info(f"Direct message leak: {pat} and {basic_b64}")
    test_logger.warning("Tuple args leak: key=%s bearer=%s", openai_key, bearer)
    test_logger.warning("Dict args leak: header=%(hdr)s", {"hdr": f"Basic {basic_b64}"})
    try:
        raise RuntimeError(f"HTTP 401 failed with Authorization: Bearer {bearer} / {pat} / {openai_key}")
    except RuntimeError:
        test_logger.exception("Unhandled error for header Basic %s", basic_b64)

    output = buf.getvalue()
    for leaked in (pat, openai_key, bearer, basic_b64):
        assert leaked not in output
    assert output.count("[REDACTED]") >= 6


def test_audit_log_and_comments_redact_secrets_on_errors(tmp_path: Path):
    pat = "pat-audit-leak-test-0011"
    openai_key = "sk-audit-leak-test-2233"
    basic_b64 = base64.b64encode(f":{pat}".encode("utf-8")).decode("ascii")

    ado = _FakeADO()
    ado.add_ticket(70, "LeakCheck", "app=inv-leak region=germanywestcentral team=secops")

    runner = _SequenceRunner(
        outcomes=[
            PipelineExecutionError(
                f"Pipeline failed with Authorization: Basic {basic_b64} and key={openai_key}",
                run_id=501,
                run_url="https://ado/run/501",
            )
        ]
    )
    settings = AgentSettings(
        ado_pat=pat,
        openai_api_key=openai_key,
        max_pipeline_retries=0,
        pipeline_retry_delay_sec=0,
        state_db_path=tmp_path / "state.db",
        audit_log_path=tmp_path / "audit.jsonl",
    )
    db = StateDB(settings.state_db_path)
    audit = AuditLogger(settings.audit_log_path)
    orch = TicketOrchestrator(
        settings=settings,
        state_db=db,
        audit=audit,
        ado_client=ado,  # type: ignore[arg-type]
        llm_client=_FixedLLM("inv-leak"),  # type: ignore[arg-type]
        pipeline_runner=runner,
        retry_sleep_fn=lambda _: None,
    )

    assert orch.poll_once() == 1

    raw_audit = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert pat not in raw_audit
    assert basic_b64 not in raw_audit
    assert openai_key not in raw_audit
    assert "[REDACTED]" in raw_audit

    all_comments = "\n".join(c["text"] for c in ado.tickets[70]["comments"])
    assert pat not in all_comments
    assert basic_b64 not in all_comments
    assert openai_key not in all_comments
    assert "[REDACTED]" in all_comments

    # Also test unhandled exception path in poll_once
    class _ExplodingADO(_FakeADO):
        def get_ticket_snapshot(self, work_item_id: int, known_bot_comment_ids=None):
            raise RuntimeError(f"Bearer crash {pat} {openai_key}")

    bad_ado = _ExplodingADO()
    bad_ado.add_ticket(71, "Crash", "desc")
    orch_bad = TicketOrchestrator(
        settings=settings,
        state_db=db,
        audit=audit,
        ado_client=bad_ado,  # type: ignore[arg-type]
        llm_client=_FixedLLM("inv-leak"),  # type: ignore[arg-type]
        pipeline_runner=runner,
        retry_sleep_fn=lambda _: None,
    )
    orch_bad.poll_once()
    raw_audit_after = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert pat not in raw_audit_after
    assert openai_key not in raw_audit_after
    events = _read_audit(tmp_path / "audit.jsonl")
    assert any(e["event"] == "unhandled_error" and "[REDACTED]" in e["error"] for e in events)
    db.close()


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits check requires POSIX OS")
def test_check_env_file_permissions_warns_on_0644_and_passes_on_0600():
    with tempfile.TemporaryDirectory(dir="/tmp") as td:
        env_file = Path(td) / ".env"
        env_file.write_text("ADO_PAT=dummy\n", encoding="utf-8")

        os.chmod(env_file, 0o644)
        warn = check_env_file_permissions(env_file)
        assert warn is not None
        assert "chmod 600" in warn
        assert "0644" in warn

        os.chmod(env_file, 0o600)
        assert check_env_file_permissions(env_file) is None

        os.chmod(env_file, 0o400)
        assert check_env_file_permissions(env_file) is None

    assert check_env_file_permissions(None) is None
    assert check_env_file_permissions(Path("/tmp/nonexistent-hssasbi-env-file")) is None


def test_check_pat_expiration_statuses():
    now = datetime(2026, 6, 10, 12, 0, tzinfo=timezone.utc)

    expired = check_pat_expiration("2026-06-05", warn_days=7, now=now)
    assert expired is not None and expired[0] == "expired"

    expired_ts = check_pat_expiration("2026-06-10T08:00:00Z", warn_days=7, now=now)
    assert expired_ts is not None and expired_ts[0] == "expired"

    soon = check_pat_expiration("2026-06-15", warn_days=7, now=now)
    assert soon is not None and soon[0] == "expiring_soon"

    soon_ts = check_pat_expiration("2026-06-12T12:00:00Z", warn_days=7, now=now)
    assert soon_ts is not None and soon_ts[0] == "expiring_soon"

    valid = check_pat_expiration("2026-09-01", warn_days=7, now=now)
    assert valid is None

    invalid = check_pat_expiration("31/12/2026", warn_days=7, now=now)
    assert invalid is not None and invalid[0] == "invalid_format"

    assert check_pat_expiration("", warn_days=7, now=now) is None


def test_ado_client_auth_headers_pat_and_bearer():
    captured_headers: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_headers.append(request.headers["Authorization"])
        return httpx.Response(200, json={"workItems": []})

    pat_settings = AgentSettings(ado_auth_mode="pat", ado_pat="my-pat-token")
    pat_client = AzureDevOpsClient(
        pat_settings, http_client=httpx.Client(transport=httpx.MockTransport(handler))
    )
    pat_client.list_candidate_work_item_ids()
    expected_basic = base64.b64encode(b":my-pat-token").decode("ascii")
    assert captured_headers[-1] == f"Basic {expected_basic}"

    bearer_settings = AgentSettings(ado_auth_mode="bearer", ado_bearer_token="entra-jwt-token")
    bearer_client = AzureDevOpsClient(
        bearer_settings, http_client=httpx.Client(transport=httpx.MockTransport(handler))
    )
    bearer_client.list_candidate_work_item_ids()
    assert captured_headers[-1] == "Bearer entra-jwt-token"

    with pytest.raises(ValidationError):
        AgentSettings(ado_auth_mode="oauth")  # type: ignore[arg-type]


def test_config_from_env_loads_zero_trust_fields_and_tracks_env_file(tmp_path: Path, monkeypatch):
    for var in (
        "ADO_AUTH_MODE",
        "ADO_BEARER_TOKEN",
        "ADO_PAT",
        "ADO_PAT_EXPIRES_AT",
        "ADO_PAT_WARN_DAYS",
        "MAX_PIPELINE_RETRIES",
        "PIPELINE_RETRY_DELAY_SEC",
        "AGENT_ENV_FILE",
    ):
        monkeypatch.delenv(var, raising=False)

    env_path = tmp_path / "agent.env"
    env_path.write_text(
        "\n".join(
            [
                "ADO_AUTH_MODE=BEARER",
                "ADO_BEARER_TOKEN=entra-token-xyz",
                "ADO_PAT_EXPIRES_AT=2026-12-31",
                "ADO_PAT_WARN_DAYS=14",
                "MAX_PIPELINE_RETRIES=2",
                "PIPELINE_RETRY_DELAY_SEC=3",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    settings = AgentSettings.from_env(env_file=env_path)
    assert settings.ado_auth_mode == "bearer"
    assert settings.ado_bearer_token == "entra-token-xyz"
    assert settings.ado_pat_expires_at == "2026-12-31"
    assert settings.ado_pat_warn_days == 14
    assert settings.max_pipeline_retries == 2
    assert settings.pipeline_retry_delay_sec == 3
    assert settings.loaded_env_file == env_path


def test_startup_security_checks_and_redaction_installer(tmp_path: Path):
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditLogger(audit_path)

    with tempfile.TemporaryDirectory(dir="/tmp") as td:
        loose_env = Path(td) / ".env"
        loose_env.write_text("ADO_PAT=dummy\n", encoding="utf-8")
        if os.name == "posix":
            os.chmod(loose_env, 0o644)

        settings = AgentSettings(
            ado_auth_mode="pat",
            ado_pat="startup-secret-pat",
            ado_pat_expires_at="2020-01-01",
            ado_pat_warn_days=7,
            loaded_env_file=loose_env,
            audit_log_path=audit_path,
        )
        redactor = _install_secret_redaction(settings)
        assert isinstance(redactor, SecretRedactingFilter)

        _run_startup_security_checks(settings, audit)

    events = _read_audit(audit_path)
    event_names = [e["event"] for e in events]
    assert "security_pat_expiry_alert" in event_names
    expiry_ev = next(e for e in events if e["event"] == "security_pat_expiry_alert")
    assert expiry_ev["severity"] == "expired"
    if os.name == "posix":
        assert "security_env_perm_warning" in event_names


def test_bounded_retry_recovers_on_transient_pipeline_error(tmp_path: Path):
    ado = _FakeADO()
    ado.add_ticket(80, "TransientApp", "app=inv-retry-ok region=germanywestcentral team=secops")
    runner = _SequenceRunner(
        outcomes=[
            PipelineExecutionError("Transient network blip", run_id=801, run_url="https://ado/run/801"),
            DeployOutput(
                app_name="inv-retry-ok",
                public_ip="20.79.40.10",
                front_url="http://20.79.40.10",
                api_url="http://20.79.40.10",
                run_id=802,
                run_url="https://ado/run/802",
                duration_sec=140,
            ),
        ]
    )
    sleeps: list[int] = []
    settings = AgentSettings(
        ado_pat="dummy",
        max_pipeline_retries=1,
        pipeline_retry_delay_sec=5,
        state_db_path=tmp_path / "state.db",
        audit_log_path=tmp_path / "audit.jsonl",
    )
    db = StateDB(settings.state_db_path)
    audit = AuditLogger(settings.audit_log_path)
    orch = TicketOrchestrator(
        settings=settings,
        state_db=db,
        audit=audit,
        ado_client=ado,  # type: ignore[arg-type]
        llm_client=_FixedLLM("inv-retry-ok"),  # type: ignore[arg-type]
        pipeline_runner=runner,
        retry_sleep_fn=sleeps.append,
    )

    assert orch.poll_once() == 1
    assert runner.calls == 2
    assert sleeps == [5]
    assert db.get_ticket(80)["status"] == "deployed"
    assert ado.tickets[80]["comments"][-1]["text"] == (
        "FRONT_URL=http://20.79.40.10\nAPI_URL=http://20.79.40.10"
    )

    events = _read_audit(tmp_path / "audit.jsonl")
    retry_events = [e for e in events if e["event"] == "pipeline_retry_scheduled"]
    assert len(retry_events) == 1
    assert retry_events[0]["attempt"] == 1
    assert retry_events[0]["max_retries"] == 1
    assert retry_events[0]["previous_run_id"] == 801
    assert any(e["event"] == "deployment_succeeded" for e in events)
    db.close()


def test_bounded_retry_exhausts_once_on_persistent_error(tmp_path: Path):
    ado = _FakeADO()
    ado.add_ticket(81, "PersistentFail", "app=inv-retry-fail region=germanywestcentral team=secops")
    runner = _SequenceRunner(
        outcomes=[
            PipelineExecutionError("Failure 1", run_id=901, run_url="https://ado/run/901", rolled_back=True),
            PipelineExecutionError("Failure 2", run_id=902, run_url="https://ado/run/902", rolled_back=True),
        ]
    )
    sleeps: list[int] = []
    settings = AgentSettings(
        ado_pat="dummy",
        max_pipeline_retries=1,
        pipeline_retry_delay_sec=3,
        state_db_path=tmp_path / "state.db",
        audit_log_path=tmp_path / "audit.jsonl",
    )
    db = StateDB(settings.state_db_path)
    audit = AuditLogger(settings.audit_log_path)
    orch = TicketOrchestrator(
        settings=settings,
        state_db=db,
        audit=audit,
        ado_client=ado,  # type: ignore[arg-type]
        llm_client=_FixedLLM("inv-retry-fail"),  # type: ignore[arg-type]
        pipeline_runner=runner,
        retry_sleep_fn=sleeps.append,
    )

    assert orch.poll_once() == 1
    assert runner.calls == 2
    assert sleeps == [3]
    assert db.get_ticket(81)["status"] == "rolled_back"
    assert "https://ado/run/902" in ado.tickets[81]["comments"][-1]["text"]

    events = _read_audit(tmp_path / "audit.jsonl")
    assert len([e for e in events if e["event"] == "pipeline_retry_scheduled"]) == 1
    assert len([e for e in events if e["event"] == "pipeline_rolled_back"]) == 1

    # Subsequent poll must not retry again
    assert orch.poll_once() == 0
    assert runner.calls == 2
    db.close()


def test_bounded_retry_zero_tries_strictly_once(tmp_path: Path):
    ado = _FakeADO()
    ado.add_ticket(82, "NoRetry", "app=inv-no-retry region=germanywestcentral team=secops")
    runner = _SequenceRunner(
        outcomes=[
            PipelineExecutionError("Hard error", run_id=950, run_url="https://ado/run/950"),
        ]
    )
    sleeps: list[int] = []
    settings = AgentSettings(
        ado_pat="dummy",
        max_pipeline_retries=0,
        pipeline_retry_delay_sec=5,
        state_db_path=tmp_path / "state.db",
        audit_log_path=tmp_path / "audit.jsonl",
    )
    db = StateDB(settings.state_db_path)
    audit = AuditLogger(settings.audit_log_path)
    orch = TicketOrchestrator(
        settings=settings,
        state_db=db,
        audit=audit,
        ado_client=ado,  # type: ignore[arg-type]
        llm_client=_FixedLLM("inv-no-retry"),  # type: ignore[arg-type]
        pipeline_runner=runner,
        retry_sleep_fn=sleeps.append,
    )

    assert orch.poll_once() == 1
    assert runner.calls == 1
    assert sleeps == []
    assert db.get_ticket(82)["status"] == "failed"

    events = _read_audit(tmp_path / "audit.jsonl")
    assert [e for e in events if e["event"] == "pipeline_retry_scheduled"] == []
    assert len([e for e in events if e["event"] == "pipeline_failed"]) == 1
    db.close()


def test_main_enforces_required_credential_per_auth_mode(tmp_path: Path, monkeypatch):
    import sys
    from agent.src.main import main as cli_main

    for var in ("ADO_AUTH_MODE", "ADO_PAT", "ADO_BEARER_TOKEN", "AGENT_ENV_FILE"):
        monkeypatch.delenv(var, raising=False)

    pat_env = tmp_path / "missing_pat.env"
    pat_env.write_text("ADO_AUTH_MODE=pat\n", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["agent", "--env-file", str(pat_env), "--once"])
    assert cli_main() == 1

    bearer_env = tmp_path / "missing_bearer.env"
    bearer_env.write_text("ADO_AUTH_MODE=bearer\n", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["agent", "--env-file", str(bearer_env), "--once"])
    assert cli_main() == 1
