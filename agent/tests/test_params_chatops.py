from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import pytest

from agent.src.audit import AuditLogger
from agent.src.config import AgentSettings
from agent.src.guardrails import evaluate_extraction, normalize_environment, validate_ttl_hours
from agent.src.main import TicketOrchestrator
from agent.src.models import DeployOutput, LLMCallMetrics, LLMExtraction
from agent.src.state_db import StateDB
from agent.tests.test_orchestrator_e2e import FakeADO, ScriptedLLM


class EnvRecordingRunner:
    def __init__(self) -> None:
        self.deploys: list[tuple[str, str, str, str]] = []
        self.destroys: list[str] = []

    @property
    def requires_live_healthcheck(self) -> bool:
        return True

    def run_deploy(
        self, app_name: str, region: str, team: str, environment: str = "prod"
    ) -> DeployOutput:
        self.deploys.append((app_name, region, team, environment))
        ip = f"20.79.55.{len(self.deploys)}"
        return DeployOutput(
            app_name=app_name,
            public_ip=ip,
            front_url=f"http://{ip}",
            api_url=f"http://{ip}",
            run_id=500 + len(self.deploys),
            run_url=f"https://ado/run/{500 + len(self.deploys)}",
            duration_sec=120,
        )

    def run_destroy(
        self, app_name: str, region: str, team: str, environment: str = "prod"
    ) -> None:
        self.destroys.append(app_name)


def _make_orch(
    tmp_path: Path,
    ado: FakeADO,
    llm: ScriptedLLM,
    runner: EnvRecordingRunner,
    hc_fn=None,
) -> tuple[TicketOrchestrator, StateDB, Path]:
    audit_path = tmp_path / "audit.jsonl"
    settings = AgentSettings(
        ado_pat="dummy",
        state_db_path=tmp_path / "state.db",
        audit_log_path=audit_path,
        pipeline_retry_delay_sec=0,
        destroy_allowed_authors=["*"],
    )
    db = StateDB(settings.state_db_path)
    audit = AuditLogger(audit_path)
    hc = hc_fn or (lambda f, a, retries=1, delay_sec=1: (True, "front=200 api=/health ok"))
    orch = TicketOrchestrator(
        settings=settings,
        state_db=db,
        audit=audit,
        ado_client=ado,  # type: ignore[arg-type]
        llm_client=llm,  # type: ignore[arg-type]
        pipeline_runner=runner,
        healthcheck_fn=hc,
        retry_sleep_fn=lambda _: None,
    )
    return orch, db, audit_path


@pytest.mark.parametrize(
    "raw,expected",
    [
        (None, "prod"),
        ("", "prod"),
        ("prod", "prod"),
        ("Production", "prod"),
        ("dev", "dev"),
        ("developpement", "dev"),
        ("staging", "staging"),
        ("preprod", "staging"),
        ("recette", "staging"),
        ("invalid-env", None),
    ],
)
def test_normalize_environment_variants(raw, expected):
    assert normalize_environment(raw) == expected


def test_validate_ttl_hours_bounds_and_safe_default():
    assert validate_ttl_hours(None) == (None, None)
    assert validate_ttl_hours("") == (None, None)
    assert validate_ttl_hours(1) == (1, None)
    assert validate_ttl_hours("24") == (24, None)
    assert validate_ttl_hours(72) == (72, None)

    for bad in (0, -3, 73, True, False, 2.5, "abc"):
        ttl, err = validate_ttl_hours(bad)
        assert ttl is None
        assert err is not None


def test_guardrails_accepts_optional_env_and_ttl_and_rejects_bad_values():
    ext_ok = LLMExtraction(
        app_name="portal",
        region="Germany West Central",
        team="equipe-hssasbi",
        environment="staging",
        ttl_hours=4,
    )
    dec = evaluate_extraction("app=portal region=gwc team=equipe-hssasbi env=staging ttl=4h", ext_ok)
    assert dec.status == "valid"
    assert dec.environment == "staging"
    assert dec.ttl_hours == 4

    ext_bad_env = LLMExtraction(
        app_name="portal",
        region="germanywestcentral",
        team="ops",
        environment="dev;whoami",
    )
    dec_bad = evaluate_extraction("normal", ext_bad_env)
    assert dec_bad.status == "rejected"

    ext_bad_ttl = LLMExtraction(
        app_name="portal",
        region="germanywestcentral",
        team="ops",
        ttl_hours=200,
    )
    dec_ttl = evaluate_extraction("normal", ext_bad_ttl)
    assert dec_ttl.status == "rejected"


def test_chatops_help_status_health_destroy_use_zero_llm_tokens(tmp_path: Path):
    ado = FakeADO()
    llm = ScriptedLLM(
        lambda _: LLMExtraction(
            app_name="shop-api",
            region="germanywestcentral",
            team="equipe-hssasbi",
            environment="dev",
            ttl_hours=6,
        )
    )
    runner = EnvRecordingRunner()
    orch, db, audit_path = _make_orch(tmp_path, ado, llm, runner)

    # 1. /help -> 0 LLM calls
    ado.add_ticket(101, "Help", "/help")
    assert orch.poll_once() == 1
    assert llm.calls == 0
    assert "/status" in ado.tickets[101]["comments"][-1]["text"]
    assert "expose_api_port_8000" in ado.tickets[101]["comments"][-1]["text"]

    # Repeat poll hits cache (0 LLM calls, 0 duplicate replies)
    assert orch.poll_once() == 0
    assert llm.calls == 0

    # 2. Deploy an app with environment=dev and ttl_hours=6 (1 LLM call)
    ado.add_ticket(102, "Deploy Shop", "app=shop-api region=germanywestcentral team=equipe-hssasbi env=dev ttl=6h")
    assert orch.poll_once() == 1
    assert llm.calls == 1
    assert runner.deploys == [("shop-api", "germanywestcentral", "equipe-hssasbi", "dev")]
    assert ado.tickets[102]["comments"][-1]["text"] == "FRONT_URL=http://20.79.55.1\nAPI_URL=http://20.79.55.1"

    # 3. /status -> 0 extra LLM calls, shows active VM, env, ttl, and VERIFIED SHA-256 audit
    ado.add_ticket(103, "Status", "/status")
    assert orch.poll_once() == 1
    assert llm.calls == 1
    status_reply = ado.tickets[103]["comments"][-1]["text"]
    assert "1/2 VMs (2/4 vCPU)" in status_reply
    assert "shop-api (dev, ttl=6h)" in status_reply
    assert "VERIFIED" in status_reply

    # 4. /health shop-api -> 0 extra LLM calls, probes active deployment from SQLite
    ado.add_human_comment(102, "/health shop-api")
    assert orch.poll_once() == 1
    assert llm.calls == 1
    assert "Healthcheck 'shop-api' (dev) : OK" in ado.tickets[102]["comments"][-1]["text"]
    assert db.get_ticket(102)["status"] == "deployed"

    # 5. /destroy with shell hazard -> rejected with 0 LLM calls
    ado.add_ticket(104, "Bad Destroy", "/destroy shop-api; rm -rf /")
    assert orch.poll_once() == 1
    assert llm.calls == 1
    assert runner.destroys == []
    assert db.get_ticket(104)["status"] == "rejected"

    # 6. /destroy shop-api -> destroyed deterministically with 0 LLM calls
    ado.add_ticket(105, "Clean Destroy", "/destroy shop-api")
    assert orch.poll_once() == 1
    assert llm.calls == 1
    assert runner.destroys == ["shop-api"]
    assert db.list_active_deployments() == []

    # Audit log contains zero-token chatops_executed events and valid SHA-256 chain
    entries = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    chatops_cmds = [e["command"] for e in entries if e["event"] == "chatops_executed"]
    assert {"help", "status", "health", "destroy"}.issubset(set(chatops_cmds))
    db.close()


def test_ttl_sweeper_only_destroys_expired_apps_never_null_ttl(tmp_path: Path):
    ado = FakeADO()
    ado.add_ticket(201, "Permanent", "app=keep-me region=germanywestcentral team=ops")
    ado.add_ticket(202, "Temp", "app=ephemeral region=germanywestcentral team=ops ttl=2h")

    def script(text: str) -> LLMExtraction:
        if "keep-me" in text:
            return LLMExtraction(app_name="keep-me", region="germanywestcentral", team="ops")
        return LLMExtraction(
            app_name="ephemeral",
            region="germanywestcentral",
            team="ops",
            environment="dev",
            ttl_hours=2,
        )

    llm = ScriptedLLM(script)
    runner = EnvRecordingRunner()
    orch, db, _ = _make_orch(tmp_path, ado, llm, runner)

    assert orch.poll_once() == 2
    assert len(db.list_active_deployments()) == 2
    assert db.get_active_deployment("keep-me")["expires_at"] is None
    assert db.get_active_deployment("ephemeral")["expires_at"] is not None

    # Before expiry: nothing swept
    future_1h = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    assert orch._sweep_expired_deployments(now_iso=future_1h) == 0
    assert runner.destroys == []

    # After 3h: only ephemeral is swept, keep-me stays untouched
    future_3h = (datetime.now(timezone.utc) + timedelta(hours=3)).isoformat()
    assert orch._sweep_expired_deployments(now_iso=future_3h) == 1
    assert runner.destroys == ["ephemeral"]
    assert [d["app_name"] for d in db.list_active_deployments()] == ["keep-me"]
    assert "TTL FinOps expire" in ado.tickets[202]["comments"][-1]["text"]
    db.close()


def test_auto_evict_oldest_is_locked_false_by_default_from_env(monkeypatch, tmp_path: Path):
    env_file = tmp_path / ".env"
    env_file.write_text("ADO_PAT=dummy\nAUTO_EVICT_OLDEST=true\n", encoding="utf-8")
    monkeypatch.delenv("AUTO_EVICT_OLDEST", raising=False)
    monkeypatch.delenv("ALLOW_UNSAFE_AUTO_EVICT", raising=False)

    settings = AgentSettings.from_env(env_file=env_file)
    assert settings.auto_evict_oldest is False
    assert settings.auto_evict_override_blocked is True


def test_pipeline_and_terraform_wire_environment_and_lock_port_8000():
    repo_root = Path(__file__).resolve().parents[2]
    pipeline = (repo_root / "azure-pipelines.yml").read_text(encoding="utf-8")
    tf_vars = (repo_root / "infra/variables.tf").read_text(encoding="utf-8")
    tf_main = (repo_root / "infra/main.tf").read_text(encoding="utf-8")

    assert "- name: environment" in pipeline
    assert '-var "environment=${{ parameters.environment }}"' in pipeline
    assert '-e "app_env=${{ parameters.environment }}"' in pipeline
    assert '-e "expose_api_port_8000=false"' in pipeline
    assert "- name: expose_api_port_8000" not in pipeline
    assert 'variable "environment"' in tf_vars
    assert "environment = var.environment" in tf_main
