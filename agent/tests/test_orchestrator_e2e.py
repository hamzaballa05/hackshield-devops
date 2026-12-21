from pathlib import Path

from agent.src.audit import AuditLogger
from agent.src.config import AgentSettings
from agent.src.main import TicketOrchestrator
from agent.src.models import (
    DeployOutput,
    LLMCallMetrics,
    LLMExtraction,
    TicketComment,
    TicketSnapshot,
    is_bot_comment_text,
)
from agent.src.pipeline_runner import PipelineExecutionError
from agent.src.state_db import StateDB


class FakeADO:
    def __init__(self) -> None:
        self.tickets: dict[int, dict] = {}
        self._next_comment_id = 500

    def add_ticket(
        self,
        wid: int,
        title: str,
        description: str,
        wi_type: str = "User Story",
        state: str = "New",
    ) -> None:
        self.tickets[wid] = {
            "id": wid,
            "type": wi_type,
            "title": title,
            "description": description,
            "state": state,
            "comments": [],
        }

    def add_human_comment(self, wid: int, text: str) -> None:
        self._next_comment_id += 1
        self.tickets[wid]["comments"].append(
            {"id": self._next_comment_id, "author": "Jury", "text": text}
        )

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


class ScriptedLLM:
    def __init__(self, handler_fn) -> None:
        self._handler_fn = handler_fn
        self.calls = 0

    def extract_ticket_params(self, ticket_text: str) -> tuple[LLMExtraction, LLMCallMetrics]:
        self.calls += 1
        ext = self._handler_fn(ticket_text)
        return ext, LLMCallMetrics(prompt_tokens=150, completion_tokens=40, total_tokens=190, latency_ms=210)


class FakeRunner:
    def __init__(self, live_hc: bool = True, fail: bool = False) -> None:
        self._live_hc = live_hc
        self._fail = fail
        self.deploys: list[tuple[str, str, str]] = []
        self.destroys: list[str] = []

    @property
    def requires_live_healthcheck(self) -> bool:
        return self._live_hc

    def run_deploy(self, app_name: str, region: str, team: str) -> DeployOutput:
        if self._fail:
            raise PipelineExecutionError("Terraform error", run_id=99, run_url="https://ado/run/99")
        self.deploys.append((app_name, region, team))
        ip = f"20.79.34.{len(self.deploys)}"
        return DeployOutput(
            app_name=app_name,
            public_ip=ip,
            front_url=f"http://{ip}",
            api_url=f"http://{ip}",
            run_id=len(self.deploys),
            run_url=f"https://ado/run/{len(self.deploys)}",
            duration_sec=185,
        )

    def run_destroy(self, app_name: str, region: str, team: str) -> None:
        self.destroys.append(app_name)


def _make_orchestrator(
    tmp_path: Path,
    ado: FakeADO,
    llm: ScriptedLLM,
    runner: FakeRunner,
    auto_evict: bool = False,
    max_calls: int = 5,
    hc_ok: bool = True,
) -> tuple[TicketOrchestrator, StateDB]:
    settings = AgentSettings(
        ado_pat="dummy",
        auto_evict_oldest=auto_evict,
        max_llm_calls_per_ticket=max_calls,
        state_db_path=tmp_path / "state.db",
        audit_log_path=tmp_path / "audit.jsonl",
        destroy_allowed_authors=["*"],
    )
    db = StateDB(settings.state_db_path)
    audit = AuditLogger(settings.audit_log_path)
    orch = TicketOrchestrator(
        settings=settings,
        state_db=db,
        audit=audit,
        ado_client=ado,  # type: ignore[arg-type]
        llm_client=llm,  # type: ignore[arg-type]
        pipeline_runner=runner,
        healthcheck_fn=lambda *a, **kw: (hc_ok, "ok" if hc_ok else "HTTP 503"),
    )
    return orch, db


def test_complete_ticket_deploys_posts_strict_last_comment_and_caches_next_poll(tmp_path: Path):
    ado = FakeADO()
    ado.add_ticket(10, "Deploy Inventaire", "App: inventaire-compta\nRegion: Germany West Central\nEquipe: finance")
    llm = ScriptedLLM(
        lambda _: LLMExtraction(
            app_name="inventaire-compta", region="Germany West Central", team="finance"
        )
    )
    runner = FakeRunner()
    orch, db = _make_orchestrator(tmp_path, ado, llm, runner)

    assert orch.poll_once() == 1
    assert len(runner.deploys) == 1
    assert ado.tickets[10]["state"] == "Resolved"

    comments = ado.tickets[10]["comments"]
    assert len(comments) == 3
    assert comments[-1]["text"] == "FRONT_URL=http://20.79.34.1\nAPI_URL=http://20.79.34.1"

    # Re-polling unchanged ticket must consume 0 additional LLM calls
    assert orch.poll_once() == 0
    assert llm.calls == 1
    summary = db.get_finops_summary()
    assert summary["cache_hits"] == 1
    assert summary["active_vms"] == 1
    assert summary["active_vcpus"] == 2
    db.close()


def test_incomplete_ticket_asks_missing_info_then_resumes_automatically(tmp_path: Path):
    ado = FakeADO()
    ado.add_ticket(20, "Besoin application", "Nom: inventaire-rh")

    def llm_logic(text: str) -> LLMExtraction:
        if "germanywestcentral" in text.lower():
            return LLMExtraction(app_name="inventaire-rh", region="germanywestcentral", team="rh")
        return LLMExtraction(app_name="inventaire-rh", region=None, team=None)

    llm = ScriptedLLM(llm_logic)
    runner = FakeRunner()
    orch, db = _make_orchestrator(tmp_path, ado, llm, runner)

    # 1. Incomplete: zero deployment, prompts user
    assert orch.poll_once() == 1
    assert len(runner.deploys) == 0
    assert db.get_ticket(20)["status"] == "waiting_info"
    assert "région" in ado.tickets[20]["comments"][-1]["text"]

    # 2. Unchanged poll: zero spam, zero extra tokens
    assert orch.poll_once() == 0
    assert llm.calls == 1

    # 3. Jury replies in comments -> agent auto-resumes and deploys
    ado.add_human_comment(20, "Region: germanywestcentral, Equipe: RH")
    assert orch.poll_once() == 1
    assert llm.calls == 2
    assert len(runner.deploys) == 1
    assert ado.tickets[20]["comments"][-1]["text"] == "FRONT_URL=http://20.79.34.1\nAPI_URL=http://20.79.34.1"
    db.close()


def test_quota_4_vcpu_blocks_then_auto_resumes_after_destroy(tmp_path: Path):
    ado = FakeADO()
    ado.add_ticket(1, "App 1", "app=app-one region=germanywestcentral team=t1")
    ado.add_ticket(2, "App 2", "app=app-two region=germanywestcentral team=t1")

    def parse_simple(text: str) -> LLMExtraction:
        if "/destroy app-one" in text:
            return LLMExtraction(app_name="app-one", action="destroy")
        for name in ("app-one", "app-two", "app-three"):
            if name in text:
                return LLMExtraction(app_name=name, region="germanywestcentral", team="t1")
        return LLMExtraction()

    llm = ScriptedLLM(parse_simple)
    runner = FakeRunner()
    orch, db = _make_orchestrator(tmp_path, ado, llm, runner, auto_evict=False)

    assert orch.poll_once() == 2
    assert len(db.list_active_deployments()) == 2

    # 3rd VM arrives -> blocked by 4 vCPU cap
    ado.add_ticket(3, "App 3", "app=app-three region=germanywestcentral team=t1")
    assert orch.poll_once() == 1
    assert db.get_ticket(3)["status"] == "waiting_quota"
    assert len(runner.deploys) == 2

    # While still full, re-polling does not spam LLM
    calls_before = llm.calls
    assert orch.poll_once() == 0
    assert llm.calls == calls_before

    # Destroy app-one via ticket -> frees 2 vCPU -> app-three deploys on next poll
    ado.add_ticket(4, "Cleanup", "/destroy app-one")
    orch.process_work_item(4)
    assert runner.destroys == ["app-one"]
    assert len(db.list_active_deployments()) == 1

    assert orch.process_work_item(3) is True
    assert db.get_ticket(3)["status"] == "deployed"
    assert len(runner.deploys) == 3
    db.close()


def test_quota_auto_evict_mode_destroys_oldest_vm(tmp_path: Path):
    ado = FakeADO()
    for idx, name in ((1, "first-app"), (2, "second-app"), (3, "third-app")):
        ado.add_ticket(idx, name, f"app={name} region=germanywestcentral team=ops")

    def parse_by_title(text: str) -> LLMExtraction:
        for name in ("first-app", "second-app", "third-app"):
            if name in text:
                return LLMExtraction(app_name=name, region="germanywestcentral", team="ops")
        return LLMExtraction()

    llm = ScriptedLLM(parse_by_title)
    runner = FakeRunner()
    orch, db = _make_orchestrator(tmp_path, ado, llm, runner, auto_evict=True)

    assert orch.poll_once() == 3
    assert runner.destroys == ["first-app"]
    active_names = [d["app_name"] for d in db.list_active_deployments()]
    assert active_names == ["second-app", "third-app"]
    db.close()


def test_db_wipe_recovery_does_not_redeploy_already_answered_ticket(tmp_path: Path):
    ado = FakeADO()
    ado.add_ticket(50, "Existing", "app=inv-old region=germanywestcentral team=ops")
    ado.add_comment(50, "FRONT_URL=http://20.1.1.1\nAPI_URL=http://20.1.1.1")

    llm = ScriptedLLM(
        lambda _: LLMExtraction(app_name="inv-old", region="germanywestcentral", team="ops")
    )
    runner = FakeRunner()
    orch, db = _make_orchestrator(tmp_path, ado, llm, runner)

    assert orch.poll_once() == 0
    assert llm.calls == 0
    assert len(runner.deploys) == 0
    assert db.get_ticket(50)["status"] == "synced_from_board"
    db.close()


def test_pipeline_failure_records_failed_state_without_infinite_retry(tmp_path: Path):
    ado = FakeADO()
    ado.add_ticket(60, "Broken", "app=inv-fail region=germanywestcentral team=ops")
    llm = ScriptedLLM(
        lambda _: LLMExtraction(app_name="inv-fail", region="germanywestcentral", team="ops")
    )
    runner = FakeRunner(fail=True)
    orch, db = _make_orchestrator(tmp_path, ado, llm, runner)

    assert orch.poll_once() == 1
    assert db.get_ticket(60)["status"] == "failed"
    assert "https://ado/run/99" in ado.tickets[60]["comments"][-1]["text"]

    # Next poll skips until a human edits/comments
    assert orch.poll_once() == 0
    assert llm.calls == 1
    db.close()


def test_pipeline_rollback_posts_failure_without_urls_and_frees_quota(tmp_path: Path):
    import json

    class RollbackRunner(FakeRunner):
        def run_deploy(self, app_name: str, region: str, team: str) -> DeployOutput:
            raise PipelineExecutionError(
                "Pipeline run #77 echoue puis annule (auto-rollback execute, 2 vCPU liberes).",
                run_id=77,
                run_url="https://ado/run/77",
                rolled_back=True,
            )

    ado = FakeADO()
    ado.add_ticket(61, "RollbackApp", "app=inv-rb region=germanywestcentral team=ops")
    llm = ScriptedLLM(
        lambda _: LLMExtraction(app_name="inv-rb", region="germanywestcentral", team="ops")
    )
    runner = RollbackRunner()
    orch, db = _make_orchestrator(tmp_path, ado, llm, runner)

    assert orch.poll_once() == 1
    assert db.get_ticket(61)["status"] == "rolled_back"
    assert db.list_active_deployments() == []

    all_comments = "\n".join(c["text"] for c in ado.tickets[61]["comments"])
    assert "auto-rollback" in all_comments
    assert "https://ado/run/77" in all_comments
    assert "FRONT_URL=" not in all_comments
    assert "API_URL=" not in all_comments

    audit_lines = [
        json.loads(line)
        for line in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    rb_events = [e for e in audit_lines if e["event"] == "pipeline_rolled_back"]
    assert len(rb_events) == 1
    assert rb_events[0]["rolled_back"] is True

    # Next poll skips cleanly (0 extra LLM calls)
    assert orch.poll_once() == 0
    assert llm.calls == 1
    db.close()
