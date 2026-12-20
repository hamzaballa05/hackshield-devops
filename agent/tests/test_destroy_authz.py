"""Authorization of destroy requests: only apps active in the agent state can be destroyed.

Covers both entry points (ChatOps /destroy and LLM free text) and the audit trail
(author and originating ticket).
"""

import json
from pathlib import Path

from agent.src.audit import verify_integrity
from agent.src.models import LLMExtraction
from agent.tests.test_orchestrator_e2e import ScriptedLLM, FakeADO
from agent.tests.test_params_chatops import EnvRecordingRunner, _make_orch


def _audit_events(audit_path: Path) -> list[dict]:
    return [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]


def _deploy_or_destroy_llm(text: str) -> LLMExtraction:
    lowered = text.lower()
    if "supprime" in lowered:
        for name in ("shop-api", "inventaire-demo"):
            if name in lowered:
                return LLMExtraction(app_name=name, action="destroy")
    return LLMExtraction(app_name="shop-api", region="germanywestcentral", team="equipe-hssasbi")


def test_chatops_destroy_refuses_app_not_deployed_by_agent(tmp_path: Path):
    ado = FakeADO()
    llm = ScriptedLLM(_deploy_or_destroy_llm)
    runner = EnvRecordingRunner()
    orch, db, audit_path = _make_orch(tmp_path, ado, llm, runner)

    # A manually deployed VM (unknown to the agent) must never be destroyable via ChatOps.
    ado.add_ticket(300, "Nettoyage", "/destroy inventaire-demo")
    assert orch.poll_once() == 1

    assert runner.destroys == []
    assert llm.calls == 0
    assert db.get_ticket(300)["status"] == "rejected"
    assert "n'est pas une application active" in ado.tickets[300]["comments"][-1]["text"]
    refused = [e for e in _audit_events(audit_path) if e["event"] == "destroy_refused"]
    assert refused and refused[-1]["app_name"] == "inventaire-demo"
    assert verify_integrity(audit_path)["valid"] is True
    db.close()


def test_llm_free_text_destroy_uses_the_same_rule(tmp_path: Path):
    ado = FakeADO()
    llm = ScriptedLLM(_deploy_or_destroy_llm)
    runner = EnvRecordingRunner()
    orch, db, audit_path = _make_orch(tmp_path, ado, llm, runner)

    ado.add_ticket(301, "Suppression", "Merci de supprimer l'app inventaire-demo")
    ado.add_human_comment(301, "supprime inventaire-demo stp")
    assert orch.poll_once() == 1

    assert llm.calls == 1
    assert runner.destroys == []
    assert db.get_ticket(301)["status"] == "rejected"
    refused = [e for e in _audit_events(audit_path) if e["event"] == "destroy_refused"]
    assert refused[-1]["author"] == "Jury"
    db.close()


def test_destroy_from_another_ticket_is_allowed_and_audited(tmp_path: Path):
    ado = FakeADO()
    llm = ScriptedLLM(_deploy_or_destroy_llm)
    runner = EnvRecordingRunner()
    orch, db, audit_path = _make_orch(tmp_path, ado, llm, runner)

    ado.add_ticket(310, "Deploy", "app=shop-api region=germanywestcentral team=equipe-hssasbi")
    assert orch.poll_once() == 1
    assert [d["app_name"] for d in db.list_active_deployments()] == ["shop-api"]

    # Jury scenario: deploy on one ticket, destroy from a different ticket.
    ado.add_ticket(311, "Cleanup", "Nettoyage de fin de test")
    ado.add_human_comment(311, "/destroy shop-api")
    assert orch.poll_once() == 1

    assert runner.destroys == ["shop-api"]
    assert db.list_active_deployments() == []
    assert "ticket #310" in ado.tickets[311]["comments"][-1]["text"]
    destroyed = [e for e in _audit_events(audit_path) if e["event"] == "app_destroyed"]
    assert destroyed[-1]["origin_work_item_id"] == 310
    assert destroyed[-1]["author"] == "Jury"
    assert verify_integrity(audit_path)["valid"] is True
    db.close()


def test_destroy_twice_is_refused_the_second_time(tmp_path: Path):
    ado = FakeADO()
    llm = ScriptedLLM(_deploy_or_destroy_llm)
    runner = EnvRecordingRunner()
    orch, db, _ = _make_orch(tmp_path, ado, llm, runner)

    ado.add_ticket(320, "Deploy", "app=shop-api region=germanywestcentral team=equipe-hssasbi")
    orch.poll_once()
    ado.add_ticket(321, "Cleanup 1", "/destroy shop-api")
    orch.poll_once()
    ado.add_ticket(322, "Cleanup 2", "/destroy shop-api")
    orch.poll_once()

    assert runner.destroys == ["shop-api"]
    assert db.get_ticket(322)["status"] == "rejected"
    db.close()
