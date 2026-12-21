"""The agent state must match what really exists in Azure, and destroy must be restricted."""

from pathlib import Path

import httpx
import pytest

from agent.src.ado_client import AzureDevOpsClient
from agent.src.config import AgentSettings
from agent.src.models import LLMExtraction, TicketComment
from agent.src.pipeline_runner import PipelineExecutionError
from agent.tests.test_orchestrator_e2e import FakeADO, ScriptedLLM
from agent.tests.test_params_chatops import EnvRecordingRunner, _make_orch

OWNER = "owner@example.com"


def _llm(text: str) -> LLMExtraction:
    action = "destroy" if "supprime" in text.lower() else "deploy"
    return LLMExtraction(
        app_name="shop-api", region="germanywestcentral", team="equipe-a", action=action
    )


class IdentityADO(FakeADO):
    """FakeADO whose comments also carry the unique identity of their author."""

    def comment_as(self, wid: int, text: str, author_id: str) -> None:
        self.add_human_comment(wid, text)
        self.tickets[wid]["comments"][-1]["author_id"] = author_id

    def get_ticket_snapshot(self, work_item_id, known_bot_comment_ids=None):
        snap = super().get_ticket_snapshot(work_item_id, known_bot_comment_ids)
        ids = {c["id"]: c.get("author_id", "") for c in self.tickets[work_item_id]["comments"]}
        snap.human_comments = [
            TicketComment(id=c.id, author=c.author, author_id=ids[c.id], text=c.text)
            for c in snap.human_comments
        ]
        return snap


def _deployed(tmp_path: Path, allowed: list[str]):
    ado, runner = IdentityADO(), EnvRecordingRunner()
    orch, db, _ = _make_orch(tmp_path, ado, ScriptedLLM(_llm), runner)
    orch._settings.destroy_allowed_authors = allowed
    ado.add_ticket(1, "Deploy", "deployer shop-api")
    orch.poll_once()
    assert db.get_active_deployment("shop-api")
    return ado, runner, orch, db


def test_failed_healthcheck_still_records_the_vm(tmp_path: Path):
    ado, runner = FakeADO(), EnvRecordingRunner()
    orch, db, _ = _make_orch(
        tmp_path, ado, ScriptedLLM(_llm), runner, hc_fn=lambda *a, **kw: (False, "HTTP 503")
    )
    ado.add_ticket(1, "Deploy", "deployer shop-api")
    orch.poll_once()

    assert db.get_ticket(1)["status"] == "failed"
    assert [d["app_name"] for d in db.list_active_deployments()] == ["shop-api"]

    ado.add_human_comment(1, "/destroy shop-api")
    orch.poll_once()
    assert runner.destroys == ["shop-api"]
    assert db.list_active_deployments() == []


@pytest.mark.parametrize("rolled_back, still_active", [(True, False), (False, True)])
def test_failed_redeploy_keeps_state_in_sync(tmp_path: Path, rolled_back: bool, still_active: bool):
    ado, runner, orch, db = _deployed(tmp_path, ["*"])

    def boom(app_name, region, team, environment="prod"):
        raise PipelineExecutionError("failed", run_id=2, rolled_back=rolled_back)

    runner.run_deploy = boom
    ado.add_ticket(2, "Redeploy", "redeployer shop-api")
    orch.poll_once()
    assert bool(db.get_active_deployment("shop-api")) is still_active


@pytest.mark.parametrize(
    "allowed, author_id, destroyed",
    [
        ([OWNER], OWNER, True),
        ([OWNER], OWNER.upper(), True),
        ([OWNER], "someone@example.com", False),
        ([OWNER], "", False),
        ([], OWNER, False),
        (["*"], "someone@example.com", True),
    ],
)
def test_destroy_is_limited_to_allowed_authors(tmp_path: Path, allowed, author_id, destroyed):
    ado, runner, orch, db = _deployed(tmp_path, allowed)
    ado.comment_as(1, "/destroy shop-api", author_id)
    orch.poll_once()
    assert runner.destroys == (["shop-api"] if destroyed else [])
    assert bool(db.get_active_deployment("shop-api")) is not destroyed


def test_restricted_destroy_ignores_description_and_free_text(tmp_path: Path):
    ado, runner, orch, _ = _deployed(tmp_path, [OWNER])
    ado.add_ticket(2, "Cleanup", "/destroy shop-api")
    ado.add_ticket(3, "Cleanup", "supprime shop-api")
    ado.comment_as(3, "merci", OWNER)
    orch.poll_once()
    assert runner.destroys == []


def test_comment_identity_is_the_last_editor():
    comments = [
        {"id": 1, "text": "a", "createdBy": {"displayName": "Owner", "uniqueName": OWNER}},
        {
            "id": 2,
            "text": "b",
            "createdBy": {"displayName": "Owner", "uniqueName": OWNER},
            "modifiedBy": {"displayName": "Other", "uniqueName": "other@example.com"},
        },
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        if "/comments" in request.url.path:
            return httpx.Response(200, json={"comments": comments})
        return httpx.Response(200, json={"fields": {"System.Title": "t"}})

    ado = AzureDevOpsClient(
        AgentSettings(ado_pat="dummy"),
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    snap = ado.get_ticket_snapshot(1)
    assert [c.author_id for c in snap.human_comments] == [OWNER, "other@example.com"]


def test_destroy_allowlist_is_read_from_env(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("DESTROY_ALLOWED_AUTHORS", f" {OWNER} , b@example.com,")
    settings = AgentSettings.from_env(env_file=tmp_path / "missing.env")
    assert settings.destroy_allowed_authors == [OWNER, "b@example.com"]
