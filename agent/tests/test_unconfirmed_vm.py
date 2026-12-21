"""A VM that may exist in Azure must never be invisible to the agent."""

import json
from pathlib import Path

import httpx
import pytest

from agent.src.config import AgentSettings
from agent.src.models import DeployOutput, LLMExtraction
from agent.src.pipeline_runner import AzurePipelineRunner, PipelineExecutionError
from agent.tests.test_orchestrator_e2e import FakeADO, ScriptedLLM
from agent.tests.test_params_chatops import EnvRecordingRunner, _make_orch

OK = DeployOutput(app_name="shop-api", front_url="http://192.0.2.1", api_url="http://192.0.2.1")
RUNNING = {"state": "inProgress"}


def _done(result: str) -> dict:
    return {"state": "completed", "result": result}


class FakePipelineADO:
    """Azure DevOps answers in order; the last one repeats. Exceptions are raised."""

    def __init__(self, runs, output=OK, rollback=None) -> None:
        self._answers = {"runs": list(runs), "output": self._list(output), "rollback": self._list(rollback)}
        self.triggered = 0

    @staticmethod
    def _list(value):
        return list(value) if isinstance(value, list) else [value]

    def _next(self, name: str):
        answers = self._answers[name]
        value = answers.pop(0) if len(answers) > 1 else answers[0]
        if isinstance(value, Exception):
            raise value
        return value

    def trigger_pipeline(self, **_):
        self.triggered += 1
        return {"id": self.triggered}

    def get_pipeline_run(self, run_id):
        return self._next("runs")

    def fetch_deploy_output(self, run_id, app_name):
        return self._next("output")

    def fetch_rollback_info(self, run_id):
        return self._next("rollback")


def _runner(ado: FakePipelineADO, monkeypatch) -> AzurePipelineRunner:
    clock = [0.0]
    monkeypatch.setattr("agent.src.pipeline_runner.time.monotonic", lambda: clock[0])

    def sleep(seconds: float) -> None:
        clock[0] += seconds

    settings = AgentSettings(pipeline_timeout_sec=60, pipeline_poll_sec=15)
    return AzurePipelineRunner(settings, ado, sleep_fn=sleep)  # type: ignore[arg-type]


def _deploy(runner):
    return runner.run_deploy(app_name="shop-api", region="germanywestcentral", team="t1")


@pytest.mark.parametrize(
    "ado, vm_may_exist, retryable",
    [
        (FakePipelineADO([RUNNING]), True, False),
        (FakePipelineADO([_done("succeeded")], output=RuntimeError("no artifact")), True, False),
        (FakePipelineADO([_done("canceled")]), True, False),
        (FakePipelineADO([_done("failed")], rollback={"status": "rollback_failed"}), True, True),
        (FakePipelineADO([_done("failed")], rollback=httpx.ConnectError("down")), True, True),
        (FakePipelineADO([_done("failed")]), False, True),
        (FakePipelineADO([_done("failed")], rollback={"status": "rolled_back"}), False, True),
    ],
    ids=["timeout", "unreadable", "canceled", "rollback-failed", "report-unknown", "no-vm", "rolled-back"],
)
def test_runner_reports_whether_a_vm_may_remain(ado, vm_may_exist, retryable, monkeypatch):
    with pytest.raises(PipelineExecutionError) as exc_info:
        _deploy(_runner(ado, monkeypatch))
    assert exc_info.value.vm_may_exist is vm_may_exist
    assert exc_info.value.retryable is retryable


def test_runner_survives_network_errors_while_waiting_and_reading(monkeypatch):
    ado = FakePipelineADO(
        [httpx.ConnectError("down"), RUNNING, _done("succeeded")],
        output=[httpx.ReadTimeout("slow"), OK],
    )
    assert _deploy(_runner(ado, monkeypatch)).front_url == OK.front_url
    assert ado.triggered == 1


class FailingRunner(EnvRecordingRunner):
    """Raises the given errors in order, then deploys normally."""

    def __init__(self, *errors: PipelineExecutionError) -> None:
        super().__init__()
        self.errors = list(errors)
        self.attempts = 0

    def run_deploy(self, app_name, region, team, environment="prod"):
        self.attempts += 1
        if self.errors:
            raise self.errors.pop(0)
        return super().run_deploy(app_name, region, team, environment)


def _lost(retryable: bool = False) -> PipelineExecutionError:
    return PipelineExecutionError("lost", run_id=7, vm_may_exist=True, retryable=retryable)


def _setup(tmp_path: Path, runner, ttl_hours=None):
    ado = FakeADO()
    llm = ScriptedLLM(
        lambda _: LLMExtraction(
            app_name="shop-api", region="germanywestcentral", team="t1", ttl_hours=ttl_hours
        )
    )
    orch, db, audit_path = _make_orch(tmp_path, ado, llm, runner)
    ado.add_ticket(1, "Deploy", "deployer shop-api")
    return ado, orch, db, audit_path


def test_lost_vm_is_tracked_once_and_can_be_destroyed(tmp_path: Path):
    runner = FailingRunner(_lost())
    ado, orch, db, audit_path = _setup(tmp_path, runner)
    for _ in range(4):
        orch.poll_once()

    assert runner.attempts == 1
    assert db.get_ticket(1)["status"] == "failed"
    assert db.get_finops_summary()["active_vcpus"] == 2
    assert "/destroy shop-api" in ado.tickets[1]["comments"][-1]["text"]
    events = [json.loads(line)["event"] for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert events.count("unconfirmed_vm_tracked") == 1

    ado.add_human_comment(1, "/health shop-api")
    orch.poll_once()
    assert "inconnue" in ado.tickets[1]["comments"][-1]["text"]

    ado.add_human_comment(1, "/destroy shop-api")
    orch.poll_once()
    assert runner.destroys == ["shop-api"]
    assert db.list_active_deployments() == []


def test_lost_vm_keeps_its_ttl(tmp_path: Path):
    runner = FailingRunner(_lost())
    _, orch, db, _ = _setup(tmp_path, runner, ttl_hours=4)
    orch.poll_once()
    assert orch._sweep_expired_deployments(now_iso="2999-01-01T00:00:00+00:00") == 1
    assert runner.destroys == ["shop-api"]


@pytest.mark.parametrize(
    "second_error, tracked, status",
    [
        (PipelineExecutionError("gate", run_id=8), True, "failed"),
        (PipelineExecutionError("clean", run_id=8, rolled_back=True), False, "rolled_back"),
        (None, True, "deployed"),
    ],
    ids=["second-run-fails", "second-run-rolls-back", "second-run-succeeds"],
)
def test_retry_after_failed_rollback(tmp_path: Path, second_error, tracked, status):
    runner = FailingRunner(*[e for e in (_lost(retryable=True), second_error) if e])
    ado, orch, db, _ = _setup(tmp_path, runner)
    orch.poll_once()

    assert runner.attempts == 2
    assert db.get_ticket(1)["status"] == status
    assert bool(db.get_active_deployment("shop-api")) is tracked
    warned = "Une VM existe peut-etre" in ado.tickets[1]["comments"][-1]["text"]
    assert warned is (status == "failed")


def test_failure_without_vm_does_not_use_quota(tmp_path: Path):
    errors = [PipelineExecutionError("gate", run_id=n) for n in (1, 2)]
    ado, orch, db, _ = _setup(tmp_path, FailingRunner(*errors))
    orch.poll_once()
    assert db.list_active_deployments() == []
    assert "Une VM existe peut-etre" not in ado.tickets[1]["comments"][-1]["text"]


def test_lost_redeploy_keeps_known_urls(tmp_path: Path):
    runner = FailingRunner()
    ado, orch, db, _ = _setup(tmp_path, runner)
    orch.poll_once()
    before = db.get_active_deployment("shop-api")
    runner.errors = [_lost()]
    ado.add_human_comment(1, "redeployer")
    orch.poll_once()
    assert db.get_ticket(1)["status"] == "failed"
    assert db.get_active_deployment("shop-api") == before


def test_vm_is_tracked_even_if_the_success_comment_fails(tmp_path: Path):
    ado, orch, db, _ = _setup(tmp_path, FailingRunner())
    post = ado.add_comment

    def flaky(wid: int, text: str) -> int:
        if "Deploiement termine" in text:
            raise httpx.ConnectError("down")
        return post(wid, text)

    ado.add_comment = flaky
    orch.poll_once()
    assert db.get_active_deployment("shop-api")["front_url"]
