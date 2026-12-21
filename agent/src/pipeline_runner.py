import logging
import os
import time
from typing import Protocol

import httpx

from .ado_client import AzureDevOpsClient
from .config import AgentSettings
from .models import DeployOutput

log = logging.getLogger("hssasbi-agent.runner")

_RESULT_FETCH_ATTEMPTS = 3


class PipelineExecutionError(RuntimeError):
    def __init__(
        self,
        message: str,
        run_id: int | None = None,
        run_url: str | None = None,
        rolled_back: bool = False,
        vm_may_exist: bool = False,
        retryable: bool = True,
    ) -> None:
        super().__init__(message)
        self.run_id = run_id
        self.run_url = run_url
        self.rolled_back = rolled_back
        # The run may have left a VM behind: the caller must keep tracking it.
        self.vm_may_exist = vm_may_exist
        # False when a new run could overlap or repeat a run that already did its work.
        self.retryable = retryable


class PipelineRunner(Protocol):
    @property
    def requires_live_healthcheck(self) -> bool: ...

    def run_deploy(
        self, app_name: str, region: str, team: str, environment: str = "prod"
    ) -> DeployOutput: ...

    def run_destroy(
        self, app_name: str, region: str, team: str, environment: str = "prod"
    ) -> None: ...


class MockPipelineRunner:
    def __init__(self, mock_public_ip: str | None = None) -> None:
        self._mock_ip = (mock_public_ip or os.getenv("MOCK_PUBLIC_IP", "")).strip()
        self._counter = 1000

    @property
    def requires_live_healthcheck(self) -> bool:
        return bool(self._mock_ip)

    def run_deploy(
        self, app_name: str, region: str, team: str, environment: str = "prod"
    ) -> DeployOutput:
        self._counter += 1
        host = self._mock_ip if self._mock_ip else f"mock-{app_name}.local"
        base_url = f"http://{host}"
        return DeployOutput(
            status="success",
            app_name=app_name,
            public_ip=self._mock_ip or "127.0.0.1",
            front_url=base_url,
            api_url=base_url,
            run_id=self._counter,
            run_url=f"https://dev.azure.com/mock/run/{self._counter}",
            duration_sec=2,
        )

    def run_destroy(
        self, app_name: str, region: str, team: str, environment: str = "prod"
    ) -> None:
        self._counter += 1


class AzurePipelineRunner:
    def __init__(
        self,
        settings: AgentSettings,
        ado_client: AzureDevOpsClient,
        sleep_fn=time.sleep,
    ) -> None:
        self._settings = settings
        self._ado = ado_client
        self._sleep = sleep_fn

    @property
    def requires_live_healthcheck(self) -> bool:
        return True

    def run_deploy(
        self, app_name: str, region: str, team: str, environment: str = "prod"
    ) -> DeployOutput:
        t0 = time.monotonic()
        run_id, run_url = self._trigger_and_wait(
            app_name, region, team, action="deploy", environment=environment
        )
        output = self._fetch_output(run_id, run_url, app_name)
        output.run_id = run_id
        output.run_url = run_url
        output.duration_sec = int(time.monotonic() - t0)
        return output

    def _fetch_output(self, run_id: int, run_url: str | None, app_name: str) -> DeployOutput:
        """The run succeeded, so the VM exists even if its result cannot be read."""
        last_error: Exception | None = None
        for attempt in range(_RESULT_FETCH_ATTEMPTS):
            if attempt:
                self._sleep(self._settings.pipeline_poll_sec)
            try:
                return self._ado.fetch_deploy_output(run_id=run_id, app_name=app_name)
            except Exception as exc:
                last_error = exc
        raise PipelineExecutionError(
            f"Pipeline run #{run_id} reussi, mais son resultat est illisible : {last_error}",
            run_id=run_id,
            run_url=run_url,
            vm_may_exist=True,
            retryable=False,
        ) from last_error

    def run_destroy(
        self, app_name: str, region: str, team: str, environment: str = "prod"
    ) -> None:
        self._trigger_and_wait(app_name, region, team, action="destroy", environment=environment)

    def _trigger_and_wait(
        self, app_name: str, region: str, team: str, action: str, environment: str = "prod"
    ) -> tuple[int, str | None]:
        triggered = self._ado.trigger_pipeline(
            app_name=app_name,
            region=region,
            team=team,
            action=action,
            environment=environment,
        )
        run_id = int(triggered["id"])
        run_url = ((triggered.get("_links") or {}).get("web") or {}).get("href")

        deadline = time.monotonic() + self._settings.pipeline_timeout_sec
        while time.monotonic() < deadline:
            try:
                status_data = self._ado.get_pipeline_run(run_id)
            except (httpx.HTTPError, ValueError) as exc:
                # The run goes on without us: keep waiting instead of starting another one.
                log.warning("Cannot read pipeline run #%s, will ask again: %s", run_id, exc)
                self._sleep(self._settings.pipeline_poll_sec)
                continue
            state = str(status_data.get("state") or "").lower()
            if state == "completed":
                result = str(status_data.get("result") or "").lower()
                if result == "succeeded":
                    return run_id, run_url
                rollback_info = None
                # A canceled run may have been stopped after the VM was created.
                vm_may_exist = result != "failed"
                if action == "deploy":
                    try:
                        rollback_info = self._ado.fetch_rollback_info(run_id)
                    except Exception:
                        vm_may_exist = True
                if rollback_info and rollback_info["status"] == "rollback_failed":
                    raise PipelineExecutionError(
                        f"Pipeline run #{run_id} echoue et son auto-rollback n'a pas abouti.",
                        run_id=run_id,
                        run_url=run_url,
                        vm_may_exist=True,
                    )
                if rollback_info:
                    reason = str(rollback_info.get("reason") or "post-apply failure")
                    raise PipelineExecutionError(
                        f"Pipeline run #{run_id} echoue puis annule (auto-rollback execute, 2 vCPU liberes). Motif : {reason}",
                        run_id=run_id,
                        run_url=run_url,
                        rolled_back=True,
                    )
                raise PipelineExecutionError(
                    f"Pipeline run #{run_id} echoue (result={result or 'unknown'}).",
                    run_id=run_id,
                    run_url=run_url,
                    vm_may_exist=vm_may_exist,
                    retryable=result == "failed",
                )
            self._sleep(self._settings.pipeline_poll_sec)

        raise PipelineExecutionError(
            f"Timeout depasse ({self._settings.pipeline_timeout_sec}s) en attendant le pipeline #{run_id}.",
            run_id=run_id,
            run_url=run_url,
            vm_may_exist=True,
            retryable=False,
        )
