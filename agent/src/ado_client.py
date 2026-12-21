import base64
import html
import io
import json
import logging
import re
import zipfile
from typing import Any
from urllib.parse import quote

import httpx

from .config import AgentSettings
from .models import (
    DeployOutput,
    TicketComment,
    TicketSnapshot,
    html_to_plain_text,
    is_bot_comment_text,
)

log = logging.getLogger("hssasbi-agent.ado")

_FRONT_LOG_RE = re.compile(r"FRONT_URL=(https?://[^\s\"'<>]+)")
_API_LOG_RE = re.compile(r"API_URL=(https?://[^\s\"'<>]+)")


class AzureDevOpsClient:
    def __init__(self, settings: AgentSettings, http_client: httpx.Client | None = None) -> None:
        self._settings = settings
        self._base = f"{settings.ado_org_url}/{quote(settings.ado_project)}"
        if settings.ado_auth_mode == "bearer":
            auth_header = f"Bearer {settings.ado_bearer_token}"
        else:
            token_bytes = f":{settings.ado_pat}".encode("utf-8")
            basic = base64.b64encode(token_bytes).decode("ascii")
            auth_header = f"Basic {basic}"
        self._headers = {
            "Authorization": auth_header,
            "Accept": "application/json",
        }
        self._client = http_client or httpx.Client(timeout=30.0)

    def list_candidate_work_item_ids(self, top: int = 50) -> list[int]:
        wiql = {
            "query": (
                "SELECT [System.Id] FROM WorkItems "
                "WHERE [System.TeamProject] = @project "
                "AND [System.WorkItemType] IN ('User Story', 'Issue', 'Task', 'Bug', 'Product Backlog Item') "
                "AND [System.State] <> 'Removed' "
                "ORDER BY [System.ChangedDate] DESC"
            )
        }
        url = f"{self._base}/_apis/wit/wiql?$top={top}&api-version=7.1"
        resp = self._client.post(
            url,
            headers={**self._headers, "Content-Type": "application/json"},
            json=wiql,
        )
        resp.raise_for_status()
        items = resp.json().get("workItems") or []
        return [int(item["id"]) for item in items if "id" in item]

    def get_ticket_snapshot(
        self, work_item_id: int, known_bot_comment_ids: set[int] | None = None
    ) -> TicketSnapshot:
        known_bot_ids = known_bot_comment_ids or set()
        wi_url = f"{self._base}/_apis/wit/workitems/{work_item_id}?api-version=7.1"
        wi_resp = self._client.get(wi_url, headers=self._headers)
        wi_resp.raise_for_status()
        fields = wi_resp.json().get("fields") or {}

        comments_url = (
            f"{self._base}/_apis/wit/workItems/{work_item_id}/comments?$top=100&api-version=7.1-preview.4"
        )
        c_resp = self._client.get(comments_url, headers=self._headers)
        c_resp.raise_for_status()
        raw_comments = sorted(c_resp.json().get("comments") or [], key=lambda c: int(c.get("id", 0)))

        human_comments: list[TicketComment] = []
        last_is_bot = False
        for c in raw_comments:
            cid = int(c.get("id", 0))
            raw_text = c.get("text") or ""
            is_bot = (cid in known_bot_ids) or is_bot_comment_text(raw_text)
            last_is_bot = is_bot
            if not is_bot:
                plain = html_to_plain_text(raw_text)
                if plain:
                    author = (c.get("createdBy") or {}).get("displayName") or ""
                    # An edited comment carries the identity of whoever wrote its current text.
                    writer = c.get("modifiedBy") or c.get("createdBy") or {}
                    author_id = str(writer.get("uniqueName") or "")
                    human_comments.append(
                        TicketComment(id=cid, author=author, author_id=author_id, text=plain)
                    )

        return TicketSnapshot(
            work_item_id=work_item_id,
            work_item_type=str(fields.get("System.WorkItemType") or "User Story"),
            title=html_to_plain_text(str(fields.get("System.Title") or "")),
            description=html_to_plain_text(str(fields.get("System.Description") or "")),
            state=str(fields.get("System.State") or "New"),
            human_comments=human_comments,
            last_comment_is_bot=last_is_bot,
        )

    def add_comment(self, work_item_id: int, text: str) -> int | None:
        url = f"{self._base}/_apis/wit/workItems/{work_item_id}/comments?api-version=7.1-preview.4"
        escaped_lines = [html.escape(line) for line in text.replace("\r\n", "\n").split("\n")]
        html_body = "<br>".join(escaped_lines)
        resp = self._client.post(
            url,
            headers={**self._headers, "Content-Type": "application/json"},
            json={"text": html_body},
        )
        resp.raise_for_status()
        cid = resp.json().get("id")
        return int(cid) if cid is not None else None

    def transition_state(
        self, work_item_id: int, work_item_type: str, target_phase: str = "done"
    ) -> bool:
        if target_phase == "active":
            candidates = ["Active", "Doing", "In Progress"]
        else:
            if work_item_type in {"Task", "Issue"}:
                candidates = ["Closed", "Resolved", "Done"]
            else:
                candidates = ["Resolved", "Closed", "Done"]

        url = f"{self._base}/_apis/wit/workitems/{work_item_id}?api-version=7.1"
        patch_headers = {**self._headers, "Content-Type": "application/json-patch+json"}

        for state_name in candidates:
            body = [{"op": "add", "path": "/fields/System.State", "value": state_name}]
            resp = self._client.patch(url, headers=patch_headers, json=body)
            if resp.is_success:
                return True
        log.warning("Could not transition work item %s (%s) to %s", work_item_id, work_item_type, target_phase)
        return False

    def trigger_pipeline(
        self,
        app_name: str,
        region: str,
        team: str,
        action: str = "deploy",
        environment: str = "prod",
    ) -> dict[str, Any]:
        if self._settings.ado_pipeline_id <= 0:
            raise RuntimeError("ADO_PIPELINE_ID must be > 0 in azure pipeline mode")

        branch = self._settings.ado_pipeline_branch
        ref_name = branch if branch.startswith("refs/") else f"refs/heads/{branch}"
        url = f"{self._base}/_apis/pipelines/{self._settings.ado_pipeline_id}/runs?api-version=7.1"
        payload = {
            "resources": {"repositories": {"self": {"refName": ref_name}}},
            "templateParameters": {
                "app_name": app_name,
                "region": region,
                "team": team,
                "action": action,
                "environment": environment,
            },
        }
        resp = self._client.post(
            url,
            headers={**self._headers, "Content-Type": "application/json"},
            json=payload,
        )
        resp.raise_for_status()
        return resp.json()

    def get_pipeline_run(self, run_id: int) -> dict[str, Any]:
        url = f"{self._base}/_apis/pipelines/{self._settings.ado_pipeline_id}/runs/{run_id}?api-version=7.1"
        resp = self._client.get(url, headers=self._headers)
        resp.raise_for_status()
        return resp.json()

    def fetch_deploy_output_artifact(self, run_id: int) -> dict[str, Any] | None:
        return self._try_build_artifact_zip(run_id) or self._try_pipeline_signed_artifact(run_id)

    def fetch_rollback_info(self, run_id: int) -> dict[str, Any] | None:
        """Return the rollback report of a failed run: `rolled_back` or `rollback_failed`."""
        parsed = self.fetch_deploy_output_artifact(run_id)
        if isinstance(parsed, dict):
            status = str(parsed.get("status", "")).lower()
            if status in {"rolled_back", "rollback_failed"}:
                return {**parsed, "status": status}
        return None

    def fetch_deploy_output(self, run_id: int, app_name: str) -> DeployOutput:
        parsed = self.fetch_deploy_output_artifact(run_id)
        if parsed:
            status = str(parsed.get("status", "success")).lower()
            if status == "rolled_back":
                reason = str(parsed.get("reason") or "auto-rollback triggered after apply")
                raise RuntimeError(f"Deployment for '{app_name}' was rolled back: {reason}")
            if status != "success":
                raise RuntimeError(f"Deployment for '{app_name}' reported non-success status '{status}'")
            front = str(parsed["front_url"]).rstrip("/")
            api = str(parsed["api_url"]).rstrip("/")
            return DeployOutput(
                status=status,
                app_name=str(parsed.get("app_name", app_name)),
                public_ip=str(parsed.get("public_ip", "")),
                front_url=front,
                api_url=api,
                run_id=run_id,
            )

        log_urls = self._try_extract_urls_from_logs(run_id)
        if log_urls:
            front, api = log_urls
            return DeployOutput(
                status="success",
                app_name=app_name,
                front_url=front.rstrip("/"),
                api_url=api.rstrip("/"),
                run_id=run_id,
            )

        raise RuntimeError(
            f"Pipeline run {run_id} succeeded, but neither deploy-output.json nor FRONT_URL/API_URL logs were found"
        )

    def _try_build_artifact_zip(self, run_id: int) -> dict[str, Any] | None:
        meta_url = (
            f"{self._base}/_apis/build/builds/{run_id}/artifacts?artifactName=deploy-output&api-version=7.1"
        )
        resp = self._client.get(meta_url, headers=self._headers)
        if not resp.is_success:
            return None
        download_url = ((resp.json().get("resource") or {}).get("downloadUrl")) or ""
        if not download_url:
            return None

        dl_resp = self._client.get(download_url, headers=self._headers, follow_redirects=True)
        if not dl_resp.is_success:
            return None

        with zipfile.ZipFile(io.BytesIO(dl_resp.content)) as zf:
            for member in zf.namelist():
                if member.endswith("deploy-output.json"):
                    return json.loads(zf.read(member).decode("utf-8"))
        return None

    def _try_pipeline_signed_artifact(self, run_id: int) -> dict[str, Any] | None:
        url = (
            f"{self._base}/_apis/pipelines/{self._settings.ado_pipeline_id}/runs/{run_id}/artifacts"
            "?artifactName=deploy-output&$expand=signedContent&api-version=7.1-preview.1"
        )
        resp = self._client.get(url, headers=self._headers)
        if not resp.is_success:
            return None
        signed_url = ((resp.json().get("signedContent") or {}).get("url")) or ""
        if not signed_url:
            return None

        dl_resp = self._client.get(signed_url, follow_redirects=True)
        if not dl_resp.is_success:
            return None

        content = dl_resp.content
        if content[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                for member in zf.namelist():
                    if member.endswith("deploy-output.json"):
                        return json.loads(zf.read(member).decode("utf-8"))
        else:
            return json.loads(content.decode("utf-8"))
        return None

    def _try_extract_urls_from_logs(self, run_id: int) -> tuple[str, str] | None:
        logs_url = f"{self._base}/_apis/build/builds/{run_id}/logs?api-version=7.1"
        resp = self._client.get(logs_url, headers=self._headers)
        if not resp.is_success:
            return None
        entries = sorted(resp.json().get("value") or [], key=lambda x: int(x.get("id", 0)), reverse=True)
        front_url: str | None = None
        api_url: str | None = None

        for entry in entries:
            entry_url = entry.get("url")
            if not entry_url:
                continue
            log_resp = self._client.get(entry_url, headers={**self._headers, "Accept": "text/plain"})
            if not log_resp.is_success:
                continue
            text = log_resp.text
            if not front_url:
                m_front = _FRONT_LOG_RE.search(text)
                if m_front:
                    front_url = m_front.group(1)
            if not api_url:
                m_api = _API_LOG_RE.search(text)
                if m_api:
                    api_url = m_api.group(1)
            if front_url and api_url:
                return front_url, api_url
        return None
