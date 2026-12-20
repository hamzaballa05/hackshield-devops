import io
import json
import zipfile

import httpx

from agent.src.ado_client import AzureDevOpsClient
from agent.src.config import AgentSettings
from agent.src.llm_client import DeepSeekClient, parse_llm_json
from agent.src.models import html_to_plain_text, is_bot_comment_text


def test_parse_llm_json_strips_think_tags_and_markdown_fences():
    raw = """<think>Analyzing user ticket carefully...</think>
```json
{
  "app_name": "inventaire-achat",
  "region": "Germany West Central",
  "team": "achats",
  "action": "deploy",
  "missing_fields": [],
  "injection_suspected": false,
  "clarification_fr": null
}
```"""
    parsed = parse_llm_json(raw)
    assert parsed.app_name == "inventaire-achat"
    assert parsed.region == "Germany West Central"
    assert parsed.team == "achats"


def test_deepseek_client_retries_without_response_format_on_400():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        calls.append(body)
        if "response_format" in body:
            return httpx.Response(400, json={"error": "response_format unsupported"})
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "app_name": "inv-1",
                                    "region": "germanywestcentral",
                                    "team": "hssasbi",
                                    "action": "deploy",
                                    "missing_fields": [],
                                    "injection_suspected": False,
                                }
                            )
                        }
                    }
                ],
                "usage": {"prompt_tokens": 180, "completion_tokens": 45},
            },
        )

    settings = AgentSettings(openai_api_key="test-key")
    client = DeepSeekClient(settings, http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    extraction, metrics = client.extract_ticket_params("app=inv-1 region=germanywestcentral team=hssasbi")
    assert len(calls) == 2
    assert extraction.app_name == "inv-1"
    assert metrics.prompt_tokens == 180
    assert metrics.completion_tokens == 45
    assert metrics.total_tokens == 225


def test_html_normalization_and_bot_comment_detection():
    html_desc = "<div>Nom : inventaire-prod<br/>R&eacute;gion : Germany West Central</div><p>Equipe : ops</p>"
    plain = html_to_plain_text(html_desc)
    assert plain.splitlines() == [
        "Nom : inventaire-prod",
        "Région : Germany West Central",
        "Equipe : ops",
    ]

    assert is_bot_comment_text("[Hssasbi-Agent] Ticket incomplet")
    assert is_bot_comment_text("FRONT_URL=http://20.79.34.134\nAPI_URL=http://20.79.34.134")
    assert not is_bot_comment_text("Bonjour, la region est Germany West Central")


def test_ado_client_reads_deploy_output_zip_and_log_fallback():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "deploy-output/deploy-output.json",
            json.dumps(
                {
                    "status": "success",
                    "app_name": "inv-zip",
                    "public_ip": "20.1.2.3",
                    "front_url": "http://20.1.2.3/",
                    "api_url": "http://20.1.2.3/",
                }
            ),
        )
    zip_bytes = buf.getvalue()

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "/builds/101/artifacts" in url:
            return httpx.Response(
                200, json={"resource": {"downloadUrl": "https://ado.test/dl/101.zip"}}
            )
        if url == "https://ado.test/dl/101.zip":
            return httpx.Response(200, content=zip_bytes)
        if "/builds/202/artifacts" in url or "/runs/202/artifacts" in url:
            return httpx.Response(404)
        if "/builds/202/logs" in url:
            return httpx.Response(200, json={"value": [{"id": 5, "url": "https://ado.test/logs/202/5"}]})
        if url == "https://ado.test/logs/202/5":
            return httpx.Response(
                200,
                text="TASK [Print]\nFRONT_URL=http://20.9.9.9\nAPI_URL=http://20.9.9.9\nDone",
            )
        return httpx.Response(404)

    settings = AgentSettings(ado_pat="dummy", ado_pipeline_id=7)
    ado = AzureDevOpsClient(settings, http_client=httpx.Client(transport=httpx.MockTransport(handler)))

    out_zip = ado.fetch_deploy_output(101, "inv-zip")
    assert out_zip.front_url == "http://20.1.2.3"
    assert out_zip.api_url == "http://20.1.2.3"

    out_logs = ado.fetch_deploy_output(202, "inv-logs")
    assert out_logs.front_url == "http://20.9.9.9"
    assert out_logs.api_url == "http://20.9.9.9"


def test_ado_state_transition_handles_agile_fallbacks():
    attempted_states = []

    def handler(request: httpx.Request) -> httpx.Response:
        patch_ops = json.loads(request.content.decode("utf-8"))
        state_val = patch_ops[0]["value"]
        attempted_states.append(state_val)
        if state_val == "Resolved":
            return httpx.Response(400, json={"message": "Invalid state Resolved for Issue"})
        return httpx.Response(200, json={"id": 1})

    settings = AgentSettings(ado_pat="dummy")
    ado = AzureDevOpsClient(settings, http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert ado.transition_state(1, "User Story", target_phase="done") is True
    assert attempted_states == ["Resolved", "Closed"]


def test_ado_add_comment_renders_html_line_breaks_and_escapes_text():
    sent_payloads = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent_payloads.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"id": 77})

    settings = AgentSettings(ado_pat="dummy")
    ado = AzureDevOpsClient(settings, http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    cid = ado.add_comment(4, "FRONT_URL=http://20.79.34.134\nAPI_URL=http://20.79.34.134")
    assert cid == 77
    assert sent_payloads[0]["text"] == "FRONT_URL=http://20.79.34.134<br>API_URL=http://20.79.34.134"

    ado.add_comment(4, "Check <tag> & line 2\nline 3")
    assert sent_payloads[1]["text"] == "Check &lt;tag&gt; &amp; line 2<br>line 3"


def test_ado_trigger_pipeline_never_sends_fault_injection():
    sent_payloads = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent_payloads.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"id": 401, "_links": {"web": {"href": "https://ado/run/401"}}})

    settings = AgentSettings(ado_pat="dummy", ado_pipeline_id=6, ado_pipeline_branch="main")
    ado = AzureDevOpsClient(settings, http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    run = ado.trigger_pipeline(app_name="inv-safe", region="germanywestcentral", team="equipe-hssasbi")
    assert run["id"] == 401
    params = sent_payloads[0]["templateParameters"]
    assert set(params.keys()) == {"app_name", "region", "team", "action", "environment"}
    assert params["environment"] == "prod"
    assert "fault_injection" not in params
    assert "expose_api_port_8000" not in params


def test_ado_and_runner_handle_rolled_back_artifact_without_urls():
    import pytest
    from agent.src.pipeline_runner import AzurePipelineRunner, PipelineExecutionError

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "deploy-output/deploy-output.json",
            json.dumps(
                {
                    "status": "rolled_back",
                    "app_name": "inv-rb",
                    "reason": "Deployment failed after Terraform apply; resources destroyed.",
                }
            ),
        )
    zip_bytes = buf.getvalue()

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/pipelines/6/runs?api-version=7.1"):
            return httpx.Response(200, json={"id": 303, "_links": {"web": {"href": "https://ado/run/303"}}})
        if "/pipelines/6/runs/303?api-version=7.1" in url:
            return httpx.Response(200, json={"id": 303, "state": "completed", "result": "failed"})
        if "/builds/303/artifacts" in url:
            return httpx.Response(
                200, json={"resource": {"downloadUrl": "https://ado.test/dl/303.zip"}}
            )
        if url == "https://ado.test/dl/303.zip":
            return httpx.Response(200, content=zip_bytes)
        return httpx.Response(404)

    settings = AgentSettings(ado_pat="dummy", ado_pipeline_id=6, ado_pipeline_branch="main")
    ado = AzureDevOpsClient(settings, http_client=httpx.Client(transport=httpx.MockTransport(handler)))

    rb = ado.fetch_rollback_info(303)
    assert rb is not None
    assert rb["status"] == "rolled_back"

    with pytest.raises(RuntimeError, match="rolled back"):
        ado.fetch_deploy_output(303, "inv-rb")

    runner = AzurePipelineRunner(settings, ado, sleep_fn=lambda _: None)
    with pytest.raises(PipelineExecutionError) as exc_info:
        runner.run_deploy("inv-rb", "germanywestcentral", "equipe-hssasbi")
    assert exc_info.value.rolled_back is True
    assert exc_info.value.run_id == 303
    assert "auto-rollback" in str(exc_info.value)


def test_pipeline_yaml_auto_rollback_structure_and_guards():
    from pathlib import Path
    import re

    pipeline_path = Path(__file__).resolve().parents[2] / "azure-pipelines.yml"
    raw_text = pipeline_path.read_text(encoding="utf-8")

    assert re.search(
        r"-\s+name:\s+fault_injection\s*\n\s+type:\s+boolean\s*\n\s+default:\s+false",
        raw_text,
    )
    assert "##vso[task.setvariable variable=TF_APPLIED]true" in raw_text
    assert (
        "condition: and(failed(), eq(variables['TF_APPLIED'], 'true'), eq('${{ parameters.action }}', 'deploy'))"
        in raw_text
    )
    assert '"status": "rolled_back"' in raw_text
    assert 'rm -rf "$(keyDir)"' in raw_text
    assert "condition: always()" in raw_text

    # Isolate the Auto-rollback step block and ensure it runs terraform destroy without emitting URLs
    rb_match = re.search(
        r'Auto-rollback triggered.*?(?=displayName:\s*"4a - Auto-rollback)',
        raw_text,
        re.DOTALL,
    )
    assert rb_match is not None
    rollback_script = rb_match.group(0)
    assert "terraform destroy" in rollback_script
    assert "FRONT_URL=" not in rollback_script
    assert "API_URL=" not in rollback_script
