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
