"""Partial terraform apply must arm the targeted auto-rollback only when resources exist.

The apply snippet is extracted from azure-pipelines.yml and executed with a fake
`terraform` binary, so the test checks the real pipeline logic, not a copy of it.
"""

import json
import os
import re
import subprocess
import textwrap
from pathlib import Path

import pytest
import yaml

PIPELINE = Path(__file__).resolve().parents[2] / "azure-pipelines.yml"
SETVAR = "##vso[task.setvariable variable=TF_APPLIED]true"


def _apply_snippet() -> str:
    text = PIPELINE.read_text(encoding="utf-8")
    match = re.search(
        r"^( +)if ! terraform apply -input=false tfplan; then\n.*?^\1fi\n",
        text,
        re.MULTILINE | re.DOTALL,
    )
    assert match, "apply failure handler not found in azure-pipelines.yml"
    return textwrap.dedent(match.group(0))


def _run(
    tmp_path: Path, state_list_output: str, preexists: str = "false", state_exit: int = 0
) -> subprocess.CompletedProcess:
    fake = tmp_path / "terraform"
    fake.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "apply" ]; then echo "connection may have been reset" >&2; exit 1; fi\n'
        f'if [ "$1" = "state" ]; then printf "%s" "{state_list_output}"; exit {state_exit}; fi\n'
        "exit 0\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    (tmp_path / "tfplan").write_text("plan", encoding="utf-8")
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "APP_PREEXISTS": preexists}
    script = "set -euo pipefail\n" + _apply_snippet() + 'echo "UNREACHABLE"\n'
    return subprocess.run(
        ["bash", "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True
    )


def test_partial_apply_with_resources_arms_rollback_and_fails(tmp_path: Path):
    result = _run(tmp_path, "azurerm_public_ip.pip\\nazurerm_virtual_network.vnet\\n")
    assert result.returncode == 1
    assert SETVAR in result.stdout
    assert "UNREACHABLE" not in result.stdout
    assert not (tmp_path / "tfplan").exists()


def test_failed_apply_with_empty_state_does_not_arm_rollback(tmp_path: Path):
    result = _run(tmp_path, "")
    assert result.returncode == 1
    assert SETVAR not in result.stdout


@pytest.mark.parametrize(
    "message, armed",
    [("connection reset by peer", True), ("No state file was found!", False)],
)
def test_unreadable_state_arms_rollback_but_missing_state_does_not(tmp_path: Path, message, armed):
    result = _run(tmp_path, message, state_exit=1)
    assert result.returncode == 1
    assert (SETVAR in result.stdout) is armed


@pytest.mark.parametrize("destroy_exit, status", [(0, "rolled_back"), (1, "rollback_failed")])
def test_rollback_report_tells_whether_resources_remain(tmp_path: Path, destroy_exit, status):
    steps = yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))["steps"]
    deploy = next(v for s in steps for k, v in s.items() if "'deploy'" in k)
    rollback = next(s for s in deploy if "Auto-rollback" in s.get("displayName", ""))
    publish = next(s for s in deploy if "Publish rollback" in s.get("displayName", ""))
    # The report must be published in both cases, so under the same condition as the rollback.
    assert publish["condition"] == rollback["condition"]

    script = re.sub(r"\$\{\{ parameters\.\w+ \}\}", "shop-api", rollback["bash"])
    script = script.replace("$(Build.ArtifactStagingDirectory)", str(tmp_path / "out"))
    script = script.replace("$(cat $(keyDir)/id_inventaire.pub)", "key").replace("$(SSH_CIDR)", "x")
    (tmp_path / "infra").mkdir()
    fake = tmp_path / "terraform"
    fake.write_text(f"#!/bin/sh\nexit {destroy_exit}\n", encoding="utf-8")
    fake.chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}
    result = subprocess.run(["bash", "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True)

    assert result.returncode == destroy_exit, result.stderr
    report = json.loads((tmp_path / "out/deploy-output/deploy-output.json").read_text(encoding="utf-8"))
    assert report["status"] == status


def test_failed_redeploy_of_existing_app_never_arms_rollback(tmp_path: Path):
    result = _run(tmp_path, "azurerm_linux_virtual_machine.vm\\n", preexists="true")
    assert result.returncode == 1
    assert SETVAR not in result.stdout


def _arming_snippet() -> str:
    """From the end of the apply handler to the end of the TF_APPLIED decision."""
    text = PIPELINE.read_text(encoding="utf-8")
    match = re.search(
        r'^( +)if \[ "\$APP_PREEXISTS" = "true" \]; then\n +echo "Existing app updated.*?^\1fi\n',
        text,
        re.MULTILINE | re.DOTALL,
    )
    assert match, "TF_APPLIED decision not found in azure-pipelines.yml"
    return textwrap.dedent(match.group(0))


@pytest.mark.parametrize("preexists, armed", [("false", True), ("true", False)])
def test_successful_apply_arms_rollback_only_for_new_apps(preexists: str, armed: bool):
    env = {**os.environ, "APP_PREEXISTS": preexists}
    result = subprocess.run(
        ["bash", "-euc", _arming_snippet()], env=env, capture_output=True, text=True, check=True
    )
    assert (SETVAR in result.stdout) is armed


@pytest.mark.parametrize(
    "actions, expected",
    [
        (["create"], "false"),
        (["no-op"], "true"),
        (["update"], "true"),
        (["delete", "create"], "true"),
        (None, "true"),  # VM missing from the plan: stay on the safe side
    ],
)
def test_plan_inspection_detects_existing_app(tmp_path: Path, actions, expected: str):
    match = re.search(r"^ +(APP_PREEXISTS=.*)$", PIPELINE.read_text(encoding="utf-8"), re.MULTILINE)
    assert match
    changes = [{"type": "azurerm_public_ip", "change": {"actions": ["create"]}}]
    if actions:
        changes.append({"type": "azurerm_linux_virtual_machine", "change": {"actions": actions}})
    (tmp_path / "tfplan.json").write_text(json.dumps({"resource_changes": changes}), encoding="utf-8")
    result = subprocess.run(
        ["bash", "-euc", match.group(1) + '\necho "$APP_PREEXISTS"'],
        cwd=tmp_path, capture_output=True, text=True, check=True,
    )
    assert result.stdout.strip() == expected
