"""Partial terraform apply must arm the targeted auto-rollback only when resources exist.

The apply snippet is extracted from azure-pipelines.yml and executed with a fake
`terraform` binary, so the test checks the real pipeline logic, not a copy of it.
"""

import os
import re
import subprocess
import textwrap
from pathlib import Path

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


def _run(tmp_path: Path, state_list_output: str) -> subprocess.CompletedProcess:
    fake = tmp_path / "terraform"
    fake.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "apply" ]; then echo "connection may have been reset" >&2; exit 1; fi\n'
        f'if [ "$1" = "state" ]; then printf "%s" "{state_list_output}"; exit 0; fi\n'
        "exit 0\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    (tmp_path / "tfplan").write_text("plan", encoding="utf-8")
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}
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
