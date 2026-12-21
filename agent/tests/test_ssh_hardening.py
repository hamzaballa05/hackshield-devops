import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PIPELINE_PATH = REPO_ROOT / "azure-pipelines.yml"
REGO_PATH = REPO_ROOT / "infra" / "policy" / "terraform.rego"
VARIABLES_TF_PATH = REPO_ROOT / "infra" / "variables.tf"


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


def _extract_bash_block_by_display_name(pipeline_text: str, display_name_substring: str) -> str:
    """Extract the bash: | block paired with a matching displayName using stdlib only."""
    lines = pipeline_text.splitlines()
    blocks: list[tuple[str, str]] = []
    i = 0
    while i < len(lines):
        m = re.match(r"^(\s*)-\s+bash:\s*\|\s*$", lines[i])
        if not m:
            i += 1
            continue
        step_indent = len(m.group(1))
        i += 1
        body_lines: list[str] = []
        body_indent: int | None = None
        while i < len(lines):
            line = lines[i]
            if line.strip() == "":
                body_lines.append("")
                i += 1
                continue
            cur_indent = len(line) - len(line.lstrip(" "))
            if cur_indent <= step_indent + 2 and re.match(
                r"^\s*(displayName|env|condition|name|continueOnError|- )", line
            ):
                break
            if body_indent is None:
                body_indent = cur_indent
            body_lines.append(line[body_indent:] if len(line) >= body_indent else line.lstrip(" "))
            i += 1

        display_name = ""
        while i < len(lines):
            line = lines[i]
            if line.strip() == "":
                i += 1
                continue
            cur_indent = len(line) - len(line.lstrip(" "))
            if cur_indent <= step_indent:
                break
            dm = re.match(r'^\s*displayName:\s*"([^"]+)"\s*$', line)
            if dm:
                display_name = dm.group(1)
            i += 1

        blocks.append((display_name, "\n".join(body_lines).rstrip() + "\n"))

    for name, body in blocks:
        if display_name_substring in name:
            return body
    raise AssertionError(f"Could not find bash step matching displayName {display_name_substring!r}")


def test_pipeline_resolves_dynamic_runner_ip_cidr_and_guards_override():
    text = _read_text(PIPELINE_PATH)

    step2_idx = text.index('displayName: "2 - Load secrets from Key Vault"')
    step2b_idx = text.index('displayName: "2b - Resolve runner public IP (/32 SSH CIDR)"')
    step3_idx = text.index('displayName: "3 - Terraform init and validate"')
    assert step2_idx < step2b_idx < step3_idx

    block = _extract_bash_block_by_display_name(text, "2b - Resolve runner public IP")
    assert "SSH_CIDR_OVERRIDE" in block
    assert "0.0.0.0/0" in block
    assert "https://api.ipify.org" in block
    assert "https://ifconfig.me" in block
    assert "curl -4 -fsS --max-time 5" in block
    assert "${RUNNER_IP}/32" in block
    assert "##vso[task.setvariable variable=SSH_CIDR]$SSH_CIDR" in block


def test_pipeline_passes_ssh_allowed_cidr_to_plan_rollback_and_destroy():
    text = _read_text(PIPELINE_PATH)

    plan_block = _extract_bash_block_by_display_name(text, "3b/4a - Terraform plan")
    rollback_block = _extract_bash_block_by_display_name(text, "4a - Auto-rollback")
    destroy_block = _extract_bash_block_by_display_name(text, "4b - Terraform destroy")

    for block in (plan_block, rollback_block, destroy_block):
        assert '-var "ssh_allowed_cidr=$(SSH_CIDR)"' in block


def test_pipeline_passes_db_password_via_0600_json_var_file_not_cli_argv():
    text = _read_text(PIPELINE_PATH)
    ansible_block = _extract_bash_block_by_display_name(text, "4a - Ansible deploy and CRUD smoke tests")

    assert "db_password=" not in ansible_block
    assert "umask 077" in ansible_block
    assert "json.dump" in ansible_block
    assert 'os.environ["DB_PWD"]' in ansible_block
    assert 'chmod 600 "$(keyDir)/ansible_vars.json"' in ansible_block
    assert '-e "@$(keyDir)/ansible_vars.json"' in ansible_block
    assert 'trap \'rm -f "$(keyDir)/ansible_vars.json"\' EXIT' in ansible_block
    assert 'rm -f "$(keyDir)/ansible_vars.json"' in ansible_block


def test_pipeline_enables_ssh_host_pinning_with_per_run_known_hosts():
    text = _read_text(PIPELINE_PATH)
    assert "ANSIBLE_HOST_KEY_CHECKING=False" not in text

    ansible_block = _extract_bash_block_by_display_name(text, "4a - Ansible deploy and CRUD smoke tests")
    assert "ANSIBLE_HOST_KEY_CHECKING=True" in ansible_block
    assert (
        '--ssh-common-args="-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$(keyDir)/known_hosts"'
        in ansible_block
    )


def test_pipeline_step5_cleans_keydir_always():
    text = _read_text(PIPELINE_PATH)
    step5_match = re.search(
        r'- bash: \|\n\s+rm -rf "\$\(keyDir\)"\n\s+displayName: "5 - Cleanup temporary SSH keys, var-file and known_hosts"\n\s+condition: always\(\)',
        text,
    )
    assert step5_match is not None


def test_pipeline_preserves_security_gate_and_auto_rollback():
    text = _read_text(PIPELINE_PATH)
    assert "bash ci/security_gate.sh" in text
    assert "conftest test tfplan.json --policy policy --no-color" in text
    assert "##vso[task.setvariable variable=TF_APPLIED]true" in text
    assert "name: fault_injection" in text
    assert "##vso[task.setvariable variable=ROLLBACK_DONE]true" in text


def test_rego_denies_open_ssh_on_nsg_and_preserves_existing_rules():
    rego = _read_text(REGO_PATH)
    assert 'rc.type == "azurerm_network_security_group"' in rego
    assert "rc.change.after != null" in rego
    assert 'rule.destination_port_range == "22"' in rego
    assert '{"*", "0.0.0.0/0", "Internet"}' in rego
    # Existing Rules 1-4 remain intact
    assert "disable_password_authentication != true" in rego
    assert 'size != "Standard_D2als_v6"' in rego
    assert 'location != "germanywestcentral"' in rego
    assert '{"equipe", "evenement", "numero"}' in rego


def test_variables_tf_validates_ssh_allowed_cidr():
    tf = _read_text(VARIABLES_TF_PATH)
    match = re.search(r'variable "ssh_allowed_cidr"\s*\{(.*?)\n\}', tf, re.DOTALL)
    assert match is not None
    block = match.group(1)
    assert not re.search(r"^\s*default\s*=", block, re.MULTILINE), "SSH source must be explicit"
    assert 'endswith(var.ssh_allowed_cidr, "/0")' in block
    assert "validation {" in block
    assert "cidrhost(var.ssh_allowed_cidr, 0)" in block
    assert "error_message" in block


@pytest.mark.skipif(os.name != "posix" or shutil.which("bash") is None, reason="Requires POSIX bash")
def test_step_2b_runtime_behavior_override_and_fallback(tmp_path: Path):
    text = _read_text(PIPELINE_PATH)
    block = _extract_bash_block_by_display_name(text, "2b - Resolve runner public IP")

    def run_step2b(env_extra: dict[str, str], fake_bin: Path | None = None) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.pop("SSH_CIDR_OVERRIDE", None)
        env.update(env_extra)
        if fake_bin is not None:
            env["PATH"] = f"{fake_bin}:{env['PATH']}"
        return subprocess.run(
            ["bash", "-c", block],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    # Valid override accepted
    res = run_step2b({"SSH_CIDR_OVERRIDE": "203.0.113.42/32"})
    assert res.returncode == 0, res.stderr
    assert "##vso[task.setvariable variable=SSH_CIDR]203.0.113.42/32" in res.stdout

    # Open or malformed overrides rejected
    for bad in ("0.0.0.0/0", "10.0.0.0/0", "*", "Internet", "999.1.2.3/32", "203.0.113.1/33", "not-a-cidr"):
        res = run_step2b({"SSH_CIDR_OVERRIDE": bad})
        assert res.returncode != 0, f"Expected override {bad!r} to be rejected"

    # Primary provider succeeds
    bin1 = tmp_path / "bin_primary"
    bin1.mkdir()
    curl1 = bin1 / "curl"
    curl1.write_text("#!/usr/bin/env bash\necho 198.51.100.7\n", encoding="utf-8")
    curl1.chmod(0o755)
    res = run_step2b({}, fake_bin=bin1)
    assert res.returncode == 0, res.stderr
    assert "##vso[task.setvariable variable=SSH_CIDR]198.51.100.7/32" in res.stdout

    # Primary fails -> fallback provider succeeds
    bin2 = tmp_path / "bin_fallback"
    bin2.mkdir()
    curl2 = bin2 / "curl"
    curl2.write_text(
        '#!/usr/bin/env bash\nfor a in "$@"; do\n  if [ "$a" = "https://api.ipify.org" ]; then exit 22; fi\ndone\necho 198.51.100.8\n',
        encoding="utf-8",
    )
    curl2.chmod(0o755)
    res = run_step2b({}, fake_bin=bin2)
    assert res.returncode == 0, res.stderr
    assert "##vso[task.setvariable variable=SSH_CIDR]198.51.100.8/32" in res.stdout

    # Invalid IP returned by provider is rejected
    bin3 = tmp_path / "bin_bad_ip"
    bin3.mkdir()
    curl3 = bin3 / "curl"
    curl3.write_text("#!/usr/bin/env bash\necho 999.0.0.1\n", encoding="utf-8")
    curl3.chmod(0o755)
    res = run_step2b({}, fake_bin=bin3)
    assert res.returncode != 0


@pytest.mark.skipif(os.name != "posix" or shutil.which("bash") is None, reason="Requires POSIX bash")
def test_step_4a_runtime_var_file_permissions_argv_and_cleanup(tmp_path: Path):
    text = _read_text(PIPELINE_PATH)
    block = _extract_bash_block_by_display_name(text, "4a - Ansible deploy and CRUD smoke tests")

    key_dir = tmp_path / "keydir"
    key_dir.mkdir(mode=0o700)
    (key_dir / "id_inventaire").write_text("dummy-key-placeholder\n", encoding="utf-8")
    (key_dir / "id_inventaire").chmod(0o600)

    rendered = (
        block.replace("$(keyDir)", str(key_dir))
        .replace("$(PUBLIC_IP)", "203.0.113.55")
        .replace("${{ parameters.app_name }}", "demo-app")
        .replace("${{ parameters.environment }}", "prod")
    )

    fixture_pwd = "example-local-test-pass"
    capture_file = tmp_path / "captured.json"
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    stub = fake_bin / "ansible-playbook"
    stub.write_text(
        f"""#!{os.environ.get('SHELL', '/bin/sh')}
python3 - "$@" <<'PY'
import json, os, stat, sys
vars_path = {str(key_dir / "ansible_vars.json")!r}
st = os.stat(vars_path)
with open(vars_path, "r", encoding="utf-8") as fh:
    vars_content = json.load(fh)
payload = {{
    "argv": sys.argv[1:],
    "host_key_checking": os.environ.get("ANSIBLE_HOST_KEY_CHECKING"),
    "vars_mode": oct(stat.S_IMODE(st.st_mode)),
    "vars_content": vars_content,
}}
with open({str(capture_file)!r}, "w", encoding="utf-8") as out:
    json.dump(payload, out)
PY
exit "${{STUB_EXIT_CODE:-0}}"
""",
        encoding="utf-8",
    )
    stub.chmod(0o755)

    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}:{env['PATH']}"
    env["DB_PWD"] = fixture_pwd

    # Success run: verify 0600 file, no secret in argv, host pinning enabled, file deleted after run
    res = subprocess.run(["bash", "-c", rendered], env=env, capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr
    captured = json.loads(capture_file.read_text(encoding="utf-8"))
    assert captured["host_key_checking"] == "True"
    assert captured["vars_mode"] == oct(0o600)
    assert captured["vars_content"] == {"db_password": fixture_pwd}
    assert all(fixture_pwd not in arg for arg in captured["argv"])
    assert f"@{key_dir / 'ansible_vars.json'}" in captured["argv"]
    assert any(
        "StrictHostKeyChecking=accept-new" in arg
        and f"UserKnownHostsFile={key_dir / 'known_hosts'}" in arg
        for arg in captured["argv"]
    )
    assert not (key_dir / "ansible_vars.json").exists()

    # Failure run: verify trap still deletes ansible_vars.json
    env["STUB_EXIT_CODE"] = "1"
    res_fail = subprocess.run(["bash", "-c", rendered], env=env, capture_output=True, text=True, check=False)
    assert res_fail.returncode == 1
    assert not (key_dir / "ansible_vars.json").exists()
