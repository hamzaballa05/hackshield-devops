#!/usr/bin/env bash
# =============================================================================
# STEP 0a - OFFLINE security & quality gate (HackShield, equipe hssasbi)
# Runs BEFORE any `az login`. No network needed. Every check is BLOCKING:
# a secret, a tracked sensitive file, a silent override or a failing test
# makes the pipeline exit non-zero *before* any Azure resource is created.
#
# Usage:  ci/security_gate.sh
# Env:    GATE_PYTHON=/path/to/python  (defaults to .venv/bin/python then python3)
# =============================================================================
set -euo pipefail

# Make locally-installed tools (gitleaks, conftest) reachable on the agent.
export PATH="$HOME/.local/bin:$PATH"

# Always operate from the repo root (this script lives in ci/).
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

fail() {
  echo "##vso[task.logissue type=error]SECURITY GATE: $*" 2>/dev/null || true
  echo "[FAIL] GATE FAIL: $*" >&2
  exit 1
}
ok() { echo "[OK] $*"; }

t0=$(date +%s.%N)

# ---------------------------------------------------------------------------
# 1) gitleaks - secret scan of the working tree (filesystem).
# ---------------------------------------------------------------------------
echo "== [1/5] gitleaks (secret scan) =="
command -v gitleaks >/dev/null 2>&1 || fail "gitleaks not installed (see docs/ci-security-gate.md)"
gitleaks dir . --no-banner --redact --config .gitleaks.toml || fail "gitleaks found secret(s)"
ok "no secret detected by gitleaks"

# ---------------------------------------------------------------------------
# 2) E6 - no sensitive file tracked by git, no secret pattern in tracked files.
# ---------------------------------------------------------------------------
echo "== [2/5] E6 (no sensitive file tracked) =="
tracked_bad="$(git ls-files | grep -E '(^|/)\.env$|\.tfstate$|\.tfstate\.|\.pem$|\.key$' || true)"
[ -z "$tracked_bad" ] || fail "sensitive file(s) tracked by git:
$tracked_bad"
# Secret-looking content inside tracked files (PEM private key header, AWS/GitHub/Slack tokens).
# Exclude the gate's own scripts/policies which legitimately contain these *patterns*.
if git grep -I -nE 'BEGIN ([A-Z]+ )?PRIVATE KEY|AKIA[0-9A-Z]{16}|ghp_[0-9A-Za-z]{36}|xox[baprs]-[0-9A-Za-z-]{10,}' -- . \
      ':(exclude)ci/security_gate.sh' ':(exclude)infra/policy/*' ':(exclude).gitleaks.toml' >/dev/null 2>&1; then
  echo "Offending matches:"
  git grep -I -nE 'BEGIN ([A-Z]+ )?PRIVATE KEY|AKIA[0-9A-Z]{16}|ghp_[0-9A-Za-z]{36}|xox[baprs]-[0-9A-Za-z-]{10,}' -- . \
      ':(exclude)ci/security_gate.sh' ':(exclude)infra/policy/*' ':(exclude).gitleaks.toml' || true
  fail "secret-looking pattern found in a tracked file"
fi
ok "no sensitive file / secret pattern tracked"

# ---------------------------------------------------------------------------
# 3) E2 - no silent override of infra inputs:
#    no *.auto.tfvars (auto-loaded by Terraform) and no ansible/host_vars/.
# ---------------------------------------------------------------------------
echo "== [3/5] E2 (no silent override) =="
auto_tfvars="$(find . -path ./.git -prune -o -name '*.auto.tfvars' -print 2>/dev/null || true)"
[ -z "$auto_tfvars" ] || fail "*.auto.tfvars present (could silently override variables):
$auto_tfvars"
[ ! -d ansible/host_vars ] || fail "ansible/host_vars/ present (could silently override ssh_allowed_cidr etc.)"
ok "no *.auto.tfvars and no ansible/host_vars/"

# ---------------------------------------------------------------------------
# 4) pytest - backend + agent + ansible + dashboard unit tests.
# ---------------------------------------------------------------------------
echo "== [4/5] pytest (backend + agent + ansible + dashboard) =="
PY="${GATE_PYTHON:-}"
if [ -z "$PY" ]; then
  if [ -x ".venv/bin/python" ]; then PY=".venv/bin/python"; else PY="python3"; fi
fi
"$PY" -m pytest backend/tests agent/tests ansible/tests dashboard/tests -q || fail "unit tests failed"
ok "unit tests passed"

# ---------------------------------------------------------------------------
# 5) terraform fmt -check + ansible syntax-check.
# ---------------------------------------------------------------------------
echo "== [5/5] terraform fmt + ansible syntax =="
terraform -chdir=infra fmt -check -recursive || fail "terraform fmt (infra) needed"
terraform -chdir=infra/bootstrap fmt -check -recursive || fail "terraform fmt (bootstrap) needed"
ansible-playbook --syntax-check -i "127.0.0.1," ansible/site.yml \
  -e app_name=demo -e public_ip=127.0.0.1 -e db_password=ExampleOnlyNotASecret123 >/dev/null \
  || fail "ansible syntax-check failed"
ok "terraform fmt OK, ansible syntax OK"

t1=$(date +%s.%N)
echo "--------------------------------------------"
printf "[OK] OFFLINE SECURITY GATE PASSED in %.2fs\n" "$(echo "$t1 - $t0" | bc)"
