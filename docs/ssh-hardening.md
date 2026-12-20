# SSH Hardening and Runner Secret Isolation (Phase 2 - Feature 3/8)

Least-privilege SSH network access, CLI-argv secret removal, and per-run SSH host-key pinning for `azure-pipelines.yml`, `infra/variables.tf`, and `infra/policy/terraform.rego`.

## 1. E2 - Dynamic Least-Privilege SSH `/32` CIDR

Previously, `infra/variables.tf` defaulted `ssh_allowed_cidr` to `"*"`, exposing port 22 to the entire Internet during and after deployment.

### Pipeline Runner IP Resolution (Step 2b)
Right after loading Key Vault secrets (Step 2), Step `2b - Resolve runner public IP (/32 SSH CIDR)` computes the exact source CIDR for the Azure DevOps runner:
1. If optional pipeline variable `SSH_CIDR_OVERRIDE` is set and non-empty:
   - Explicitly refuses `0.0.0.0/0` and any `/0` prefix.
   - Validates IPv4 CIDR syntax (`^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$`) and checks that all four octets are in `0..255`.
2. Otherwise, resolves the runner's current public IPv4 with a 2-provider fallback:
   ```bash
   RUNNER_IP=$(curl -4 -fsS --max-time 5 https://api.ipify.org || curl -4 -fsS --max-time 5 https://ifconfig.me)
   ```
   Validates the returned IPv4 address and sets `SSH_CIDR="${RUNNER_IP}/32"`.
3. Exports `SSH_CIDR` as a pipeline variable (`##vso[task.setvariable variable=SSH_CIDR]$SSH_CIDR`) and passes `-var "ssh_allowed_cidr=$(SSH_CIDR)"` to:
   - `terraform plan` (Step `3b/4a`)
   - `terraform destroy` in `4a - Auto-rollback`
   - `terraform destroy` in `4b - Terraform destroy`

### Defense-in-Depth in Terraform and OPA (`conftest`)
- **`infra/variables.tf`**: replaces default `"*"` with fallback `"0.0.0.0/0"` and enforces a `validation` block (`cidrhost` + IPv4 CIDR regex) that rejects wildcards (`"*"`, `"Internet"`) and malformed prefixes at variable evaluation time.
- **`infra/policy/terraform.rego` (Rule 5)**: denies any `azurerm_network_security_group` plan change (`rc.change.after != null`) containing a security rule with `destination_port_range == "22"` and `source_address_prefix` in `{"*", "0.0.0.0/0", "Internet"}`. If a caller runs `terraform plan` without `-var "ssh_allowed_cidr=..."`, the fallback `0.0.0.0/0` is caught and blocked by `conftest` before `terraform apply`.

## 2. E1 - `db_password` via `0600` JSON Var-File

Passing `-e "db_password=$DB_PWD"` on the `ansible-playbook` command line exposes the database secret in `/proc/<pid>/cmdline`, `ps aux`, and process-accounting logs on the runner host.

In Step `4a - Ansible deploy and CRUD smoke tests`:
- `DB_PWD` is passed strictly through the step environment (`env: DB_PWD: $(DB_PWD)`).
- A subshell with `umask 077` runs `python3` using `json.dump({"db_password": os.environ["DB_PWD"]}, fh)` to write `$(keyDir)/ansible_vars.json`, followed by `chmod 600 "$(keyDir)/ansible_vars.json"`.
- `ansible-playbook` loads the secret via `-e "@$(keyDir)/ansible_vars.json"`.
- A `trap 'rm -f "$(keyDir)/ansible_vars.json"' EXIT` plus an explicit `rm -f` right after `ansible-playbook` deletes the file immediately on both success and failure.
- Step 5 (`condition: always()`) wipes the entire `$(keyDir)` directory (`rm -rf "$(keyDir)"`).

## 3. E4 - SSH Host-Key Pinning (`accept-new`) with Per-Run `known_hosts`

Disabling SSH host-key verification globally (`ANSIBLE_HOST_KEY_CHECKING=False`) leaves every subsequent task in the Ansible run exposed to MITM attacks.

In Step `4a - Ansible deploy and CRUD smoke tests`:
- `ANSIBLE_HOST_KEY_CHECKING=False` is replaced by `ANSIBLE_HOST_KEY_CHECKING=True`.
- `ansible-playbook` receives:
  ```text
  --ssh-common-args="-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$(keyDir)/known_hosts"
  ```
- On first connection to a freshly provisioned VM, OpenSSH records the host key in `$(keyDir)/known_hosts` and enforces that exact key for all remaining Ansible tasks and reconnects.
- Because `known_hosts` lives inside the per-run `$(keyDir)` directory and is deleted in Step 5 (`condition: always()`), Azure public IP reuse across separate deployments never triggers false host-key mismatch errors.

## 4. Verification

### Offline Checks
1. Unit and runtime tests:
   ```bash
   pytest agent/tests -v
   ```
   Verifies `azure-pipelines.yml` structure, Step 2b override rejection (`0.0.0.0/0`, malformed CIDRs) and 2-provider curl fallback, Step 4a `0600` var-file creation and trap cleanup with no secret in argv, `StrictHostKeyChecking=accept-new`, `infra/variables.tf` validation, and OPA Rule 5.
2. YAML and Bash syntax validation:
   - Parse `azure-pipelines.yml` with `yaml.safe_load`.
   - Run `bash -n` on every `bash:` block in `azure-pipelines.yml`.
3. Terraform formatting:
   ```bash
   terraform -chdir=infra fmt -check -recursive
   ```

### Live Azure Pipeline Verification
Run `deploy-inventaire` on a disposable test app (for example `app_name=ssh-hardening-test`):
1. Confirm Step 2b logs `Resolved SSH_CIDR=<runner_ipv4>/32`.
2. Confirm Step 3b `conftest` passes with 0 failures on the `/32` NSG plan.
3. Inspect the created NSG rule via Azure CLI:
   ```bash
   az network nsg rule show -g rg-equipe-hssasbi --nsg-name ssh-hardening-test-nsg -n SSH --query "{port:destinationPortRange,source:sourceAddressPrefix}"
   ```
   Expected: `port: "22"`, `source: "<runner_ipv4>/32"`.
4. Confirm Step 4a completes Ansible provisioning and CRUD smoke tests with `ANSIBLE_HOST_KEY_CHECKING=True` and `accept-new`.
5. Confirm Step 5 deletes `$(keyDir)` cleanly, then run `action=destroy` for `ssh-hardening-test` to free the 2 vCPU quota.
6. Negative test: queue a run with `SSH_CIDR_OVERRIDE=0.0.0.0/0` and verify Step 2b fails before `terraform plan`.
