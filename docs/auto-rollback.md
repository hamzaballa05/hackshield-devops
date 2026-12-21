# Targeted Auto-Rollback (Phase 2 - Feature 2/8)

Automatic, single-app cleanup in `azure-pipelines.yml` when the first deployment of an application fails after Terraform has already provisioned Azure resources (for example, during Ansible configuration or CRUD smoke tests).

## 1. Objective and FinOps Impact

Under the 4 vCPU subscription cap (at most 2 `Standard_D2als_v6` VMs simultaneously), a deployment that fails during Ansible or smoke testing would otherwise leave a broken 2 vCPU VM running and consume half the team quota until manual cleanup.

Targeted auto-rollback solves this automatically:
- Destroys only the failed application stack (`apps/<app_name>.tfstate`), freeing 2 vCPU immediately.
- Never touches other live VMs (such as `inventaire-demo-vm` or another jury application).
- Keeps Azure Boards ticket feedback accurate by publishing a `rolled_back` status artifact with zero `FRONT_URL` or `API_URL` lines.

## 2. How It Works

### 2.1 Why `TF_APPLIED=true` Is Mandatory

A naive `condition: failed()` rollback step is dangerous: if Step 0a (`ci/security_gate.sh`) or Step 3b (`conftest` OPA check) fails on an already-running application, a blind rollback would destroy a healthy live VM.

To prevent this:
1. Step `3b/4a` sets `TF_APPLIED=true` (`##vso[task.setvariable variable=TF_APPLIED]true`) after `terraform apply -input=false tfplan` succeeds, but only if the plan creates the VM from scratch (`APP_PREEXISTS=false`). If `apply` itself fails part-way (for example a transient network reset while creating the NIC), the step also sets `TF_APPLIED=true`, when `terraform state list` shows resources already recorded for this app, or when the state cannot be read (network cut), so the rollback removes the partial stack instead of leaving orphans. A failure before anything is created (empty state) never arms the rollback.
2. The rollback step runs strictly under:
   ```yaml
   condition: and(failed(), eq(variables['TF_APPLIED'], 'true'), eq('${{ parameters.action }}', 'deploy'))
   ```
3. Therefore, rollback is always **skipped** when:
   - Step 0a (CI security gate) fails before `az login`.
   - Step 3b (`conftest` OPA policy check) rejects the plan before `apply`.
   - The application already existed: a failed redeploy leaves the VM and its database in place, and the ticket reports a plain failure.
   - `parameters.action` is `destroy`.
   - The deployment succeeds normally.

### 2.2 Targeted Destroy, Artifact Publication, and Key Cleanup

When rollback executes:
1. Writes a `deploy-output.json` report with `"status": "rollback_failed"`, replaced in step 3 only if the destroy succeeds.
2. Runs `terraform destroy -input=false -auto-approve` inside `infra/` against the same remote state initialized in Step 3 (`apps/${{ parameters.app_name }}.tfstate`).
3. Rewrites `$(Build.ArtifactStagingDirectory)/deploy-output/deploy-output.json` with:
   ```json
   {
     "status": "rolled_back",
     "app_name": "<app_name>",
     "reason": "Deployment failed after Terraform apply; resources for <app_name> were destroyed to free 2 vCPU."
   }
   ```
   No `FRONT_URL=` or `API_URL=` lines are printed or published.
4. Publishes the `deploy-output` artifact, whether the destroy succeeded or not.
5. Step 5 (`rm -rf "$(keyDir)"` with `condition: always()`) always runs last to wipe the temporary SSH key from the runner disk.

### 2.3 Agent Handling and `fault_injection` Isolation

- `azure-pipelines.yml` exposes a test-only boolean parameter `fault_injection` (default `false`) that intentionally fails right after Ansible to verify rollback without breaking production code.
- `agent/src/ado_client.py` (`trigger_pipeline`) sends strictly `{app_name, region, team, action}` and never sends `fault_injection`.
- When a deploy pipeline run finishes with `result=failed`, `AzurePipelineRunner` inspects `deploy-output.json` via `fetch_rollback_info(run_id)`. If `status == "rolled_back"`, it raises `PipelineExecutionError(..., rolled_back=True)`.
- `TicketOrchestrator` records ticket status `rolled_back` (terminal for the same content hash, no infinite retries), marks the application as destroyed in SQLite, logs `pipeline_rolled_back` in `audit.jsonl`, and posts a failure explanation on Azure Boards without any `FRONT_URL` or `API_URL`.

### 2.4 When a VM May Remain

Some failures leave a VM in Azure, or leave its fate unknown. The agent then records the application as active, without
URLs, so that quota, TTL and `/destroy` see it. It writes `unconfirmed_vm_tracked` to the audit log and says so on the ticket.

| Situation | New pipeline run |
|---|---|
| Rollback failed (`rollback_failed`) or its report cannot be read | Yes, within `MAX_PIPELINE_RETRIES` |
| Run still going after `PIPELINE_TIMEOUT_SEC` | No, it could overlap the first run |
| Run canceled | No |
| Run succeeded but its result cannot be read after 3 attempts | No, the VM is already deployed |

A network error while waiting for a run is not a failure: the agent keeps asking until the timeout.

## 3. Verification Matrix

### Automated Offline Checks
- `pytest agent/tests` (`28 passed`): validates `fault_injection` exclusion, `rolled_back` artifact parsing, `AzurePipelineRunner` rollback propagation, `TicketOrchestrator` comment/quota/audit behavior, and `azure-pipelines.yml` rollback guards.
- `yaml.safe_load` + `bash -n` on all 12 bash blocks in `azure-pipelines.yml`: all valid.

### Live Azure Pipeline Verification Protocol
Run Pipeline `deploy-inventaire` (ID 6) on branch `feat/auto-rollback` (ensure 1 VM `inventaire-demo-vm` is left untouched):

1. **Test 1 - Normal deploy (`app_name=rb-ok`, `fault_injection=false`):**
   - Expected: Rollback step SKIPPED, app healthy (`GET /health` 200), then destroy `rb-ok`.
2. **Test 2 - Fault injection (`app_name=rb-test`, `fault_injection=true`):**
   - Expected: `TF_APPLIED=true`, `4a - Fault injection` fails after Ansible, `4a - Auto-rollback` runs and destroys `rb-test`, `deploy-output.json` has `"status": "rolled_back"`, Step 5 cleans `$(keyDir)`, `az vm list` shows only `inventaire-demo-vm` (1 VM).
3. **Test 3 - Step 0a failure (temporary secret violation, then revert):**
   - Expected: Step 0a fails before `az login`, `TF_APPLIED` is unset, Rollback step SKIPPED, zero Azure resources touched.
4. **Test 4 - Isolation check:**
   - Expected: `inventaire-demo-vm` remains running and unmodified throughout Tests 1-3.
