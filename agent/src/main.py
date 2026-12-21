import argparse
import inspect
import json
import logging
import sys
import time

from .ado_client import AzureDevOpsClient
from .audit import (
    AZURE_HOURLY_EUR_PER_APP,
    AuditLogger,
    estimate_azure_app_cost,
    estimate_llm_cost_usd,
    verify_integrity,
)
from .chatops import (
    ChatOpsCommand,
    format_help_comment,
    format_status_comment,
    parse_chatops_command,
)
from .config import AgentSettings
from .guardrails import (
    _SHELL_HAZARD_RE,
    evaluate_extraction,
    format_rejection_comment,
    slugify_app_name,
)
from .healthcheck import verify_deployed_endpoints
from .llm_client import DeepSeekClient
from .models import BOT_MARKER, DeployOutput
from .pipeline_runner import AzurePipelineRunner, MockPipelineRunner, PipelineExecutionError, PipelineRunner
from .security import (
    SecretRedactingFilter,
    check_env_file_permissions,
    check_pat_expiration,
    collect_secret_values,
    redact_text,
)
from .state_db import StateDB

log = logging.getLogger("hssasbi-agent")

_TERMINAL_SAME_HASH_STATES = {
    "deployed",
    "waiting_info",
    "rejected",
    "destroyed",
    "failed",
    "rolled_back",
    "circuit_open",
    "synced_from_board",
    "chatops_replied",
}


def _configure_logging() -> None:
    logging.basicConfig(
        stream=sys.stdout,
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def _install_secret_redaction(settings: AgentSettings) -> SecretRedactingFilter:
    redactor = SecretRedactingFilter(collect_secret_values(settings))
    root = logging.getLogger()
    for target in (root, log, *root.handlers):
        for existing in list(target.filters):
            if isinstance(existing, SecretRedactingFilter):
                target.removeFilter(existing)
        target.addFilter(redactor)
    return redactor


def _run_startup_security_checks(settings: AgentSettings, audit: AuditLogger) -> None:
    perm_warn = check_env_file_permissions(settings.loaded_env_file)
    if perm_warn:
        log.warning("%s", perm_warn)
        audit.log("security_env_perm_warning", detail=perm_warn)

    if settings.ado_auth_mode == "pat" and settings.ado_pat_expires_at:
        expiry_alert = check_pat_expiration(
            settings.ado_pat_expires_at, warn_days=settings.ado_pat_warn_days
        )
        if expiry_alert:
            status, msg = expiry_alert
            log.warning("PAT governance alert (%s): %s", status, msg)
            audit.log("security_pat_expiry_alert", severity=status, detail=msg)
    if settings.auto_evict_override_blocked:
        msg = "AUTO_EVICT_OLDEST=true ignored: auto-eviction is locked to false by default."
        log.warning("Security governance: %s", msg)
        audit.log("security_auto_evict_locked", detail=msg)


class TicketOrchestrator:
    def __init__(
        self,
        settings: AgentSettings,
        state_db: StateDB,
        audit: AuditLogger,
        ado_client: AzureDevOpsClient,
        llm_client: DeepSeekClient,
        pipeline_runner: PipelineRunner,
        healthcheck_fn=verify_deployed_endpoints,
        retry_sleep_fn=time.sleep,
    ) -> None:
        self._settings = settings
        self._db = state_db
        self._audit = audit
        self._ado = ado_client
        self._llm = llm_client
        self._runner = pipeline_runner
        self._healthcheck = healthcheck_fn
        self._retry_sleep = retry_sleep_fn
        self._secrets = collect_secret_values(settings)

    def poll_once(self) -> int:
        self._sweep_expired_deployments()
        work_item_ids = self._ado.list_candidate_work_item_ids()
        processed = 0
        for wid in work_item_ids:
            try:
                if self.process_work_item(wid):
                    processed += 1
            except Exception as exc:
                log.exception("Unhandled error while processing ticket #%s", wid)
                self._audit.log(
                    "unhandled_error",
                    work_item_id=wid,
                    error=redact_text(str(exc), self._secrets),
                )
        return processed

    def _sweep_expired_deployments(self, now_iso: str | None = None) -> int:
        expired = self._db.list_expired_deployments(now_iso=now_iso)
        swept = 0
        for dep in expired:
            app_name = str(dep["app_name"])
            wid = int(dep["work_item_id"])
            try:
                self._runner.run_destroy(
                    app_name=app_name,
                    region=self._settings.allowed_region,
                    team=self._settings.ado_project,
                )
                self._db.mark_destroyed(app_name)
                self._post_bot_comment(
                    wid,
                    (
                        f"{BOT_MARKER} TTL FinOps expire pour '{app_name}' ({dep.get('ttl_hours')}h). "
                        "Ressources Azure detruites automatiquement (2 vCPU liberes)."
                    ),
                )
                self._audit.log(
                    "ttl_auto_destroyed",
                    work_item_id=wid,
                    app_name=app_name,
                    ttl_hours=dep.get("ttl_hours"),
                )
                swept += 1
            except Exception as exc:
                safe_error = redact_text(str(exc), self._secrets)
                log.warning("TTL auto-destroy failed for '%s': %s", app_name, safe_error)
                self._audit.log(
                    "ttl_destroy_failed",
                    work_item_id=wid,
                    app_name=app_name,
                    error=safe_error,
                )
        return swept

    def process_work_item(self, work_item_id: int) -> bool:
        bot_ids = self._db.get_bot_comment_ids(work_item_id)
        snapshot = self._ado.get_ticket_snapshot(work_item_id, known_bot_comment_ids=bot_ids)
        current_hash = snapshot.content_hash()
        existing = self._db.get_ticket(work_item_id)

        if existing is not None and existing["last_hash"] == current_hash:
            if existing["status"] in _TERMINAL_SAME_HASH_STATES:
                self._db.record_ticket_check(cache_hit=True)
                return False
            if (
                existing["status"] == "waiting_quota"
                and len(self._db.list_active_deployments()) >= self._settings.max_active_vms
            ):
                self._db.record_ticket_check(cache_hit=True)
                return False

        if existing is None and snapshot.last_comment_is_bot:
            self._db.upsert_ticket(work_item_id, current_hash, status="synced_from_board")
            self._db.record_ticket_check(cache_hit=True)
            self._audit.log("synced_existing_bot_reply", work_item_id=work_item_id)
            return False

        self._db.record_ticket_check(cache_hit=False)

        chatops_cmd = parse_chatops_command(snapshot)
        if chatops_cmd is not None:
            return self._handle_chatops(work_item_id, current_hash, existing, chatops_cmd)

        prior_llm_calls = int(existing["llm_calls"]) if existing else 0
        if prior_llm_calls >= self._settings.max_llm_calls_per_ticket:
            msg = (
                f"{BOT_MARKER} Plafond de securite atteint ({self._settings.max_llm_calls_per_ticket} "
                "analyses IA sur ce ticket). Merci d'ouvrir un nouveau ticket propre."
            )
            self._post_bot_comment(work_item_id, msg)
            self._db.upsert_ticket(work_item_id, current_hash, status="circuit_open")
            self._audit.log("circuit_breaker_tripped", work_item_id=work_item_id, calls=prior_llm_calls)
            return True

        extraction, metrics = self._llm.extract_ticket_params(snapshot.combined_text())
        self._db.record_llm_usage(
            work_item_id, current_hash, metrics.prompt_tokens, metrics.completion_tokens
        )
        llm_cost_usd = estimate_llm_cost_usd(metrics.prompt_tokens, metrics.completion_tokens)
        self._audit.log(
            "llm_extracted",
            work_item_id=work_item_id,
            extraction=extraction.model_dump(),
            prompt_tokens=metrics.prompt_tokens,
            completion_tokens=metrics.completion_tokens,
            latency_ms=metrics.latency_ms,
            estimated_usd=llm_cost_usd,
        )

        decision = evaluate_extraction(
            raw_ticket_text=snapshot.combined_text(),
            extraction=extraction,
            allowed_region=self._settings.allowed_region,
        )

        if decision.status == "incomplete":
            self._post_bot_comment(work_item_id, decision.reason_fr)
            self._db.upsert_ticket(work_item_id, current_hash, status="waiting_info")
            self._audit.log(
                "ticket_incomplete",
                work_item_id=work_item_id,
                missing_fields=decision.missing_fields,
            )
            log.info("Ticket #%s incomplete: missing=%s", work_item_id, decision.missing_fields)
            return True

        if decision.status == "rejected":
            self._post_bot_comment(work_item_id, format_rejection_comment(decision.reason_fr))
            self._db.upsert_ticket(work_item_id, current_hash, status="rejected")
            self._audit.log("ticket_rejected", work_item_id=work_item_id, reason=decision.reason_fr)
            log.warning("Ticket #%s rejected: %s", work_item_id, decision.reason_fr)
            return True

        if not (decision.app_name and decision.region and decision.team):
            raise RuntimeError("Validated decision is missing required parameters")

        if decision.action == "destroy":
            last_author = (
                max(snapshot.human_comments, key=lambda c: c.id).author or None
                if snapshot.human_comments
                else None
            )
            return self._handle_destroy(
                work_item_id,
                current_hash,
                decision.app_name,
                decision.region,
                decision.team,
                author=last_author,
            )

        return self._handle_deploy(
            work_item_id=work_item_id,
            work_item_type=snapshot.work_item_type,
            current_hash=current_hash,
            app_name=decision.app_name,
            region=decision.region,
            team=decision.team,
            environment=decision.environment,
            ttl_hours=decision.ttl_hours,
        )

    def _handle_chatops(
        self,
        work_item_id: int,
        current_hash: str,
        existing: dict | None,
        cmd: ChatOpsCommand,
    ) -> bool:
        preserved_status = (
            str(existing["status"])
            if existing and existing.get("status") in _TERMINAL_SAME_HASH_STATES
            else "chatops_replied"
        )

        if cmd.command == "help":
            self._post_bot_comment(work_item_id, format_help_comment(self._settings.allowed_region))
            self._db.upsert_ticket(work_item_id, current_hash, status=preserved_status)
            self._audit.log("chatops_executed", work_item_id=work_item_id, command="help", llm_tokens=0)
            return True

        if cmd.command == "status":
            finops = self._db.get_finops_summary()
            active = self._db.list_active_deployments()
            llm_usd = estimate_llm_cost_usd(
                int(finops["prompt_tokens"]), int(finops["completion_tokens"])
            )
            integrity = verify_integrity(self._audit.log_path)
            msg = format_status_comment(
                finops=finops,
                active_deployments=active,
                max_active_vms=self._settings.max_active_vms,
                hourly_eur_per_app=AZURE_HOURLY_EUR_PER_APP,
                llm_cost_usd=llm_usd,
                audit_integrity=integrity,
            )
            self._post_bot_comment(work_item_id, msg)
            self._db.upsert_ticket(work_item_id, current_hash, status=preserved_status)
            self._audit.log("chatops_executed", work_item_id=work_item_id, command="status", llm_tokens=0)
            return True

        if cmd.command == "health":
            raw_target = cmd.arg or (str(existing["app_name"]) if existing and existing.get("app_name") else None)
            if raw_target and _SHELL_HAZARD_RE.search(raw_target):
                self._post_bot_comment(
                    work_item_id,
                    format_rejection_comment("Caracteres non autorises detectes dans la commande /health."),
                )
                self._db.upsert_ticket(work_item_id, current_hash, status=preserved_status)
                self._audit.log("chatops_rejected", work_item_id=work_item_id, command="health", llm_tokens=0)
                return True

            app_slug = slugify_app_name(raw_target) if raw_target else None
            if not app_slug:
                self._post_bot_comment(
                    work_item_id,
                    f"{BOT_MARKER} Usage : /health <nom_app> (aucune application active associee a ce ticket).",
                )
                self._db.upsert_ticket(work_item_id, current_hash, status=preserved_status)
                self._audit.log("chatops_executed", work_item_id=work_item_id, command="health", llm_tokens=0)
                return True

            dep = self._db.get_active_deployment(app_slug)
            if not dep:
                self._post_bot_comment(
                    work_item_id,
                    f"{BOT_MARKER} Aucune application active nommee '{app_slug}' trouvee dans l'etat local.",
                )
                self._db.upsert_ticket(work_item_id, current_hash, status=preserved_status)
                self._audit.log(
                    "chatops_executed",
                    work_item_id=work_item_id,
                    command="health",
                    app_name=app_slug,
                    found=False,
                    llm_tokens=0,
                )
                return True

            if not (dep["front_url"] and dep["api_url"]):
                self._post_bot_comment(
                    work_item_id,
                    f"{BOT_MARKER} L'adresse de '{app_slug}' est inconnue : son dernier deploiement n'a pas "
                    f"ete confirme. Commentez '/destroy {app_slug}' pour liberer ses ressources.",
                )
                self._db.upsert_ticket(work_item_id, current_hash, status=preserved_status)
                self._audit.log(
                    "chatops_executed",
                    work_item_id=work_item_id,
                    command="health",
                    app_name=app_slug,
                    healthy=False,
                    llm_tokens=0,
                )
                return True

            ok, detail = self._healthcheck(
                str(dep["front_url"]),
                str(dep["api_url"]),
                retries=1,
                delay_sec=1,
            )
            state_label = "OK" if ok else "KO"
            self._post_bot_comment(
                work_item_id,
                f"{BOT_MARKER} Healthcheck '{app_slug}' ({dep.get('environment') or 'prod'}) : {state_label} - {detail}",
            )
            self._db.upsert_ticket(work_item_id, current_hash, status=preserved_status)
            self._audit.log(
                "chatops_executed",
                work_item_id=work_item_id,
                command="health",
                app_name=app_slug,
                healthy=ok,
                llm_tokens=0,
            )
            return True

        # /destroy <app> parsed deterministically before DeepSeek (0 LLM tokens)
        if not cmd.arg:
            self._post_bot_comment(
                work_item_id,
                f"{BOT_MARKER} Usage : /destroy <nom_app> (precisez le nom de l'application a supprimer).",
            )
            self._db.upsert_ticket(work_item_id, current_hash, status="waiting_info")
            self._audit.log("chatops_executed", work_item_id=work_item_id, command="destroy", llm_tokens=0)
            return True

        if _SHELL_HAZARD_RE.search(cmd.arg):
            self._post_bot_comment(
                work_item_id,
                format_rejection_comment("Caracteres non autorises detectes dans la commande /destroy."),
            )
            self._db.upsert_ticket(work_item_id, current_hash, status="rejected")
            self._audit.log("chatops_rejected", work_item_id=work_item_id, command="destroy", llm_tokens=0)
            return True

        app_slug = slugify_app_name(cmd.arg)
        if not app_slug:
            self._post_bot_comment(
                work_item_id,
                format_rejection_comment(
                    "Nom d'application invalide pour la suppression (3 a 24 caracteres alphanumeriques)."
                ),
            )
            self._db.upsert_ticket(work_item_id, current_hash, status="rejected")
            self._audit.log("chatops_rejected", work_item_id=work_item_id, command="destroy", llm_tokens=0)
            return True

        self._audit.log(
            "chatops_executed",
            work_item_id=work_item_id,
            command="destroy",
            app_name=app_slug,
            author=cmd.author,
            llm_tokens=0,
        )
        return self._handle_destroy(
            work_item_id,
            current_hash,
            app_slug,
            self._settings.allowed_region,
            self._settings.ado_project,
            author=cmd.author,
            author_id=cmd.author_id,
        )

    def _handle_destroy(
        self,
        work_item_id: int,
        current_hash: str,
        app_name: str,
        region: str,
        team: str,
        author: str | None = None,
        author_id: str | None = None,
    ) -> bool:
        # Single authorization point for both destroy paths (ChatOps and LLM free text).
        # 1) The requester must be allowlisted. Free text has no author_id: the LLM reads the
        #    whole ticket, so the request cannot be attributed to the last commenter.
        if not self._settings.can_destroy(author_id):
            self._post_bot_comment(
                work_item_id,
                format_rejection_comment(
                    f"Suppression de '{app_name}' non autorisee. Une personne autorisee "
                    "(DESTROY_ALLOWED_AUTHORS) doit ecrire la commande /destroy en commentaire."
                ),
            )
            self._db.upsert_ticket(work_item_id, current_hash, status="rejected")
            self._audit.log(
                "destroy_refused",
                work_item_id=work_item_id,
                app_name=app_name,
                author=author,
                reason="author_not_allowed",
            )
            return True

        # 2) Only an app currently active in the agent state can be destroyed. Resources the
        # agent did not deploy (manual VMs, unknown or already destroyed apps) are refused.
        deployment = next(
            (d for d in self._db.list_active_deployments() if d["app_name"] == app_name),
            None,
        )
        if deployment is None:
            self._post_bot_comment(
                work_item_id,
                format_rejection_comment(
                    f"L'application '{app_name}' n'est pas une application active deployee par l'agent. "
                    "Seules les applications deployees via un ticket peuvent etre supprimees."
                ),
            )
            self._db.upsert_ticket(work_item_id, current_hash, status="rejected", app_name=app_name)
            self._audit.log(
                "destroy_refused",
                work_item_id=work_item_id,
                app_name=app_name,
                author=author,
                reason="app_not_active",
            )
            return True

        origin_ticket = int(deployment["work_item_id"])
        try:
            self._runner.run_destroy(app_name=app_name, region=region, team=team)
        except PipelineExecutionError as exc:
            self._record_pipeline_failure(work_item_id, current_hash, app_name, exc)
            return True

        self._db.mark_destroyed(app_name)
        self._db.upsert_ticket(work_item_id, current_hash, status="destroyed", app_name=app_name)
        self._post_bot_comment(
            work_item_id,
            (
                f"{BOT_MARKER} Ressources Azure de l'application '{app_name}' supprimees "
                f"(deployee via le ticket #{origin_ticket}, 2 vCPU liberes)."
            ),
        )
        self._audit.log(
            "app_destroyed",
            work_item_id=work_item_id,
            app_name=app_name,
            origin_work_item_id=origin_ticket,
            author=author,
        )
        return True

    def _call_runner_deploy(
        self, app_name: str, region: str, team: str, environment: str = "prod"
    ) -> DeployOutput:
        sig = inspect.signature(self._runner.run_deploy)
        if "environment" in sig.parameters:
            return self._runner.run_deploy(
                app_name=app_name, region=region, team=team, environment=environment
            )
        return self._runner.run_deploy(app_name=app_name, region=region, team=team)

    def _handle_deploy(
        self,
        work_item_id: int,
        work_item_type: str,
        current_hash: str,
        app_name: str,
        region: str,
        team: str,
        environment: str = "prod",
        ttl_hours: int | None = None,
    ) -> bool:
        if not self._ensure_quota_available(work_item_id, current_hash, app_name, region, team):
            return True

        if self._settings.update_ticket_state:
            self._ado.transition_state(work_item_id, work_item_type, target_phase="active")

        ttl_note = f", ttl={ttl_hours}h" if ttl_hours is not None else ""
        self._post_bot_comment(
            work_item_id,
            (
                f"{BOT_MARKER} Parametres valides (app={app_name}, region={region}, equipe={team}, "
                f"env={environment}{ttl_note}). Lancement du pipeline Terraform + Ansible..."
            ),
        )
        self._db.upsert_ticket(work_item_id, current_hash, status="deploying", app_name=app_name)

        max_retries = self._settings.max_pipeline_retries
        output: DeployOutput | None = None
        unconfirmed_vm = False
        for attempt in range(max_retries + 1):
            try:
                output = self._call_runner_deploy(
                    app_name=app_name, region=region, team=team, environment=environment
                )
                break
            except PipelineExecutionError as exc:
                safe_error = redact_text(str(exc), self._secrets)
                if exc.rolled_back:
                    # The rollback destroyed the whole stack: free the quota slot if one was held.
                    self._db.mark_destroyed(app_name)
                    unconfirmed_vm = False
                elif exc.vm_may_exist:
                    self._track_unconfirmed_vm(work_item_id, app_name, environment, ttl_hours, exc)
                    unconfirmed_vm = True
                if exc.retryable and attempt < max_retries:
                    log.warning(
                        "Pipeline attempt %s/%s failed for ticket #%s (%s): %s. Scheduling retry.",
                        attempt + 1,
                        max_retries + 1,
                        work_item_id,
                        app_name,
                        safe_error,
                    )
                    self._audit.log(
                        "pipeline_retry_scheduled",
                        work_item_id=work_item_id,
                        app_name=app_name,
                        attempt=attempt + 1,
                        max_retries=max_retries,
                        previous_run_id=exc.run_id,
                        rolled_back=exc.rolled_back,
                        error=safe_error,
                    )
                    if self._settings.pipeline_retry_delay_sec > 0:
                        self._retry_sleep(self._settings.pipeline_retry_delay_sec)
                    continue
                self._record_pipeline_failure(
                    work_item_id, current_hash, app_name, exc, unconfirmed_vm=unconfirmed_vm
                )
                return True

        if output is None:
            return True

        if self._runner.requires_live_healthcheck:
            ok, hc_detail = self._healthcheck(
                output.front_url,
                output.api_url,
                retries=self._settings.healthcheck_retries,
                delay_sec=self._settings.healthcheck_delay_sec,
            )
            if not ok:
                safe_detail = redact_text(hc_detail, self._secrets)
                # The VM exists and uses 2 vCPU: record it, so that quota, TTL and /destroy see it.
                self._db.mark_deployed(
                    app_name=output.app_name,
                    work_item_id=work_item_id,
                    public_ip=output.public_ip,
                    front_url=output.front_url,
                    api_url=output.api_url,
                    environment=environment,
                    ttl_hours=ttl_hours,
                )
                msg = (
                    f"{BOT_MARKER} Le pipeline s'est termine mais la verification HTTP a echoue : "
                    f"{safe_detail}\n"
                    f"La VM de '{output.app_name}' existe et occupe 2 vCPU. "
                    f"Commentez '/health {output.app_name}' pour la reverifier "
                    f"ou '/destroy {output.app_name}' pour la supprimer."
                )
                self._post_bot_comment(work_item_id, msg)
                self._db.upsert_ticket(
                    work_item_id,
                    current_hash,
                    status="failed",
                    app_name=app_name,
                    pipeline_run_id=output.run_id,
                )
                self._audit.log("healthcheck_failed", work_item_id=work_item_id, detail=safe_detail)
                return True

        self._publish_success(
            work_item_id,
            work_item_type,
            current_hash,
            team,
            output,
            environment=environment,
            ttl_hours=ttl_hours,
        )
        return True

    def _track_unconfirmed_vm(
        self,
        work_item_id: int,
        app_name: str,
        environment: str,
        ttl_hours: int | None,
        exc: PipelineExecutionError,
    ) -> None:
        """Count a VM that may exist, so that quota, TTL and /destroy see it."""
        # An app that is already tracked keeps its known URLs and expiry.
        if self._db.get_active_deployment(app_name) is None:
            self._db.mark_deployed(
                app_name=app_name,
                work_item_id=work_item_id,
                public_ip="",
                front_url="",
                api_url="",
                environment=environment,
                ttl_hours=ttl_hours,
            )
        self._audit.log(
            "unconfirmed_vm_tracked", work_item_id=work_item_id, app_name=app_name, run_id=exc.run_id
        )

    def _ensure_quota_available(
        self, work_item_id: int, current_hash: str, app_name: str, region: str, team: str
    ) -> bool:
        active = self._db.list_active_deployments()
        already_deployed = any(d["app_name"] == app_name for d in active)
        if already_deployed or len(active) < self._settings.max_active_vms:
            return True

        if not self._settings.auto_evict_oldest:
            active_names = ", ".join(d["app_name"] for d in active)
            msg = (
                f"{BOT_MARKER} Quota Azure atteint ({len(active)}/{self._settings.max_active_vms} VMs actives, "
                f"soit {len(active) * 2}/4 vCPU : {active_names}). "
                "Commentez '/destroy <nom_app>' pour liberer 2 vCPU avant ce deploiement."
            )
            self._post_bot_comment(work_item_id, msg)
            self._db.upsert_ticket(work_item_id, current_hash, status="waiting_quota", app_name=app_name)
            self._audit.log("quota_blocked", work_item_id=work_item_id, active_apps=active_names)
            return False

        victim = self._db.oldest_active_deployment(exclude_app=app_name)
        if victim:
            victim_name = str(victim["app_name"])
            log.info("Quota full: auto-evicting oldest deployment '%s'", victim_name)
            self._runner.run_destroy(app_name=victim_name, region=region, team=team)
            self._db.mark_destroyed(victim_name)
            self._audit.log("quota_auto_evicted", work_item_id=work_item_id, evicted_app=victim_name)
        return True

    def _record_pipeline_failure(
        self,
        work_item_id: int,
        current_hash: str,
        app_name: str,
        exc: PipelineExecutionError,
        unconfirmed_vm: bool = False,
    ) -> None:
        safe_error = redact_text(str(exc), self._secrets)
        link_part = f" (logs: {exc.run_url})" if exc.run_url else ""
        if exc.rolled_back:
            comment = (
                f"{BOT_MARKER} Deploiement echoue pour '{app_name}' - auto-rollback effectue "
                f"(ressources Azure detruites, 2 vCPU liberes). Detail : {safe_error}{link_part}"
            )
            status = "rolled_back"
            audit_event = "pipeline_rolled_back"
        else:
            comment = f"{BOT_MARKER} Echec d'execution du pipeline pour '{app_name}' : {safe_error}{link_part}"
            if unconfirmed_vm:
                comment += (
                    f"\nUne VM existe peut-etre pour '{app_name}' : elle est comptee dans le quota (2 vCPU). "
                    f"Verifiez que le run est termine, puis commentez '/destroy {app_name}' pour la supprimer."
                )
            status = "failed"
            audit_event = "pipeline_failed"
        self._post_bot_comment(work_item_id, comment)
        self._db.upsert_ticket(
            work_item_id,
            current_hash,
            status=status,
            app_name=app_name,
            pipeline_run_id=exc.run_id,
        )
        self._audit.log(
            audit_event,
            work_item_id=work_item_id,
            app_name=app_name,
            run_id=exc.run_id,
            rolled_back=exc.rolled_back,
            error=safe_error,
        )

    def _publish_success(
        self,
        work_item_id: int,
        work_item_type: str,
        current_hash: str,
        team: str,
        output: DeployOutput,
        environment: str = "prod",
        ttl_hours: int | None = None,
    ) -> None:
        # Record the VM first: a failed comment must not hide it.
        self._db.mark_deployed(
            app_name=output.app_name,
            work_item_id=work_item_id,
            public_ip=output.public_ip,
            front_url=output.front_url,
            api_url=output.api_url,
            environment=environment,
            ttl_hours=ttl_hours,
        )

        ticket_row = self._db.get_ticket(work_item_id) or {}
        p_tok = int(ticket_row.get("prompt_tokens") or 0)
        c_tok = int(ticket_row.get("completion_tokens") or 0)
        llm_usd = estimate_llm_cost_usd(p_tok, c_tok)
        az_cost = estimate_azure_app_cost()
        run_info = f"Pipeline run #{output.run_id}" + (f" ({output.run_url})" if output.run_url else "")
        ttl_suffix = f", ttl : {ttl_hours}h" if ttl_hours is not None else ""

        summary_comment = (
            f"{BOT_MARKER} Deploiement termine et verifie (HTTP 200 + PostgreSQL OK).\n"
            f"- Application : {output.app_name} (equipe : {team}, env : {environment}{ttl_suffix})\n"
            f"- Duree pipeline : {output.duration_sec}s | {run_info}\n"
            f"- FinOps Cloud (Standard_D2als_v6, germanywestcentral) : ~{az_cost['hourly_eur']} EUR/h "
            f"(~{az_cost['monthly_eur']} EUR/mois)\n"
            f"- FinOps IA : {p_tok + c_tok} tokens ({p_tok} in / {c_tok} out, ~${llm_usd})"
        )
        self._post_bot_comment(work_item_id, summary_comment)

        strict_urls_comment = f"FRONT_URL={output.front_url}\nAPI_URL={output.api_url}"
        self._post_bot_comment(work_item_id, strict_urls_comment)

        if self._settings.update_ticket_state:
            self._ado.transition_state(work_item_id, work_item_type, target_phase="done")

        self._db.upsert_ticket(
            work_item_id,
            current_hash,
            status="deployed",
            app_name=output.app_name,
            pipeline_run_id=output.run_id,
            front_url=output.front_url,
            api_url=output.api_url,
        )
        self._audit.log(
            "deployment_succeeded",
            work_item_id=work_item_id,
            app_name=output.app_name,
            environment=environment,
            ttl_hours=ttl_hours,
            front_url=output.front_url,
            api_url=output.api_url,
            run_id=output.run_id,
            duration_sec=output.duration_sec,
            tokens_total=p_tok + c_tok,
        )
        log.info(
            "Ticket #%s deployed: FRONT_URL=%s API_URL=%s",
            work_item_id,
            output.front_url,
            output.api_url,
        )

    def _post_bot_comment(self, work_item_id: int, text: str) -> None:
        cid = self._ado.add_comment(work_item_id, text)
        self._db.register_bot_comment(work_item_id, cid)


def build_orchestrator(settings: AgentSettings) -> TicketOrchestrator:
    state_db = StateDB(settings.state_db_path)
    audit = AuditLogger(settings.audit_log_path)
    ado = AzureDevOpsClient(settings)
    llm = DeepSeekClient(settings)
    if settings.pipeline_mode == "azure":
        runner: PipelineRunner = AzurePipelineRunner(settings, ado)
    else:
        runner = MockPipelineRunner()
    return TicketOrchestrator(
        settings=settings,
        state_db=state_db,
        audit=audit,
        ado_client=ado,
        llm_client=llm,
        pipeline_runner=runner,
    )


def main() -> int:
    _configure_logging()
    parser = argparse.ArgumentParser(description="Autonomous Azure Boards DevOps AI Agent")
    parser.add_argument("--env-file", default=None, help="Path to .env file")
    parser.add_argument("--once", action="store_true", help="Run a single polling iteration and exit")
    parser.add_argument("--stats", action="store_true", help="Print FinOps and quota metrics and exit")
    args = parser.parse_args()

    settings = AgentSettings.from_env(env_file=args.env_file)
    _install_secret_redaction(settings)
    if args.stats:
        db = StateDB(settings.state_db_path)
        print(json.dumps(db.get_finops_summary(), indent=2))
        db.close()
        return 0

    if settings.ado_auth_mode == "bearer":
        if not settings.ado_bearer_token:
            log.error("ADO_BEARER_TOKEN is missing while ADO_AUTH_MODE=bearer.")
            return 1
    else:
        if not settings.ado_pat:
            log.error("ADO_PAT is missing. Set it in your environment or --env-file.")
            return 1

    orchestrator = build_orchestrator(settings)
    _run_startup_security_checks(settings, orchestrator._audit)
    log.info(
        "Agent online (mode=%s, auth=%s, project=%s, region=%s, poll=%ss, max_retries=%s)",
        settings.pipeline_mode,
        settings.ado_auth_mode,
        settings.ado_project,
        settings.allowed_region,
        settings.poll_interval_sec,
        settings.max_pipeline_retries,
    )

    if args.once:
        count = orchestrator.poll_once()
        log.info("Single poll finished (tickets acted on: %s)", count)
        return 0

    while True:
        orchestrator.poll_once()
        time.sleep(settings.poll_interval_sec)


if __name__ == "__main__":
    raise SystemExit(main())
