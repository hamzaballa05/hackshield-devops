import argparse
import json
import logging
import sys
import time

from .ado_client import AzureDevOpsClient
from .audit import AuditLogger, estimate_azure_app_cost, estimate_llm_cost_usd
from .config import AgentSettings
from .guardrails import evaluate_extraction, format_rejection_comment
from .healthcheck import verify_deployed_endpoints
from .llm_client import DeepSeekClient
from .models import BOT_MARKER, DeployOutput
from .pipeline_runner import AzurePipelineRunner, MockPipelineRunner, PipelineExecutionError, PipelineRunner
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
}


def _configure_logging() -> None:
    logging.basicConfig(
        stream=sys.stdout,
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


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
    ) -> None:
        self._settings = settings
        self._db = state_db
        self._audit = audit
        self._ado = ado_client
        self._llm = llm_client
        self._runner = pipeline_runner
        self._healthcheck = healthcheck_fn

    def poll_once(self) -> int:
        work_item_ids = self._ado.list_candidate_work_item_ids()
        processed = 0
        for wid in work_item_ids:
            try:
                if self.process_work_item(wid):
                    processed += 1
            except Exception as exc:
                log.exception("Unhandled error while processing ticket #%s", wid)
                self._audit.log("unhandled_error", work_item_id=wid, error=str(exc))
        return processed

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
            return self._handle_destroy(work_item_id, current_hash, decision.app_name, decision.region, decision.team)

        return self._handle_deploy(
            work_item_id=work_item_id,
            work_item_type=snapshot.work_item_type,
            current_hash=current_hash,
            app_name=decision.app_name,
            region=decision.region,
            team=decision.team,
        )

    def _handle_destroy(
        self, work_item_id: int, current_hash: str, app_name: str, region: str, team: str
    ) -> bool:
        try:
            self._runner.run_destroy(app_name=app_name, region=region, team=team)
        except PipelineExecutionError as exc:
            self._record_pipeline_failure(work_item_id, current_hash, app_name, exc)
            return True

        self._db.mark_destroyed(app_name)
        self._db.upsert_ticket(work_item_id, current_hash, status="destroyed", app_name=app_name)
        self._post_bot_comment(
            work_item_id,
            f"{BOT_MARKER} Ressources Azure de l'application '{app_name}' supprimees (2 vCPU liberes).",
        )
        self._audit.log("app_destroyed", work_item_id=work_item_id, app_name=app_name)
        return True

    def _handle_deploy(
        self,
        work_item_id: int,
        work_item_type: str,
        current_hash: str,
        app_name: str,
        region: str,
        team: str,
    ) -> bool:
        if not self._ensure_quota_available(work_item_id, current_hash, app_name, region, team):
            return True

        if self._settings.update_ticket_state:
            self._ado.transition_state(work_item_id, work_item_type, target_phase="active")

        self._post_bot_comment(
            work_item_id,
            (
                f"{BOT_MARKER} Parametres valides (app={app_name}, region={region}, equipe={team}). "
                "Lancement du pipeline Terraform + Ansible..."
            ),
        )
        self._db.upsert_ticket(work_item_id, current_hash, status="deploying", app_name=app_name)

        try:
            output = self._runner.run_deploy(app_name=app_name, region=region, team=team)
        except PipelineExecutionError as exc:
            self._record_pipeline_failure(work_item_id, current_hash, app_name, exc)
            return True

        if self._runner.requires_live_healthcheck:
            ok, hc_detail = self._healthcheck(
                output.front_url,
                output.api_url,
                retries=self._settings.healthcheck_retries,
                delay_sec=self._settings.healthcheck_delay_sec,
            )
            if not ok:
                msg = (
                    f"{BOT_MARKER} Le pipeline s'est termine mais la verification HTTP a echoue : "
                    f"{hc_detail}"
                )
                self._post_bot_comment(work_item_id, msg)
                self._db.upsert_ticket(
                    work_item_id,
                    current_hash,
                    status="failed",
                    app_name=app_name,
                    pipeline_run_id=output.run_id,
                )
                self._audit.log("healthcheck_failed", work_item_id=work_item_id, detail=hc_detail)
                return True

        self._publish_success(work_item_id, work_item_type, current_hash, team, output)
        return True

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
        self, work_item_id: int, current_hash: str, app_name: str, exc: PipelineExecutionError
    ) -> None:
        link_part = f" (logs: {exc.run_url})" if exc.run_url else ""
        if exc.rolled_back:
            comment = (
                f"{BOT_MARKER} Deploiement echoue pour '{app_name}' - auto-rollback effectue "
                f"(ressources Azure detruites, 2 vCPU liberes). Detail : {exc}{link_part}"
            )
            status = "rolled_back"
            audit_event = "pipeline_rolled_back"
        else:
            comment = f"{BOT_MARKER} Echec d'execution du pipeline pour '{app_name}' : {exc}{link_part}"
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
            error=str(exc),
        )

    def _publish_success(
        self,
        work_item_id: int,
        work_item_type: str,
        current_hash: str,
        team: str,
        output: DeployOutput,
    ) -> None:
        ticket_row = self._db.get_ticket(work_item_id) or {}
        p_tok = int(ticket_row.get("prompt_tokens") or 0)
        c_tok = int(ticket_row.get("completion_tokens") or 0)
        llm_usd = estimate_llm_cost_usd(p_tok, c_tok)
        az_cost = estimate_azure_app_cost()
        run_info = f"Pipeline run #{output.run_id}" + (f" ({output.run_url})" if output.run_url else "")

        summary_comment = (
            f"{BOT_MARKER} Deploiement termine et verifie (HTTP 200 + PostgreSQL OK).\n"
            f"- Application : {output.app_name} (equipe : {team})\n"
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

        self._db.mark_deployed(
            app_name=output.app_name,
            work_item_id=work_item_id,
            public_ip=output.public_ip,
            front_url=output.front_url,
            api_url=output.api_url,
        )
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
    if args.stats:
        db = StateDB(settings.state_db_path)
        print(json.dumps(db.get_finops_summary(), indent=2))
        db.close()
        return 0

    if not settings.ado_pat:
        log.error("ADO_PAT is missing. Set it in your environment or --env-file.")
        return 1

    orchestrator = build_orchestrator(settings)
    log.info(
        "Agent online (mode=%s, project=%s, region=%s, poll=%ss)",
        settings.pipeline_mode,
        settings.ado_project,
        settings.allowed_region,
        settings.poll_interval_sec,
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
