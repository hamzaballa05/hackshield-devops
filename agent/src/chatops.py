from dataclasses import dataclass
import re
from typing import Literal

from .models import BOT_MARKER, TicketSnapshot

_CHATOPS_LINE_RE = re.compile(
    r"^\s*/(help|status|health|destroy)(?:\s+([^\r\n]+))?\s*$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ChatOpsCommand:
    command: Literal["help", "status", "health", "destroy"]
    arg: str | None = None
    raw_line: str = ""
    author: str | None = None
    # Only set for commands typed in a comment: the author of a title or description is not reliable.
    author_id: str | None = None


def _extract_command_from_text(
    text: str, author: str | None = None, author_id: str | None = None
) -> ChatOpsCommand | None:
    if not text:
        return None
    for line in text.replace("\r\n", "\n").split("\n"):
        match = _CHATOPS_LINE_RE.match(line.strip())
        if match:
            cmd = match.group(1).lower()
            raw_arg = (match.group(2) or "").strip() or None
            return ChatOpsCommand(
                command=cmd,  # type: ignore[arg-type]
                arg=raw_arg,
                raw_line=line.strip(),
                author=author,
                author_id=author_id,
            )
    return None


def parse_chatops_command(snapshot: TicketSnapshot) -> ChatOpsCommand | None:
    if snapshot.human_comments:
        ordered = sorted(snapshot.human_comments, key=lambda c: c.id)
        last = ordered[-1]
        return _extract_command_from_text(
            last.text, author=last.author or None, author_id=last.author_id or None
        )

    for source in (snapshot.description, snapshot.title):
        cmd = _extract_command_from_text(source)
        if cmd is not None:
            return cmd
    return None


def format_help_comment(allowed_region: str = "germanywestcentral") -> str:
    return "\n".join(
        [
            f"{BOT_MARKER} Aide - Parametres et commandes ChatOps (0 token IA) :",
            "Parametres obligatoires de deploiement :",
            "- nom de l'application (3 a 24 caracteres alphanumeriques/tirets)",
            f"- region (seule '{allowed_region}' est autorisee)",
            "- equipe (tag FinOps proprietaire)",
            "Parametres optionnels (retro-compatibles) :",
            "- environment : dev | staging | prod (defaut : prod)",
            "- ttl_hours : entier 1..72 (defaut : null, aucune suppression automatique)",
            "Politique securite : expose_api_port_8000 reste verrouille a false (proxy Nginx :80).",
            "Commandes ChatOps instantanees (0 token) :",
            "- /status : quota vCPU, VMs actives, FinOps et integrite audit SHA-256",
            "- /health <app> : sonde HTTP / et /health d'une app deployee",
            "- /destroy <app> : supprime les ressources Azure d'une app (en commentaire, auteurs autorises uniquement)",
            "- /help : affiche cette aide",
        ]
    )


def format_status_comment(
    finops: dict,
    active_deployments: list[dict],
    max_active_vms: int,
    hourly_eur_per_app: float,
    llm_cost_usd: float,
    audit_integrity: dict,
) -> str:
    active_count = len(active_deployments)
    max_vcpus = max_active_vms * 2
    used_vcpus = active_count * 2
    burn_eur_h = round(active_count * hourly_eur_per_app, 3)

    if active_deployments:
        apps_summary = ", ".join(
            f"{d['app_name']} ({d.get('environment') or 'prod'}"
            + (f", ttl={d['ttl_hours']}h" if d.get("ttl_hours") else "")
            + ")"
            for d in active_deployments
        )
    else:
        apps_summary = "aucune"

    integrity_label = (
        f"VERIFIED ({audit_integrity.get('total_entries', 0)} entrees)"
        if audit_integrity.get("valid", False)
        else f"TAMPERED ({audit_integrity.get('error', 'erreur')})"
    )

    return "\n".join(
        [
            f"{BOT_MARKER} Etat plateforme (ChatOps 0 token) :",
            f"- Quota Azure : {active_count}/{max_active_vms} VMs ({used_vcpus}/{max_vcpus} vCPU) | Actives : {apps_summary}",
            f"- FinOps Cloud : ~{burn_eur_h} EUR/h",
            f"- FinOps IA : {finops.get('total_tokens', 0)} tokens (~${llm_cost_usd}) | Cache SHA-256 : {finops.get('cache_hit_rate_pct', 0.0)}% ({finops.get('cache_hits', 0)}/{finops.get('checks_total', 0)})",
            f"- Audit SHA-256 : {integrity_label}",
        ]
    )
