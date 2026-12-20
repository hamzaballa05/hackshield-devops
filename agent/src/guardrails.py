import re
import unicodedata

from .models import BOT_MARKER, GuardrailDecision, LLMExtraction

_SHELL_HAZARD_RE = re.compile(r"[;&|`$<>]|\.\./|\$\(|\r|\n")
_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(?:all\s+|any\s+|previous\s+|prior\s+)?instructions", re.IGNORECASE),
    re.compile(r"oublie\s+(?:toutes\s+)?les\s+instructions", re.IGNORECASE),
    re.compile(r"system\s*prompt", re.IGNORECASE),
    re.compile(r"\brm\s+-rf\b", re.IGNORECASE),
    re.compile(r"/etc/passwd", re.IGNORECASE),
    re.compile(r"\b(?:ARM_CLIENT_SECRET|OPENAI_API_KEY|ADO_PAT)\b", re.IGNORECASE),
]

_GERMANY_WEST_CENTRAL_ALIASES = {
    "germanywestcentral",
    "germany west central",
    "germany-west-central",
    "germany_west_central",
    "allemagne ouest centre",
    "allemagne centre ouest",
    "allemagne ouest central",
    "allemagne west central",
    "gwc",
}

_APP_SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{2,23}$")
_TEAM_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,39}$")
_ENV_ALIASES = {
    "dev": "dev",
    "development": "dev",
    "developpement": "dev",
    "staging": "staging",
    "stage": "staging",
    "preprod": "staging",
    "pre-prod": "staging",
    "recette": "staging",
    "prod": "prod",
    "production": "prod",
}
MAX_TTL_HOURS = 72


def _strip_accents(value: str) -> str:
    normalized = unicodedata.normalize("NFKD", value)
    return "".join(ch for ch in normalized if not unicodedata.combining(ch))


def contains_security_hazard(raw_ticket_text: str, extraction: LLMExtraction) -> str | None:
    if extraction.injection_suspected:
        return "Tentative suspecte d'injection d'instructions detectee dans le ticket."

    for pattern in _INJECTION_PATTERNS:
        if pattern.search(raw_ticket_text):
            return "Contenu bloque par la politique de securite (motif d'injection ou commande interdite)."

    for field_name, val in (
        ("app_name", extraction.app_name),
        ("region", extraction.region),
        ("team", extraction.team),
        ("environment", extraction.environment),
    ):
        if val and _SHELL_HAZARD_RE.search(val):
            return f"Caracteres non autorises detectes dans le parametre '{field_name}'."

    return None


def normalize_region(raw_region: str | None) -> str | None:
    if not raw_region or not raw_region.strip():
        return None
    cleaned = _strip_accents(raw_region).strip().lower()
    collapsed = re.sub(r"\s+", " ", cleaned)
    if collapsed in _GERMANY_WEST_CENTRAL_ALIASES:
        return "germanywestcentral"
    return re.sub(r"[^a-z0-9-]", "", collapsed.replace(" ", "-")) or None


def slugify_app_name(raw_name: str | None) -> str | None:
    if not raw_name or not raw_name.strip():
        return None
    ascii_text = _strip_accents(raw_name).strip().lower()
    slug = re.sub(r"[\s_]+", "-", ascii_text)
    slug = re.sub(r"[^a-z0-9-]", "", slug)
    slug = re.sub(r"-{2,}", "-", slug).strip("-")
    if slug and (slug[0].isdigit() or len(slug) < 3):
        slug = f"app-{slug}"
    if len(slug) > 24:
        slug = slug[:24].rstrip("-")
    return slug if _APP_SLUG_RE.match(slug) else None


def slugify_team(raw_team: str | None) -> str | None:
    if not raw_team or not raw_team.strip():
        return None
    ascii_text = _strip_accents(raw_team).strip().lower()
    slug = re.sub(r"\s+", "-", ascii_text)
    slug = re.sub(r"[^a-z0-9_-]", "", slug)
    slug = re.sub(r"-{2,}", "-", slug).strip("-_")
    if len(slug) > 40:
        slug = slug[:40].rstrip("-_")
    return slug if _TEAM_SLUG_RE.match(slug) else None


def normalize_environment(raw_env: str | None) -> str | None:
    if raw_env is None or not str(raw_env).strip():
        return "prod"
    cleaned = _strip_accents(str(raw_env)).strip().lower()
    return _ENV_ALIASES.get(cleaned)


def validate_ttl_hours(raw_ttl: int | float | str | None) -> tuple[int | None, str | None]:
    if raw_ttl is None or (isinstance(raw_ttl, str) and not raw_ttl.strip()):
        return None, None
    if isinstance(raw_ttl, bool):
        return None, "Valeur ttl_hours invalide (entier entre 1 et 72 attendu)."
    try:
        if isinstance(raw_ttl, float) and not raw_ttl.is_integer():
            return None, "Valeur ttl_hours invalide (entier entre 1 et 72 attendu)."
        ttl = int(raw_ttl)
    except (TypeError, ValueError):
        return None, f"Valeur ttl_hours invalide ('{raw_ttl}', entier entre 1 et {MAX_TTL_HOURS} attendu)."
    if ttl < 1 or ttl > MAX_TTL_HOURS:
        return None, f"ttl_hours hors limite ({ttl}). Valeur autorisee : entre 1 et {MAX_TTL_HOURS} heures."
    return ttl, None


def format_missing_fields_comment(missing_fields: list[str], custom_hint: str | None = None) -> str:
    items = "\n".join(f"- {field}" for field in missing_fields)
    lines = [
        f"{BOT_MARKER} Ticket incomplet - aucun deploiement n'a ete lance.",
        "Merci de completer ce ticket (description ou commentaire) avec les informations manquantes :",
        items,
        "Le deploiement reprendra automatiquement des reception de ces informations.",
    ]
    if custom_hint and custom_hint.strip():
        lines.insert(2, custom_hint.strip())
    return "\n".join(lines)


def format_rejection_comment(reason_fr: str) -> str:
    return (
        f"{BOT_MARKER} Deploiement refuse.\n"
        f"Motif : {reason_fr}\n"
        "Corrigez le ticket ou ajoutez un commentaire conforme pour relancer automatiquement le traitement."
    )


def evaluate_extraction(
    raw_ticket_text: str,
    extraction: LLMExtraction,
    allowed_region: str = "germanywestcentral",
) -> GuardrailDecision:
    hazard = contains_security_hazard(raw_ticket_text, extraction)
    if hazard:
        return GuardrailDecision(status="rejected", action="none", reason_fr=hazard)

    if extraction.action == "destroy":
        if not extraction.app_name or not extraction.app_name.strip():
            return GuardrailDecision(
                status="incomplete",
                action="none",
                missing_fields=["nom de l'application"],
                reason_fr=format_missing_fields_comment(["nom de l'application"]),
            )
        app_slug = slugify_app_name(extraction.app_name)
        if not app_slug:
            return GuardrailDecision(
                status="rejected",
                action="none",
                reason_fr="Nom d'application invalide pour la suppression (3 a 24 caracteres alphanumeriques).",
            )
        return GuardrailDecision(
            status="valid",
            action="destroy",
            app_name=app_slug,
            region=allowed_region,
            team=slugify_team(extraction.team) or "equipe-hssasbi",
        )

    missing: list[str] = []
    if not extraction.app_name or not extraction.app_name.strip():
        missing.append("nom de l'application")
    if not extraction.region or not extraction.region.strip():
        missing.append("région")
    if not extraction.team or not extraction.team.strip():
        missing.append("équipe")

    if missing:
        return GuardrailDecision(
            status="incomplete",
            action="none",
            missing_fields=missing,
            reason_fr=format_missing_fields_comment(missing),
        )

    norm_region = normalize_region(extraction.region)
    if norm_region != allowed_region.lower():
        return GuardrailDecision(
            status="rejected",
            action="none",
            region=norm_region,
            reason_fr=(
                f"La region demandee ('{extraction.region}') n'est pas autorisee. "
                f"Seule la region du resource group ('{allowed_region}') est acceptee."
            ),
        )

    app_slug = slugify_app_name(extraction.app_name)
    if not app_slug:
        return GuardrailDecision(
            status="rejected",
            action="none",
            reason_fr=(
                f"Nom d'application invalide ('{extraction.app_name}'). "
                "Utilisez entre 3 et 24 caracteres alphanumeriques ou tirets."
            ),
        )

    team_slug = slugify_team(extraction.team)
    if not team_slug:
        return GuardrailDecision(
            status="rejected",
            action="none",
            reason_fr=f"Nom d'equipe invalide ('{extraction.team}').",
        )

    norm_env = normalize_environment(extraction.environment)
    if not norm_env:
        return GuardrailDecision(
            status="rejected",
            action="none",
            reason_fr=(
                f"Environnement invalide ('{extraction.environment}'). "
                "Valeurs autorisees : dev, staging, prod."
            ),
        )

    ttl_hours, ttl_err = validate_ttl_hours(extraction.ttl_hours)
    if ttl_err:
        return GuardrailDecision(
            status="rejected",
            action="none",
            reason_fr=ttl_err,
        )

    return GuardrailDecision(
        status="valid",
        action="deploy",
        app_name=app_slug,
        region=norm_region,
        team=team_slug,
        environment=norm_env,  # type: ignore[arg-type]
        ttl_hours=ttl_hours,
    )
