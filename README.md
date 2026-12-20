# HackShield DevOps : chaîne de déploiement autonome "Inventaire"

Une demande métier posée dans un ticket Azure Boards (`application`, `région`, `équipe`) suffit à déployer
l'application Inventaire sur Azure. Un agent lit le ticket, valide les paramètres, déclenche le pipeline
Terraform puis Ansible et répond sur le ticket avec `FRONT_URL` et `API_URL`, sans intervention humaine.
Si le ticket est incomplet, l'agent le signale en commentaire et reprend seul dès que l'information arrive.

Équipe `equipe-hssasbi` : Hamza BALLA, Youssef FATIMI.

## Flux de bout en bout

```text
Ticket Azure Boards
  -> Agent (agent/) : extraction JSON par le LLM, puis validation par des règles Python déterministes
       ticket incomplet -> commentaire listant les champs manquants, reprise automatique
       ticket valide    -> lancement du pipeline deploy-inventaire
  -> Pipeline (azure-pipelines.yml, agent self-hosted)
       0a  gate de sécurité hors ligne (secrets, fichiers sensibles, tests, fmt, syntaxe)
       2b  SSH limité à l'IP publique du runner (/32)
       3b  terraform plan -> politiques OPA (conftest) -> terraform apply du plan validé
       4a  Ansible : PostgreSQL local, API FastAPI sous systemd, Nginx sur le port 80, tests CRUD
           échec après apply -> auto-rollback ciblé (destruction de cette seule application)
  -> Agent : vérification HTTP de / et /health, réponse sur le ticket, journal d'audit chaîné
```

## Contenu du dépôt

| Dossier ou fichier | Rôle |
|---|---|
| `backend/`, `frontend/` | Application Inventaire fournie (API FastAPI + PostgreSQL, front statique) |
| `infra/` | Terraform : réseau, NSG, IP publique et VM par application (`apps/<app>.tfstate`) |
| `infra/bootstrap/` | Ressources d'équipe créées une fois : Storage Account du tfstate et Key Vault |
| `infra/policy/` | Politiques OPA appliquées au plan Terraform |
| `ansible/` | Configuration de la VM : PostgreSQL, backend, Nginx, sandbox systemd |
| `azure-pipelines.yml` | Pipeline `deploy-inventaire` (paramètres `app_name`, `region`, `team`, `environment`, `action`) |
| `ci/security_gate.sh` | Gate hors ligne, identique en local et dans le pipeline |
| `agent/` | Agent qui traite les tickets (LLM, règles de validation, ChatOps, audit) |
| `dashboard/` | Mission Control : tableau de bord local en lecture seule |
| `docs/` | Architecture et documentation de chaque fonctionnalité, voir [docs/README.md](docs/README.md) |

## Garde-fous principaux

- **Le LLM n'exécute rien.** Il extrait des paramètres en JSON (température 0). Des règles Python décident :
  région autorisée, format des noms, refus des injections de prompt, quota de 2 VM, environnement et TTL.
- **Aucun secret dans Git.** Clé SSH et mot de passe de base dans Key Vault, identifiants du pipeline dans
  les variables de la définition, secrets de l'agent dans `agent/.env` (droits 600, ignoré par Git).
  Les secrets sont masqués dans les logs et dans le journal d'audit.
- **Le pipeline s'arrête avant Azure** si le gate échoue, et avant `apply` si une politique OPA est violée.
- **Politiques OPA** : authentification par mot de passe désactivée, taille `Standard_D2als_v6`, région
  `germanywestcentral`, tags FinOps obligatoires, SSH jamais ouvert à Internet.
- **Suppression contrôlée** : `/destroy` et les demandes de suppression en texte libre ne concernent que les
  applications actives déployées par l'agent. Une VM créée à la main ou une application inconnue est refusée.
  L'auteur de la demande et le ticket d'origine sont enregistrés dans l'audit.
- **Journal d'audit chaîné en SHA-256**, vérifiable avec `python -m agent.src.audit --verify`.

## Utilisation depuis Azure Boards

Exemple de ticket :

```text
Déployer l'application boutique dans la région germanywestcentral pour l'équipe equipe-hssasbi
```

Paramètres optionnels : `environment` (`dev`, `staging`, `prod`, défaut `prod`) et `ttl_hours` (1 à 72,
suppression automatique à expiration).

Commandes ChatOps, traitées sans appel au LLM :

| Commande | Effet |
|---|---|
| `/help` | Rappel des paramètres et des commandes |
| `/status` | Quota vCPU, applications actives, coûts estimés, intégrité du journal d'audit |
| `/health <app>` | Vérification HTTP de `/` et `/health` d'une application déployée |
| `/destroy <app>` | Suppression des ressources Azure d'une application active |

## Démarrage local

Prérequis : Python 3.10 ou plus récent, `terraform`, `ansible-playbook`, `az`, `gitleaks` et `conftest`.

```bash
python3 -m venv .venv
.venv/bin/pip install -r agent/requirements.txt -r backend/requirements-dev.txt -r dashboard/requirements.txt

cp agent/.env.example agent/.env && chmod 600 agent/.env   # puis renseigner les valeurs

# Gate de sécurité hors ligne
GATE_PYTHON="$PWD/.venv/bin/python" bash ci/security_gate.sh

# Agent (boucle de polling avec redémarrage automatique)
AGENT_VENV_PYTHON="$PWD/.venv/bin/python" AGENT_ENV_FILE="$PWD/agent/.env" bash agent/run_agent.sh

# Tableau de bord Mission Control sur http://127.0.0.1:8088
DASHBOARD_VENV_PYTHON="$PWD/.venv/bin/python" bash dashboard/run_dashboard.sh
```

Le pipeline attend ces variables dans sa définition (jamais dans le dépôt) : `ARM_CLIENT_ID`,
`ARM_CLIENT_SECRET` (secrète), `ARM_TENANT_ID`, `ARM_SUBSCRIPTION_ID`, `TF_STATE_RG`, `TF_STATE_SA`,
`TF_STATE_CONTAINER` et `KEY_VAULT_NAME`.

## Contraintes de l'environnement

- Une seule région autorisée : `germanywestcentral`, lue depuis le resource group.
- Quota de 4 vCPU, soit 2 VM `Standard_D2als_v6` au maximum en même temps.
- Pas de base de données managée : PostgreSQL tourne sur la VM et n'écoute que sur `127.0.0.1`.
- Seul le port 80 est exposé (Nginx). L'API reste derrière le proxy sur `127.0.0.1:8000`.
