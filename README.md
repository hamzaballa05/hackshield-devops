# HackShield DevOps : chaîne de déploiement autonome "Inventaire"

Une demande métier posée dans un ticket Azure Boards (`application`, `région`, `équipe`) suffit à déployer
l'application Inventaire sur Azure. Un agent lit le ticket, valide les paramètres, déclenche le pipeline
Terraform puis Ansible et répond sur le ticket avec `FRONT_URL` et `API_URL`, sans intervention humaine.
Si le ticket est incomplet, l'agent le signale en commentaire et reprend seul dès que l'information arrive.

Projet réalisé en décembre 2026 pour le hackathon HackShield DevOps, par l'équipe `equipe-hssasbi`.
Il a été développé et exécuté sur Azure DevOps ; ce dépôt en est la version publiée après la soutenance.

![Mission Control, le tableau de bord local de l'agent (adresses IP masquées)](docs/images/mission-control.png)

## Flux de bout en bout

```mermaid
flowchart TD
    T[Ticket Azure Boards] --> L[LLM : extraction des paramètres en JSON]
    L --> R{Règles Python}
    R -->|incomplet| C[Commentaire, puis reprise automatique]
    C --> T
    R -->|refusé| X[Motif publié sur le ticket]
    R -->|valide| G[Gate hors ligne : secrets, tests, syntaxe]
    G --> P[Terraform plan, puis politiques OPA]
    P --> A[Terraform apply]
    A --> N[Ansible : PostgreSQL, FastAPI, Nginx, tests CRUD]
    N -->|succès| H[Vérification HTTP, puis URL sur le ticket]
    N -->|échec d'une nouvelle application| B[Auto-rollback]
```

Un échec avant `apply` arrête le pipeline sans rien créer. Un redéploiement raté d'une application
existante ne déclenche jamais le rollback, pour ne pas détruire ses données.

## Contenu du dépôt

| Dossier ou fichier | Rôle |
|---|---|
| `backend/`, `frontend/` | Application Inventaire fournie (API FastAPI + PostgreSQL, front statique) |
| `infra/` | Terraform : réseau, NSG, IP publique et VM par application (`apps/<app>.tfstate`) |
| `infra/bootstrap/` | Ressources d'équipe créées une fois : Storage Account du tfstate et Key Vault |
| `infra/policy/` | Politiques OPA appliquées au plan Terraform |
| `ansible/` | Configuration de la VM : PostgreSQL, backend, Nginx, sandbox systemd |
| `azure-pipelines.yml` | Pipeline `deploy-inventaire` (paramètres `app_name`, `region`, `team`, `environment`, `action`) |
| `ci/security_gate.sh` | Gate hors ligne, identique en local, dans le pipeline et dans GitHub Actions |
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
  applications actives déployées par l'agent. Si `DESTROY_ALLOWED_AUTHORS` est restreint, seule une commande
  écrite en commentaire par une personne de cette liste est acceptée. Liste vide : personne.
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
| `/destroy <app>` | Suppression d'une application active, réservée aux auteurs autorisés |

## Démarrage local

Prérequis pour le gate et les tests : Python 3.12 ou plus récent, `terraform` et `gitleaks`.
Un vrai déploiement demande aussi `az`, `conftest`, un abonnement Azure et un projet Azure DevOps.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
export PATH="$PWD/.venv/bin:$PATH"

cp agent/.env.example agent/.env && chmod 600 agent/.env   # puis renseigner les valeurs

# Gate de sécurité hors ligne
GATE_PYTHON="$PWD/.venv/bin/python" bash ci/security_gate.sh

# Agent (PIPELINE_MODE=mock par défaut : aucun déploiement Azure, mais Azure Boards et le LLM sont requis)
# Boucle de polling avec redémarrage automatique :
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

## Limites connues

- Le quota est suivi dans la base SQLite de l'agent, pas lu dans Azure : une VM créée à la main est invisible.
- N'importe quel ticket valide peut redéployer une application existante qui porte le même nom.
- L'application est servie en HTTP, sans authentification sur l'API.
- La chaîne SHA-256 détecte une modification du journal, mais qui contrôle le fichier peut la recalculer.
- `azure-pipelines.yml` et `infra/` visent l'environnement du hackathon (resource group, région, pool d'agents) :
  il faut les adapter pour les réutiliser ailleurs.
- Les correctifs ajoutés après la soutenance (rollback, `/destroy`, état des VM, CIDR SSH obligatoire) sont
  couverts par des tests, mais n'ont pas été rejoués sur Azure.

## Équipe et crédits

- **Youssef FATIMI** : agent, Ansible, tableau de bord et durcissement SSH.
- **Hamza BALLA** : infrastructure Terraform, pipeline et gate de sécurité.
- **Application Inventaire** (`backend/`, `frontend/`) : fournie par les organisateurs du hackathon
  (commit initial de Nizar Seffar).

Aucune licence n'est accordée pour le moment : le code est publié pour consultation.
