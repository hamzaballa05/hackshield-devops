# CI Security & Policy Gate (Phase 2 - fonctionnalite 1/8)

> Un **garde-fou sécurité + qualité bloquant**, exécuté **avant tout déploiement**, rapide et
> **100 % local** sur l'agent `HAMZA-BALLA`. Si le gate échoue, **aucune ressource Azure n'est créée**.
> Ne change rien au comportement Phase 1 : si le gate passe, le déploiement se déroule comme avant.

---

## 1. Objectif (le pourquoi)
Avant ce gate, le pipeline faisait confiance au contenu du dépôt et déployait directement. Risques :
un **secret** committé par erreur, un **fichier sensible** tracké (`.env`, `.tfstate`, clé privée),
un **override silencieux** (`*.auto.tfvars`, `ansible/host_vars/`) qui change `ssh_allowed_cidr`, ou
une infra **non conforme** (mauvaise taille de VM, mauvaise région, tags FinOps manquants).

Le gate transforme ces risques en **échecs de pipeline explicites, avant `terraform apply`** :
« fail fast, fail safe ». C'est le critère **éthique** (pas de fuite de secret, moindre privilège) et
**profondeur** (qualité + conformité vérifiées automatiquement) de la grille.

## 2. Comment ça marche (2 temps)

### STEP 0a - checks OFFLINE (avant `az login`, tout bloquant)
Script unique : [`ci/security_gate.sh`](../ci/security_gate.sh) (même script en local et en pipeline).
1. **gitleaks** : scan de secrets du dépôt (config [`.gitleaks.toml`](../.gitleaks.toml) : règles par
   défaut + allowlist des chemins *gitignored par conception* : `.venv`, `.terraform`, `agent/.env`,
   `*.tfstate`, `agent/data/`, rapports locaux).
2. **E6** : aucun fichier sensible **tracké par git** (`.env`, `*.tfstate`, `*.pem`, `*.key`) et aucun
   **motif de secret** dans les fichiers trackés (en-tête `BEGIN ... PRIVATE KEY`, `AKIA...`, `ghp_...`,
   `xox...`).
3. **E2** : aucun `*.auto.tfvars` (chargé automatiquement par Terraform) ni répertoire
   `ansible/host_vars/` (empêche un override silencieux de variables comme `ssh_allowed_cidr`).
4. **pytest** : `backend/tests` + `agent/tests` + `ansible/tests` + `dashboard/tests`.
5. **terraform fmt -check** (`infra` + `infra/bootstrap`) + **ansible-playbook --syntax-check**.

### STEP 3b - Policy-as-Code (après `terraform plan`, avant `apply`)
Dans le pipeline (étape « 3b/4a ») :
```bash
terraform plan -out=tfplan ...
terraform show -json tfplan > tfplan.json
conftest test tfplan.json --policy policy   # policies Rego ci-dessous
terraform apply tfplan                       # UNIQUEMENT si conftest passe
```
Policies : [`infra/policy/terraform.rego`](../infra/policy/terraform.rego) (OPA/Rego v1). Sur la VM
du plan, elles **refusent** si :
- `disable_password_authentication != true` (SSH only),
- `size != Standard_D2als_v6` (coût/quota),
- `location != germanywestcentral` (région imposée),
- un tag FinOps manque (`equipe`, `evenement`, `numero`).

**Règle d'or** : tout secret / finding / violation de policy → `exit` non-zéro → le pipeline s'arrête
**avant** `terraform apply`.

## 3. Prérequis (agent HAMZA-BALLA)
Deux binaires légers, installés localement (pas de sudo) :
```bash
mkdir -p ~/.local/bin
# gitleaks (scan de secrets)
curl -sSL -o gl.tgz https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz
tar xzf gl.tgz gitleaks && install -m0755 gitleaks ~/.local/bin/
# conftest (OPA policies)
curl -sSL -o cf.tgz https://github.com/open-policy-agent/conftest/releases/download/v0.71.1/conftest_0.71.1_Linux_x86_64.tar.gz
tar xzf cf.tgz conftest && install -m0755 conftest ~/.local/bin/
```
Le gate ajoute `~/.local/bin` au `PATH`. `pytest` utilise le venv du projet
(`GATE_PYTHON`, défaut `~/hackshield/Crud-app/.venv/bin/python`).

> Versions installées sur l'agent : **gitleaks 8.30.1**, **conftest 0.71.1**.

## 4. Preuves de test

### Test 1 - code propre -> le gate passe (et le deploy marche toujours)
`ci/security_gate.sh` sur le dépôt propre : **5/5 checks OK**, `47 passed, 1 skipped` (pytest),
`terraform fmt` + `ansible syntax` OK. Le run de pipeline complet (deploy `app-test`) a ensuite
franchi 0a **et** 3b (conftest sur le plan réel) puis déployé l'app (health `/health` + front 200),
avant `destroy`. *(run id et détails : voir récap de session / section ci-dessous une fois rempli.)*

### Test 2 - preuve que ça BLOQUE
- **Secret (gitleaks)** : injection d'un secret haute-entropie réaliste dans un fichier ->
  `leaks found: 1` -> `[FAIL] GATE FAIL` (exit 1). Après retrait -> le gate repasse.
  *(Note : la clé d'exemple AWS bien connue `AKIA...EXAMPLE` est dans l'allowlist intégrée de gitleaks ;
  on teste donc avec un secret réaliste non allowlisté.)*
- **Policy (conftest)** : plan Terraform réel -> **4 passed / 0 failures** (exit 0). Même plan **altéré**
  (`size=Standard_D4as_v5`, `location=westeurope`, tag `numero` retiré) -> **3 failures** (exit 1).

### Test 3 - STEP 0a est rapide (offline)
Gate complet (gitleaks + E6 + E2 + pytest + fmt/syntax) mesuré à **≈ 2,8 s** en local, sans réseau
(gitleaks seul ≈ 50 ms).

## 5. Impact & non-régression
- Aucun changement fonctionnel du déploiement : si le gate passe, `apply` → Ansible → artefact →
  réponse agent se déroulent comme en Phase 1.
- Défense en profondeur : gitleaks (contenu) + E6 (fichiers trackés) + E2 (overrides) + conftest
  (conformité infra). Un même risque est couvert par plusieurs filets.
