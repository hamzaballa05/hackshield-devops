# Documentation

## Vue d'ensemble

- [Architecture](ARCHITECTURE.md) : flux de bout en bout et choix de conception.

## Fonctionnalités de la phase 2

| Fonctionnalité | Ce qu'elle apporte |
|---|---|
| [Gate de sécurité CI](ci-security-gate.md) | Gate hors ligne avant toute connexion Azure, puis politiques OPA sur le plan Terraform |
| [Auto-rollback ciblé](auto-rollback.md) | Destruction automatique de la seule application en échec après `apply` |
| [Durcissement SSH](ssh-hardening.md) | SSH limité au /32 du runner, variables Ansible en fichier 0600, épinglage des clés d'hôte |
| [Paramètres optionnels et ChatOps](params-chatops.md) | `environment`, `ttl_hours` et commandes `/help`, `/status`, `/health`, `/destroy` sans LLM |
| [Hygiène des secrets](zero-trust-hygiene.md) | Masquage des secrets, alerte d'expiration du PAT, relance bornée du pipeline |
| [Journal d'audit chaîné](audit-hash-chain.md) | Chaîne SHA-256 vérifiable sur chaque décision de l'agent |
| [Sandbox systemd](systemd-sandboxing.md) | Confinement du service API sur la VM |
| [Mission Control](mission-control-dashboard.md) | Tableau de bord local, en lecture seule, limité à `127.0.0.1` |

## Par composant

- [Agent](../agent/README.md)
- [Infrastructure Terraform](../infra/README.md)
- [Ansible](../ansible/README.md)
