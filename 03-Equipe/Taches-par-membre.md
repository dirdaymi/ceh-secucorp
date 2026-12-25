titre: Tâches par membre (backlog)
tags: [equipe, taches, backlog]
---

# Tâches par membre — Backlog complet

Chaque tâche : responsable, relecteur, dépendances, critère d'acceptation, preuve.

## Louki (équipe bleue / SOC)

| # | Tâche | Dépendances | Critère d'acceptation | Preuve |
|---|-------|-------------|----------------------|--------|
| L1 | Créer `siem`, installer Wazuh tout-en-un (4 Go) | P0 | `systemctl is-active` → 4× `active` | `captures/PA1-1-01` |
| L2 | Enrôler les 3 agents Wazuh (`srv-ad`, `pc-user`, `srv-web`) | L1 | 3 agents actifs dans le dashboard | `captures/PA1-5-01` |
| L3 | Configurer la collecte (Sysmon, PowerShell, Security, System, auth.log, auditd, Apache) | L2 | Toutes les sources remontent | `captures/PA2-*-01` |
| L4 | Écrire les 12 règles de détection Wazuh (MITRE ATT&CK) | L3 | Règles chargées, pas d'erreur de syntaxe | `siem/rules/secucorp_rules.xml` |
| L5 | Tester les règles (alertes déclenchées) | L4 | ≥ 8 règles génèrent des alertes | `captures/PA3-*-01` |
| L6 | Construire le tableau de bord SOC (6 viz) + export JSON | L5 | Dashboard affiché, export JSON | `siem/dashboards/secucorp_dashboard.json` |
| L7 | Triage des alertes (VP/FP, priorisation, MTTD) | J4 | Tableau triage rempli | `investigation/requetes.md` |
| L8 | Pivot multi-sources (IP → compte → machine → processus) | L7 | Graphe de pivots documenté | `captures/PB-*-01` |
| L9 | Analyse mémoire `pc-user` (Volatility 3) | C1 | `pslist`, `netscan`, DLL, credentials | `captures/PC2-*-01` |
| L10 | Analyse disque `pc-user` + `srv-web` (artefacts) | C1 | Prefetch, Amcache, Registre, MFT, logs | `captures/PC3-*-01` |
| L11 | Timeline unifiée (UTC) + IoC + réinjection Wazuh | C2, C3 | `timeline.csv`, `ioc.csv`, `ioc_stix.json` | `04-Livrables/modeles/` |
| L12 | Rédaction du rapport d'incident L1 (14 sections) | L11 | 20-35 p., preuves citées | `04-Livrables/Rapport-incident.md` |
| L13 | Préparation de la soutenance L7 (20 min) | L12 | Support PPTX/PDF, répété 2× | `04-Livrables/Plan-soutenance.md` |

## Soufiane Majd (infra Windows/web, équipe rouge, acquisition)

| # | Tâche | Dépendances | Critère d'acceptation | Preuve |
|---|-------|-------------|----------------------|--------|
| S1 | Créer `srv-ad`, promouvoir DC `secucorp.local`, OU, comptes fictifs | P0 | AD opérationnel, `pc-user` joint | `captures/P0-7-01` |
| S2 | Installer DVWA sur `srv-web` (niveau low) + SSH mot de passe | P0 | DVWA accessible, SQLi possible | `captures/P0-8-01` |
| S3 | Sceller le scénario d'attaque (SHA-256), le jouer | J3 | Scénario scellé puis révélé après J6 | `PS-Scenario-attaque` (privé) |
| S4 | Acquérir les preuves (mémoire + disque sur copies), garder la chaîne de traçabilité | J5 | SHA-256 avant/après, fiches EV-nnn | `forensique/custody/` |
| S5 | Vérification après révélation (joué / détecté / retrouvé) | J6 | Tableau comparatif rempli | annexe E du rapport |

## Tâches partagées

- Rapport final, cartographie MITRE, impact, recommandations, leçons apprises, soutenance.
