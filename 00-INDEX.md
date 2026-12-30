titre: Index du coffre — Projet SIEM & Forensique
tags: [siem, forensique, index]
---

# Index du coffre — Projet SIEM & Forensique (SecuCorp)

**Société fictive :** SecuCorp · **Équipe :** Abdel-hamid Mahamat LOUKI & Soufiane Majd · **SIEM :** Wazuh · **Année :** 2026-2027

> [!important] Statut final au 2026-12-30 — exécution terminée, rapport L1 final
> Remédiation du 2026-12-25, exécution live P0–P4 des 2026-12-26/27 et campagne de captures/analyses forensiques du 2026-12-28/30 terminées. Rapport L1 final : `docs/04-Livrables/L1-rapport-incident-INC-2026-001.pdf` (+ `latex/main.tex`, `L1-rapport-incident.md`). Preuves : `captures/INDEX.md` (SOC-001..006, ATT-001..008, FOR-001..006, VM-001..006) ; exigences : `EXIGENCES_ET_TACHES.md`. Journal d'exécution : `AUDIT-REMEDIATION-2026-12-25.md` §8. Ancienne référence `Rapport-incident.md` supprimée. Source unique des valeurs : `01-Architecture/Valeurs-de-reference.md`.
>
> [!important] Par où commencer
> 1. Lire [[Valeurs-de-reference]] : c'est la **source unique** de toutes les adresses, noms, ports et tailles RAM.
> 2. Lire `AUDIT-REMEDIATION-2026-12-25.md` : constats, corrections faites, plan d'exécution live.
> 3. Lire [[Conventions-captures-commits]] : encadrés 📸 (capture pour le rapport) et 💾 (commit pour le dépôt).
> 4. Suivre le playbook **dans l'ordre**. Les pages `02-Playbook/` décrivent le scénario historique Windows/AD/10.10.10.x : **non applicable tel quel** au lab actuel (Server = AlmaLinux, Kali sur `172.16.1.223` à corriger). Ne jamais lancer l'attaque avant que les règles corrigées soient déployées et validées sur le Manager.
> 5. **Réseau :** vmnet host-only VMnet10 `10.10.0.0/24`, interne uniquement. Pas de `gw-secucorp`, pas de WireGuard, pas de DDNS.

> [!warning] Règle de l'investigation à l'aveugle
> **Louki ne doit pas lire le scénario d'attaque de Soufiane.** Le scénario réel (choix, ordre, comptes, noms de fichiers, horaires) reste scellé par son SHA-256 et n'est révélé qu'après le gel de l'investigation (jalon J6).

## Membres et rôles (PC unique, 16 Go RAM)

| Membre | Rôle principal | VM hébergées (phases) |
|--------|----------------|-----------------------|
| **Abdel-hamid Mahamat LOUKI** | Équipe bleue / SOC : SIEM Wazuh, règles, tableau de bord, triage, investigation, analyse mémoire et disque, timeline, rédaction rapport | `siem`, `forensic` (phase C) |
| **Soufiane Majd** | Infrastructure Windows et web, équipe rouge (scénario d'attaque), acquisition des preuves, garde de la chaîne de traçabilité | `srv-ad`, `pc-user`, `srv-web`, `attacker` (phases A/B) |

Le rapport final, la cartographie MITRE, l'impact, les recommandations et la soutenance sont **partagés**.

## Documents

### 1. Architecture (livrable L2)
- [[Dossier-architecture]] — architecture du labo, schéma réseau vmnet, documentation technique du SIEM
- [[Valeurs-de-reference]] — adresses, noms, ports, comptes, tailles RAM (source unique)

### 2. Playbook (ordre réel de construction)
- [[Conventions-captures-commits]] — **à lire avant toute étape**
- [[P0-Preparation]] — VM, réseau vmnet isolé, horloge UTC, dépôt Git
- [[PA1-Deploiement-SIEM]] — Wazuh, agents (A1)
- [[PA2-Collecte-logs]] — Sysmon, PowerShell, audit AD, auditd, Apache (A2)
- [[PA3-Regles-detection]] — ≥ 8 détections reliées à MITRE ATT&CK (A3)
- [[PA4-Tableau-de-bord-SOC]] — tableau de bord SOC et son export (A4)
- [[PS-Scenario-attaque]] — règles du jeu équipe rouge (Soufiane uniquement pour le détail)
- [[PB-Triage-investigation]] — triage, pivots, requêtes documentées, confinement proposé (B1 à B3)
- [[PC1-Acquisition-preuves]] — mémoire, disque, SHA-256, chaîne de traçabilité (C1)
- [[PC2-Analyse-memoire]] — Volatility 3 (C2)
- [[PC3-Analyse-disque]] — artefacts Windows et Linux, fichiers malveillants (C3)
- [[PC4-Timeline-IoC]] — timeline unifiée, IoC, réinjection dans Wazuh (C4, C5)

### 3. Équipe et dépôt
- [[Taches-par-membre]] — backlog complet (responsable, relecteur, dépendances, critère, preuve)
- [[Depot-GitHub]] — arborescence, branches, commits, PR, ce qui ne doit **jamais** être versionné

### 4. Livrables (L1 à L7)
- [[Modele-rapport-incident]] — L1, structure imposée en 14 sections (modèle)
- `docs/04-Livrables/L1-rapport-incident-INC-2026-001.pdf` — **L1 final** (95 p., 40 figures, annexes A à H, 2026-12-30), source `docs/04-Livrables/latex/main.tex`, version Markdown `docs/04-Livrables/L1-rapport-incident.md`
- `docs/04-Livrables/latex/L1-etat-avancement-INC-2026-001.pdf` — état d'avancement historique (brouillon 2026-12-25, remplacé par le rapport final)
- [[Fiche-chaine-tracabilite]] — L6, une fiche par preuve (modèle)
- [[Modeles-timeline-IoC]] — L4 et L5 : colonnes CSV, conversion STIX 2.1
- [[Plan-soutenance]] — L7, 20 minutes minutées

### Fichiers prêts à l'emploi (`04-Livrables/modeles/`)
- `secucorp_rules.xml` — règles de détection Wazuh (≥ 8, MITRE ATT&CK)
- `secucorp_dashboard.json` — export du tableau de bord SOC
- `secucorp_ioc_rules.xml` — règles IoC à compléter après l'investigation
- `timeline.csv` — modèle L4 (lignes d'exemple à remplacer)
- `ioc.csv` — modèle L5 (lignes d'exemple à remplacer)
- `ioc_stix.json` — IoC au format STIX 2.1
- `ioc_to_stix.py` — conversion des IoC en STIX 2.1

### Annexes
- [[Registre-ecarts]] — écarts au sujet et questions à poser à l'enseignant
- [[Checklist-livrables]] — contrôle final L1 à L7 avant dépôt
- [[Journal-de-bord]] — une ligne par séance

## Ordre des jalons

| Jalon | Contenu | Page |
|-------|---------|------|
| J0 | VM créées, réseau vmnet isolé testé, horloge UTC, dépôt Git, écarts envoyés | [[P0-Preparation]] |
| J1 | Wazuh opérationnel, agents actifs sur les machines cibles | [[PA1-Deploiement-SIEM]] |
| J2 | Toutes les sources de logs remontent | [[PA2-Collecte-logs]] |
| J3 | ≥ 8 détections testées + tableau de bord exporté → feu vert pour l'attaque | [[PA3-Regles-detection]], [[PA4-Tableau-de-bord-SOC]] |
| J4 | Scénario scellé puis joué par Soufiane | [[PS-Scenario-attaque]] |
| J5 | Triage, investigation SIEM, confinement proposé, acquisition des preuves | [[PB-Triage-investigation]], [[PC1-Acquisition-preuves]] |
| J6 | Analyses mémoire et disque, timeline, IoC → gel de l'investigation (tag Git), révélation | [[PC2-Analyse-memoire]], [[PC3-Analyse-disque]], [[PC4-Timeline-IoC]] |
| J7 | Rapport, exports L3 à L6, soutenance | [[Modele-rapport-incident]], [[Plan-soutenance]] |

> [!note] Légende
> - ⚠ **À VÉRIFIER** : valeur/menu/option dépendant de la version installée.
> - `{{nom}}` : nom de famille de Louki (à remplacer partout une fois pour toutes).
> - `<VAULT:nom>` : secret rangé dans le coffre KeePassXC partagé, **jamais** dans le dépôt.
> - Toutes les heures sont en **UTC** (voir [[Valeurs-de-reference#7. Temps et horodatage]]).
