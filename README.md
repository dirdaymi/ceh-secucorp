# SecuCorp — Gestion des incidents et analyse forensique (SIEM-Forensique)

Projet de fin de module — **Mundiapolis**, 3A CI-INFO-S — Semestre 9 — 2026-2027  
**Société fictive :** SecuCorp · **Équipe :** Abdel-hamid Mahamat LOUKI & Soufiane Majd · **SIEM :** Wazuh

## Arborescence du dépôt

| Dossier | Contenu | Livrable |
|---------|---------|----------|
| `README.md` | Ce fichier | — |
| `00-INDEX.md` | Index du coffre (style StegoCrypt-ZALS) | — |
| `01-Architecture/` | Schéma réseau, valeurs de référence, documentation technique | L2 |
| `02-Playbook/` | Ordre de construction (P0 → PA → PB → PC), conventions captures/commits | — |
| `03-Equipe/` | Répartition des tâches, procédure dépôt GitHub | — |
| `04-Livrables/` | Livrables L1 à L7 (anciens modèles, conservés) | L1–L7 |
| `05-Annexes/` | Registre d'écarts, checklist, journal de bord | — |
| `scripts/vmware/` | Scripts VMware sécurisés (anti-ARTEX, 16 Go RAM) | — |
| `siem/` | Configuration Wazuh : règles, décodeurs, agents, dashboard, listes CDB | L3 |
| `investigation/` | Requêtes SIEM documentées, pivots, triage | B |
| `forensics/` | Kit forensique : acquisition, Volatility 3, Plaso, TSK, YARA, modèles | C / L4 / L5 / L6 |
| `docs/04-Livrables/` | Livrables rédigés L1, L2, L6, L7 (avec marqueurs de capture) | L1, L2, L6, L7 |
| `captures/` | Références des captures à réaliser (aucune image secrète) | — |

## Règles absolues (à respecter en toutes circonstances)

1. **Interdiction stricte sur ARTEX :** ne jamais démarrer, arrêter, cloner, modifier ni supprimer une VM nommée ou liée à `ARTEX` (ni son `.vmx`/disques). Vérifier le nom de la VM avant toute commande `vmrun`/VMware.
2. **RAM hôte limitée à 16 Go :** périmètre VM réduit au strict nécessaire, réseau virtuel local isolé (`vmnet` host-only / interne uniquement). Pas de `gw-secucorp`, pas de WireGuard, pas de DDNS.
3. **Sources OS :** images de `C:\Users\amlou\Documents\LOUKI\MUNDIAPOLIS\04_RESSOURCES\02_Appliances\OS` ou clones de VM existantes (hors ARTEX). Démarrage/arrêt par phases pour tenir dans les 16 Go.
4. **Priorité à l'analyse forensique (Partie C) :** acquisition sur copies, SHA-256 avant/après, chaîne de traçabilité, Volatility 3, artefacts disque, timeline UTC, IoC.
5. **Horodatage & preuves :** tous les horodatages en UTC avec fuseau d'origine. Chaque affirmation appuyée par une preuve réelle. Aucun secret, mot de passe ou clé privée commité.

## Scripts VMware (à exécuter sur l'hôte, jamais par cette IA)

- `scripts/vmware/check-vms.ps1` — liste les VMs, RAM hôte libre, blocage si ARTEX
- `scripts/vmware/phase-a-siem.ps1` — démarrage/arret du SIEM par vagues (max 13 Go simultanés)
- `scripts/vmware/phase-c-acquire.ps1` — arrêt, snapshot J0-reference, copie vmdk/mémoire, SHA-256 avant/après

## Livrables (état de génération)

| Livrable | Fichier principal | Format | État |
|----------|-------------------|--------|------|
| L1 | `docs/04-Livrables/L1-rapport-incident.md` | MD (14 sections) | Structure prête, captures à insérer |
| L2 | `docs/04-Livrables/L2-doc-technique-siem.md` | MD | Architecture complète |
| L3 | `siem/rules/secucorp_rules.xml` + `siem/dashboards/secucorp_dashboard.json` | XML + JSON | 12 règles MITRE + dashboard |
| L4 | `forensics/templates/Timeline-UTC.csv` | CSV | Modèle prêt, données à compléter |
| L5 | `forensics/templates/IoC.csv` + `siem/lists/` | CSV + CDB | Modèle prêt, données à compléter |
| L6 | `docs/04-Livrables/L6-fiches-tracabilite.md` + `forensics/templates/Chain-of-Custody.md` | MD | Registre EV-001..EV-020 |
| L7 | `docs/04-Livrables/L7-plan-soutenance.md` | MD | 20 min, 16 diapositives |

> [!note] Marqueurs `[A_COMPLETER_APRES_CAPTURE]` : présents dans L1 et L2, à remplacer par les vraies sorties/captures de VM après exécution des scripts `scripts/vmware/`.

## Dépôt GitHub

Dépôt public : `https://github.com/dirdaymi/siem-forensique-secucorp`  
Procédure : `03-Equipe/Depot-GitHub.md`
