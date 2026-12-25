titre: Checklist livrables L1 à L7
tags: [annexe, checklist, livrables]
---

# Checklist finale — Livrables L1 à L7 (avant dépôt GitHub)

## L1 — Rapport d'incident (PDF / DOCX, 20-35 p. hors annexes)
- [ ] Page de garde : titre, module, auteurs, date, classification, historique des versions, sommaire, liste des figures
- [ ] Section 1 : Résumé exécutif (1 page, non-technicien)
- [ ] Section 2 : Contexte et périmètre
- [ ] Section 3 : Architecture du SIEM déployé
- [ ] Section 4 : Méthodologie d'investigation
- [ ] Section 5 : Détection de l'incident (alertes, triage VP/FP, MTTD)
- [ ] Section 6 : Analyse détaillée (par phase d'attaque)
- [ ] Section 7 : Chronologie de l'attaque
- [ ] Section 8 : Cartographie MITRE ATT&CK (tableau + calque Navigator)
- [ ] Section 9 : Indicateurs de compromission (IoC)
- [ ] Section 10 : Impact (grille explicite)
- [ ] Section 11 : Confinement / éradication / récupération
- [ ] Section 12 : Recommandations (court / moyen / long terme)
- [ ] Section 13 : Leçons apprises
- [ ] Section 14 : Annexes (A à H)
- [ ] Chaque affirmation appuyée par une preuve (capture, log, artefact, hash)
- [ ] Tous les horodatages en UTC avec fuseau d'origine
- [ ] Aucun secret / mot de passe / clé privée

## L2 — Documentation technique du SIEM
- [ ] Schéma réseau (vmnet host-only, isolé)
- [ ] Architecture Wazuh (manager, indexer, dashboard, agents)
- [ ] Installation et configuration (groupes d'agents, agent.conf, archivage)
- [ ] Matrice des sources de logs

## L3 — Export règles de détection + tableau de bord
- [ ] `siem/rules/secucorp_rules.xml` (≥ 8 règles, MITRE ATT&CK)
- [ ] `siem/rules/secucorp_ioc_rules.xml` (règles IoC)
- [ ] `siem/dashboards/secucorp_dashboard.json` (tableau de bord SOC)
- [ ] `siem/lists/secucorp-ioc-ip`, `siem/lists/secucorp-ioc-hash` (listes CDB)

## L4 — Timeline de l'attaque
- [ ] `04-Livrables/modeles/timeline.csv` (horodatage UTC, source, description, preuve, phase ATT&CK)
- [ ] Version `.xlsx` à générer depuis le CSV (filtres, figeage, couleur par phase)

## L5 — Tableau des IoC
- [ ] `04-Livrables/modeles/ioc.csv` (Type, Valeur, Source preuve, Contexte)
- [ ] `04-Livrables/modeles/ioc_stix.json` (STIX 2.1 Bundle)
- [ ] `04-Livrables/modeles/ioc_to_stix.py` (script de conversion)
- [ ] Intégration/test dans Wazuh (listes CDB + règles 1002xx)

## L6 — Fiches de chaîne de traçabilité + empreintes
- [ ] Une fiche par preuve (`forensique/custody/EV-nnn.md`) + export PDF
- [ ] SHA-256 avant/après pour chaque preuve
- [ ] Registre des preuves rempli (`forensique/custody/README.md`)

## L7 — Présentation orale (20 min)
- [ ] `04-Livrables/Plan-soutenance.md` (16 diapositives minutées)
- [ ] Support PPTX ou PDF à générer
- [ ] Deux répétitions chronométrées

## Dépôt GitHub
- [ ] `git init` + premier commit
- [ ] Commits clairs (`feat`, `fix`, `docs`, `evidence`, `chore`)
- [ ] Dépôt public créé (`gh repo create --public --source=. --push`)
- [ ] Aucun secret / mot de passe / clé privée commité (vérifier `.gitignore`)
- [ ] Aucun gros fichier binaire de preuve commité
