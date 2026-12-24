titre: Journal de bord
tags: [annexe, journal-de-bord]
---

# Journal de bord — Projet SIEM Forensique SecuCorp

Une ligne par séance. Format : `AAAA-MM-JJTHH:MMZ | Auteur | Action | Preuve / Capture`.

| Date-heure (UTC) | Auteur | Action | Preuve / Capture |
|------------------|--------|--------|------------------|
| 2026-12-24T09:00:00Z | LOUKI | Restructuration du dépôt : suppression des références WireGuard/DDNS/gw-secucorp, adoption vmnet host-only, RAM calibrée 16 Go | ce dépôt (commit initial) |
| 2026-12-24T10:00:00Z | LOUKI | Écriture `01-Architecture/Valeurs-de-reference.md` (source unique) | `01-Architecture/Valeurs-de-reference.md` |
| 2026-12-24T10:30:00Z | LOUKI | Écriture `01-Architecture/Dossier-architecture.md` (L2) | `01-Architecture/Dossier-architecture.md` |
| 2026-12-24T11:00:00Z | LOUKI | Écriture des règles Wazuh `siem/rules/secucorp_rules.xml` (12 règles, MITRE) | `siem/rules/secucorp_rules.xml` |
| 2026-12-24T11:30:00Z | LOUKI | Écriture dashboard JSON `siem/dashboards/secucorp_dashboard.json` (L3) | `siem/dashboards/secucorp_dashboard.json` |
| 2026-12-24T12:00:00Z | LOUKI | Écriture timeline.csv (L4), ioc.csv (L5), ioc_stix.json (L5), ioc_to_stix.py | `04-Livrables/modeles/` |
| 2026-12-24T13:00:00Z | LOUKI | Écriture du rapport d'incident L1 `Rapport-incident.md` (14 sections) | `04-Livrables/Rapport-incident.md` |
| 2026-12-24T14:00:00Z | LOUKI | Écriture des requêtes SIEM `investigation/requetes.md` (B) et index traçabilité L6 | `investigation/`, `forensique/custody/` |
| 2026-12-24T15:00:00Z | LOUKI | Mise à jour des annexes (écarts, checklist) | `05-Annexes/` |
| 2026-12-24T16:00:00Z | LOUKI | `git init`, premiers commits, création dépôt GitHub public, push | dépôt GitHub |
