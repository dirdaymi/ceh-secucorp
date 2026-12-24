---
titre: Plan de soutenance (L7)
tags: [siem, livrable-L7, soutenance]
---

# Soutenance orale — 20 minutes (L7)

**Format :** PDF ou PPTX. Environ 16 diapositives. Les deux membres parlent, chacun sur ce qu'il a fait.  
**Heures en UTC.** Une preuve visible sur chaque diapositive technique.

---

| Min. | Diapo | Contenu | Qui |
|------|-------|---------|-----|
| 0:00 | 1 | Titre, équipe, SecuCorp, incident INC-2026-001 | S |
| 0:30 | 2 | Mission et symptômes ; ce que vous allez voir | S |
| 1:30 | 3 | Architecture du labo (schéma vmnet), isolation, répartition | L |
| 3:00 | 4 | Wazuh : sources collectées (matrice A2) | L |
| 4:00 | 5 | 12 détections et couverture MITRE ATT&CK | L |
| 5:00 | 6 | Tableau de bord SOC (capture pendant l'attaque) | L |
| 6:00 | 7 | Dispositif à l'aveugle : scénario scellé par SHA-256 | S |
| 7:00 | 8 | Détection et triage : premières alertes, VP/FP, MTTD | L |
| 8:30 | 9 | Investigation SIEM : graphe de pivots, accès initial | L |
| 10:00 | 10 | Acquisition et chaîne de traçabilité (hash avant/après) | S |
| 11:30 | 11 | Mémoire : le constat le plus fort (capture Volatility 3) | L |
| 12:30 | 12 | Disque : persistance et webshell (captures) | L |
| 13:30 | 13 | Chronologie (Gantt) et cartographie ATT&CK | S |
| 15:00 | 14 | Joué / détecté : ce que le SIEM a raté et pourquoi | S |
| 16:30 | 15 | Impact, confinement, recommandations court/moyen/long terme | S |
| 18:00 | 16 | Leçons apprises + questions | L + S |
| 18:30 | — | **Marge** (questions ou démo 1 min : règle IoC déclenchée) | |

---

## Règles de présentation

- Une idée par diapositive, une preuve visible sur chaque diapositive technique.
- Heures en UTC.
- Deux répétitions chronométrées.
- 3 diapositives de réserve : détail d'une règle XML, commande Volatility, fiche de traçabilité.

## Diapositives de réserve (à préparer)

| Réserve | Contenu | Source |
|---------|---------|--------|
| R1 | Détail d'une règle Wazuh XML (MITRE) | `siem/rules/secucorp_rules.xml` |
| R2 | Commande Volatility 3 + sortie | `forensics/volatility3_run.py` |
| R3 | Fiche de chaîne de traçabilité EV-nnn | `forensics/templates/Chain-of-Custody.md` |
