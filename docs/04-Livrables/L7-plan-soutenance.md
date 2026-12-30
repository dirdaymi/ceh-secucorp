---
titre: Plan de soutenance (L7)
tags: [siem, livrable-L7, soutenance]
---

# Soutenance orale — 20 minutes (L7)

> [!note] Plan final au 2026-12-30
> La simulation contrôlée (P3), l'acquisition (P4), les captures du dashboard et les analyses forensiques sur copies ont été exécutées. Chaque diapositive technique s'appuie sur une preuve réelle versionnée dans `captures/` : dashboard Wazuh (`SOC-004..006`), journal d'attaque (`ATT-001..008`, `SOC-002`, `SOC-003`), consoles VMware (`VM-001..006`), analyses forensiques (`FOR-001..006`). Les limites sont exposées honnêtement (pas d'agent sur Metasploitable2, aucune VM Windows, limites d'outils).

**Format :** PDF ou PPTX. Environ 16 diapositives. Les deux membres parlent, chacun sur ce qu'il a fait.  
**Heures en UTC.** Une preuve visible sur chaque diapositive technique.

---

| Min. | Diapo | Contenu | Preuve à afficher | Qui |
|------|-------|---------|-------------------|-----|
| 0:00 | 1 | Titre, équipe, SecuCorp, incident INC-2026-001 | — | S |
| 0:30 | 2 | Mission et résumé : 14 règles déclenchées, 4 artefacts en quarantaine, rapport final | `SOC-005`, `FOR-001` | S |
| 1:30 | 3 | Architecture du labo (VMnet10 host-only, 5 clones, rôles, snapshots) | `VM-006`, `Valeurs-de-reference.md` | L |
| 3:00 | 4 | Wazuh 4.11.2 : services, agents 005/006 actifs, sources collectées | `SOC-004`, `soc-001`, `soc-003` | L |
| 4:30 | 5 | 23+4 règles, décodeur, listes CDB ; validation `wazuh-logtest` | `soc-002`, extrait XML | L |
| 6:00 | 6 | Tableau de bord SOC : Endpoints, Threat Hunting, MITRE ATT&CK | `SOC-004`, `SOC-005-01..05`, `SOC-006` | L |
| 7:00 | 7 | Déroulement de l'exercice contrôlé et journal UTC | `ATT-005`, `ATT-008`, `Timeline-UTC.csv` | S |
| 8:30 | 8 | Détection et triage : 100120×18 → 100101×2 → 100103 niveau 13 | `ATT-002c`, `ATT-004`, `SOC-005-01/02` | L |
| 9:30 | 9 | Persistance et webshell : 100131/139/134/136, 100111/202/203 | `ATT-005`, `SOC-005-03` | L |
| 10:30 | 10 | Active Response YARA et ClamAV : quarantaine, `eicar_test_file` | `ATT-008`, `FOR-001`, `FOR-006`, `SOC-005-04` | L |
| 11:30 | 11 | Acquisition et chaîne de traçabilité : SHA-256 source=copie, EV-001..025 | `L6-fiches-tracabilite.md`, manifestes (hors Git) | S |
| 12:30 | 12 | Mémoire : Volatility 3 Server (162 processus, wazuh-agentd établi) et Kali | `FOR-002`, `FOR-003` | L |
| 13:30 | 13 | Disque : timeline Plaso 257 178 événements, webroot et comptes (FOR-005) | `FOR-004`, `FOR-005` | L |
| 15:00 | 14 | Cartographie ATT&CK : 10 techniques détectées, T1046 non détectée | calque Navigator, `SOC-006` | S |
| 16:00 | 15 | Limites, impact, confinement et recommandations | section Limites du rapport L1 | S |
| 17:30 | 16 | Leçons apprises, conclusion, questions | rapport L1, `captures/INDEX.md` | L + S |
| 19:00 | — | **Marge** (questions ou démo 1 min : filtre `rule.id` dans Threat Hunting) | dashboard | |

---

## Règles de présentation

- Une idée par diapositive, une preuve visible sur chaque diapositive technique.
- Heures en UTC.
- Deux répétitions chronométrées.
- Ne jamais présenter une règle Windows comme validée ; ne pas masquer les limites (VM-005 SDDM, FOR-003 lsmod, FOR-004 dates 1999, FOR-005 XFS/TSK, T1046 non détectée).

## Diapositives de réserve

| Réserve | Contenu | Source |
|---------|---------|--------|
| R1 | Détail d'une règle Wazuh XML (100101 corrélation + MITRE) | `siem/rules/secucorp_rules.xml` |
| R2 | Commande Volatility 3 + ISF BTF et sortie `sockstat` | `captures/FORENSIC/FOR-002` |
| R3 | Fiche de chaîne de traçabilité ACQ-001/ACQ-002 et empreintes | `docs/04-Livrables/L6-fiches-tracabilite.md` |
| R4 | Calque ATT&CK Navigator (T1046 non détectée) | `05-Annexes/attck-navigator-layer-INC-2026-001.json` |
