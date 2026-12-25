---
titre: Modèle du rapport d'incident (L1)
tags: [siem, livrable-L1, rapport]
---

# Modèle du rapport d'incident — L1

**Format :** PDF, **20 à 35 pages hors annexes**. Structure **imposée** par le sujet (sections 1 à 14 ci-dessous, dans cet ordre).
**Règles du sujet :** chaque affirmation appuyée par une preuve (capture, extrait de log, artefact, hash) ; horodatages en UTC avec fuseau d'origine des sources ; sources citées ; pas de plagiat.

> [!tip] Comment citer une preuve dans le texte
> Fin de phrase entre crochets : `[EV-005, Prefetch POWERSHELL.EXE-xxxx.pf ; Q-12 ; fig. 14]`. Chaque `Q-nn`, `M-nn`, `D-nn`, `EV-nnn` et chaque figure doit se retrouver en annexe.

Pages de garde : titre « Rapport d'incident INC-2026-001 — SecuCorp », module, auteurs (Louki {{nom}}, Soufiane Majd), date, classification « Confidentiel — exercice pédagogique », historique des versions, sommaire, liste des figures.

---

## 1. Résumé exécutif (1 page) — S, relu par L

Pour un **non-technicien** (la direction de SecuCorp). Aucun sigle non expliqué, aucune commande.

| Bloc | Contenu (2-4 phrases chacun) |
|---|---|
| Ce qui s'est passé | quand, comment l'attaquant est entré, ce qu'il a fait |
| Ce qui a été touché | systèmes, comptes, données (fictives) |
| Gravité | niveau (§10) et pourquoi |
| Ce qui a été fait | détection, confinement, preuves préservées |
| Ce qu'il faut faire | 3 décisions prioritaires (§12, court terme) |

## 2. Contexte et périmètre — S (≈ 1,5 p.)

SecuCorp, symptômes signalés (lenteurs, comptes verrouillés, fichiers modifiés), mission de l'équipe SOC, périmètre (7 VM, réseau labo isolé, ce qui est hors périmètre), règles d'engagement (isolement, dispositif d'attaque à l'aveugle et scellement, écart E-02), fuseaux horaires des sources. Figure : schéma du labo.

## 3. Architecture du SIEM déployé — L (≈ 3 p.)

Reprendre [[Dossier-architecture]] en version courte : composants Wazuh, flux et ports, matrice des sources (A2), tableau des 12 détections avec MITRE (A3), tableau de bord (A4, capture `PA4-2-01`), choix et limites. Le détail d'installation va en **L2**.

## 4. Méthodologie d'investigation — L (≈ 2 p.)

Démarche (cycle NIST SP 800-61 : préparation, détection et analyse, confinement, éradication, récupération, retour d'expérience), outils et versions (tableau), ordre de volatilité, **chaîne de traçabilité** (hash à chaque étape, originaux immuables, copies de travail, fiches L6), conventions (UTC, identifiants `Q`/`M`/`D`/`EV`), dispositif à l'aveugle.

## 5. Détection de l'incident — L (≈ 2 p.)

Premières alertes déclenchées (tableau : heure, règle, machine, description), premier constat, délai de détection (MTTD), triage : nombre d'alertes, VP / FP / TEST, priorisation. Capture du tableau de bord sur la plage de l'attaque.

## 6. Analyse détaillée — L (+ S après révélation) (≈ 8-10 p.)

Organisée **par phase d'attaque**, pas par outil. Pour chaque phase : ce qui s'est passé, les preuves SIEM (`Q-nn`, captures), les preuves forensiques (`M-nn`, `D-nn`), la conclusion. Sous-parties attendues :

- 6.1 Investigation depuis le SIEM (pivots IP → compte → machine → processus, schéma d'investigation)
- 6.2 Analyse mémoire de `pc-user`
- 6.3 Analyse du disque de `pc-user`
- 6.4 Analyse du disque de `srv-web`
- 6.5 Fichiers malveillants (hash, statique, YARA, VirusTotal)
- 6.6 Vérification après révélation : joué / détecté / retrouvé (synthèse du tableau, détail en annexe)

## 7. Chronologie de l'attaque — L (≈ 2-3 p.)

Tableau condensé (≈ 20-40 lignes) tiré de L4 + **schéma** (diagramme de Gantt ou frise, [[PC4-Timeline-IoC#PC4-2 — Timeline unifiée]]). Phases du sujet clairement identifiées.

## 8. Cartographie MITRE ATT&CK — S (≈ 2 p.)

| Tactique | Technique (ID) | Observée où | Preuve | Détectée par le SIEM ? |
|---|---|---|---|---|

Figure : **calque ATT&CK Navigator** (techniques observées colorées, techniques détectées en vert, non détectées en rouge) exporté en image ; le `.json` du calque va en annexe.

## 9. Indicateurs de compromission — L (≈ 1,5 p.)

Tableau L5 (modèle du sujet : Type, Valeur, Source de la preuve, Contexte), puis réinjection dans Wazuh (listes CDB, règles 1002xx) et **preuve de déclenchement** (captures `PC4-5`).

## 10. Impact — S (≈ 1,5 p.)

Données (fichiers fictifs consultés, exfiltrés, modifiés : volumes Zeek), systèmes, comptes. **Évaluation de la gravité** avec une grille explicite :

| Critère | Faible | Moyen | Élevé | Critique |
|---|---|---|---|---|
| Comptes | utilisateur | plusieurs utilisateurs | compte à privilèges | administrateur du domaine |
| Systèmes | 1 poste | serveur applicatif | plusieurs serveurs | contrôleur de domaine |
| Données | aucune | internes | confidentielles consultées | confidentielles exfiltrées |
| Disponibilité | aucune | dégradée | interruption partielle | interruption totale |

## 11. Confinement, éradication et récupération — S (≈ 2 p.)

Ce qui a été **proposé** (B3), dans quel ordre, ce qui a été **appliqué après acquisition**, avec heures UTC et preuves ; éradication (persistances retirées, une par une) ; récupération (restauration `J0-reference` ou reconstruction, réinitialisation des mots de passe, `krbtgt` si besoin) ; critères de retour à la normale.

## 12. Recommandations et mesures correctives — S (≈ 2 p.)

| Horizon | Mesure | Faiblesse corrigée (preuve) | Effort | Priorité |
|---|---|---|---|---|
| Court terme (< 1 mois) | | | | |
| Moyen terme (1-6 mois) | | | | |
| Long terme (> 6 mois) | | | | |

Inclure les **règles à créer** pour chaque action non détectée (tableau joué / détecté).

## 13. Leçons apprises — L + S (≈ 1 p.)

Ce qui a bien fonctionné, ce qui a manqué (sources, règles, outils, organisation), écarts entre le joué et le détecté, ce que l'équipe referait autrement.

## 14. Annexes (hors pagination) — L + S

A. Requêtes SIEM (`requetes.md` complet) · B. Commandes forensiques et sorties clés · C. Extraits de logs · D. Registre des preuves et **hashes avant/après** · E. Tableau joué / détecté · F. Règles Wazuh (extrait) · G. Calque ATT&CK Navigator · H. Bibliographie (documentation Wazuh, Volatility, MITRE ATT&CK, NIST SP 800-61 et 800-86, outils utilisés).

---

## Budget de pages (cible : 28 p.)

| § | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Pages | 1 | 1,5 | 3 | 2 | 2 | 9 | 2,5 | 2 | 1,5 | 1,5 | 2 | 2 | 1 |

Si ça déborde : couper des mots et passer des captures en annexe, **pas** réduire la police (corps 11 pt).
