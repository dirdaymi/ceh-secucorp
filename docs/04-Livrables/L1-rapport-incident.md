---
titre: Rapport d'incident INC-2026-001 (L1)
tags: [siem, forensique, livrable-L1, rapport]
---

# Rapport d'incident — INC-2026-001 — SecuCorp

**Module :** Gestion des incidents et analyse forensique — Semestre 9, 3A CI-INFO-S  
**Université :** Mundiapolis  
**Année universitaire :** 2026-2027  
**Société fictive :** SecuCorp  
**Auteurs :** Abdel-hamid Mahamat LOUKI & Soufiane Majd  
**Date :** [A_COMPLETER_APRES_CAPTURE] (UTC)  
**Classification :** Confidentiel — exercice pédagogique  
**SIEM déployé :** Wazuh 4.x  
**Identifiant incident :** INC-2026-001  
**Statut :** Rapport final (livrable L1)

---

## Historique des versions

| Version | Date (UTC) | Auteur | Modification |
|---------|------------|--------|--------------|
| 0.1 | [A_COMPLETER_APRES_CAPTURE] | LOUKI | Structure du rapport (14 sections) |
| 1.0 | [A_COMPLETER_APRES_CAPTURE] | LOUKI + Majd | Rapport final complet |

---

## Sommaire

1. Résumé exécutif (1 page)
2. Contexte et périmètre
3. Architecture du SIEM déployé
4. Méthodologie d'investigation
5. Détection de l'incident
6. Analyse détaillée
7. Chronologie de l'attaque
8. Cartographie MITRE ATT&CK
9. Indicateurs de compromission (IoC)
10. Impact
11. Confinement, éradication et récupération
12. Recommandations (court / moyen / long terme)
13. Leçons apprises
14. Annexes

> [!tip] Citation des preuves  
> Chaque affirmation est appuyée par une preuve citée entre crochets : `[EV-005, alerte Wazuh 100103 ; fig. 14]`.  
> Tous les horodatages sont en **UTC** avec fuseau d'origine précisé.  
> Marqueurs `[A_COMPLETER_APRES_CAPTURE]` = à remplacer par les vraies captures/sorties de VM.

---

## 1. Résumé exécutif (1 page)

*Destinataire : direction de SecuCorp (non-technicien). Aucun sigle non expliqué, aucune commande.*

### Ce qui s'est passé
[A_COMPLETER_APRES_CAPTURE] — Quand, comment l'attaquant est entré, ce qu'il a fait.

### Ce qui a été touché
[A_COMPLETER_APRES_CAPTURE] — Systèmes, comptes, données (fictives).

### Gravité
[A_COMPLETER_APRES_CAPTURE] — Niveau et justification.

### Ce qui a été fait
Détection par SIEM Wazuh, triage (VP/FP), investigation pivot multi-sources, acquisition de preuves sur copies avec SHA-256.

### Ce qu'il faut faire (3 décisions prioritaires)
1. [A_COMPLETER_APRES_CAPTURE]
2. [A_COMPLETER_APRES_CAPTURE]
3. [A_COMPLETER_APRES_CAPTURE]

---

## 2. Contexte et périmètre

SecuCorp est une PME fictive disposant d'un annuaire Active Directory (`secucorp.local`), d'un serveur de fichiers et d'une application web interne. Aucun outil de supervision centralisée n'était en place.

**Symptômes signalés :** [A_COMPLETER_APRES_CAPTURE]

**Périmètre :**
- Réseau vmnet host-only isolé `10.10.10.0/24` (pas de sortie Internet, pas de WireGuard, pas de DDNS, pas de `gw-secucorp`)
- Machines : `siem-secucorp`, `srv-web-secucorp`, `srv-ad-secucorp`, `pc-user-secucorp`, `attacker-secucorp`, `forensic-secucorp`
- RAM hôte 16 Go : démarrage par vagues (max ~13 Go simultanés)
- Fuseau : toutes les VM en UTC ; captures PC hôte en `Africa/Casablanca`

**Règles d'engagement :** investigation à l'aveugle, scénario scellé par SHA-256, travail sur copies uniquement.

> [!example] 📸 CAPTURE [A_COMPLETER_APRES_CAPTURE] — Labo isolé  
> Échec `curl https://example.com` depuis une VM + règle de pare-feu, heure visible.

---

## 3. Architecture du SIEM déployé

Wazuh 4.x tout-en-un sur `siem-secucorp` (10.10.10.10). Agents sur `srv-ad`, `pc-user`, `srv-web`.

| Groupe d'agents | Machines | Sources collectées |
|-----------------|----------|--------------------|
| `windows` | `srv-ad`, `pc-user` | Security, System, PowerShell, Sysmon |
| `dc` | `srv-ad` | Active Directory (Directory Service) |
| `linux-web` | `srv-web` | auth.log, syslog, auditd, Apache, FIM `/var/www/html` |

**12 règles de détection** (siem/rules/secucorp_rules.xml) reliées à MITRE ATT&CK.  
**Tableau de bord SOC** : 6 visualisations (siem/dashboards/secucorp_dashboard.json).

> [!example] 📸 CAPTURE [A_COMPLETER_APRES_CAPTURE] — Services Wazuh actifs  
> `systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat` → 4× `active`.

---

## 4. Méthodologie d'investigation

Cycle NIST SP 800-61. Ordre de volatilité : mémoire avant disque. Travail sur copies uniquement.

**Outils :**
| Outil | Version | Usage |
|-------|---------|-------|
| Wazuh | 4.x | SIEM, détection, tableau de bord |
| Volatility 3 | 2.x | Analyse mémoire |
| The Sleuth Kit | 4.x | Analyse disque (MFT) |
| Plaso | dernière | Timeline disque |
| YARA | dernière | Détection malveillants |

**Conventions :** UTC (ISO 8601), preuves `EV-nnn`, requêtes `Q-nn`, mémoire `M-nn`, disque `D-nn`.

---

## 5. Détection de l'incident

[A_COMPLETER_APRES_CAPTURE] — Première alerte, heure UTC, règle Wazuh, niveau.

| Heure (UTC) | Règle Wazuh | Machine | Description | Niveau |
|-------------|-------------|---------|-------------|--------|
| [A_COMPLETER_APRES_CAPTURE] | | | | |

**Triage :** [A_COMPLETER_APRES_CAPTURE] — VP / FP / TEST, priorisation.  
**MTTD :** [A_COMPLETER_APRES_CAPTURE] — Délai de détection.

> [!example] 📸 CAPTURE [A_COMPLETER_APRES_CAPTURE] — Alertes Wazuh pendant l'attaque

---

## 6. Analyse détaillée

Organisée par phase d'attaque.

### 6.1 Investigation depuis le SIEM (pivots)
[A_COMPLETER_APRES_CAPTURE] — IP → compte → machine → processus. Requêtes Q-nn.

### 6.2 Analyse mémoire de `pc-user` (Volatility 3)
[A_COMPLETER_APRES_CAPTURE] — pslist, pstree, netscan, DLL, malfind, credentials.

> [!example] 📸 CAPTURE [A_COMPLETER_APRES_CAPTURE] — Volatility 3 sortie

### 6.3 Analyse du disque de `pc-user` (Windows)
[A_COMPLETER_APRES_CAPTURE] — Prefetch, Amcache, ShimCache, Registre, UserAssist, logs, MFT, tâches planifiées.

### 6.4 Analyse du disque de `srv-web` (Linux)
[A_COMPLETER_APRES_CAPTURE] — historique, crontab, clés SSH, fichiers modifiés, auth logs, répertoires web.

### 6.5 Fichiers malveillants
| Fichier | Machine | SHA-256 | Type | Détection |
|---------|---------|---------|------|-----------|
| [A_COMPLETER_APRES_CAPTURE] | | | | |

### 6.6 Vérification après révélation
[A_COMPLETER_APRES_CAPTURE] — joué / détecté / retrouvé.

---

## 7. Chronologie de l'attaque

[Tiré de forensics/templates/Timeline-UTC.csv — phases ATT&CK identifiées]

| Heure (UTC) | Phase ATT&CK | Événement | Machine | Preuve |
|-------------|--------------|-----------|---------|--------|
| [A_COMPLETER_APRES_CAPTURE] | | | | |

---

## 8. Cartographie MITRE ATT&CK

| Tactique | Technique (ID) | Observée où | Preuve | Détectée par SIEM ? |
|----------|----------------|-------------|--------|---------------------|
| [A_COMPLETER_APRES_CAPTURE] | | | | |

**Figure :** calque ATT&CK Navigator ([A_COMPLETER_APRES_CAPTURE]).

---

## 9. Indicateurs de compromission (IoC)

[Tiré de forensics/templates/IoC.csv et siem/lists/]

| Type | Valeur | Source preuve | Contexte |
|------|--------|---------------|----------|
| [A_COMPLETER_APRES_CAPTURE] | | | |

**Réinjection Wazuh :** listes CDB + règles 1002xx ([A_COMPLETER_APRES_CAPTURE]).

---

## 10. Impact

| Critère | Évaluation | Justification |
|---------|------------|---------------|
| Comptes | [A_COMPLETER_APRES_CAPTURE] | |
| Systèmes | [A_COMPLETER_APRES_CAPTURE] | |
| Données | [A_COMPLETER_APRES_CAPTURE] | |
| Disponibilité | [A_COMPLETER_APRES_CAPTURE] | |

---

## 11. Confinement, éradication et récupération

**Confinement (avant acquisition) :** [A_COMPLETER_APRES_CAPTURE] — sans altérer les preuves.

**Après acquisition :**
1. Éradication : [A_COMPLETER_APRES_CAPTURE]
2. Récupération : [A_COMPLETER_APRES_CAPTURE]

---

## 12. Recommandations

| Horizon | Mesure | Faiblesse corrigée | Effort | Priorité |
|---------|--------|-------------------|--------|----------|
| Court terme (< 1 mois) | [A_COMPLETER_APRES_CAPTURE] | | | |
| Moyen terme (1-6 mois) | [A_COMPLETER_APRES_CAPTURE] | | | |
| Long terme (> 6 mois) | [A_COMPLETER_APRES_CAPTURE] | | | |

---

## 13. Leçons apprises

[A_COMPLETER_APRES_CAPTURE]

---

## 14. Annexes (hors pagination)

A. Requêtes SIEM (investigation/requetes.md)  
B. Commandes forensiques et sorties clés  
C. Extraits de logs  
D. Registre des preuves et **hashes avant/après**  
E. Tableau joué / détecté  
F. Règles Wazuh (siem/rules/secucorp_rules.xml)  
G. Calque ATT&CK Navigator  
H. Bibliographie
