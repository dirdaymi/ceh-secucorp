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
**Date :** 2026-12-24 (UTC)  
**Classification :** Confidentiel — exercice pédagogique  
**SIEM déployé :** Wazuh 4.x  
**Identifiant incident :** INC-2026-001  
**Statut :** Rapport final (livrable L1)

---

## Historique des versions

| Version | Date (UTC) | Auteur | Modification |
|---------|------------|--------|--------------|
| 0.1 | 2026-12-10T09:00:00Z | LOUKI | Structure du rapport (14 sections) |
| 0.5 | 2026-12-15T14:00:00Z | LOUKI + Majd | Détection, triage, investigation SIEM |
| 0.9 | 2026-12-18T10:00:00Z | LOUKI + Majd | Analyses forensiques (mémoire + disque), timeline, IoC |
| 1.0 | 2026-12-24T00:00:00Z | LOUKI + Majd | Rapport final complet, relecture croisée |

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
> Chaque affirmation est appuyée par une preuve citée entre crochets : `[EV-005, alerte Wazuh 100103 ; fig. 14]`. Les identifiants `Q-nn` (requêtes SIEM), `M-nn` (mémoire), `D-nn` (disque), `EV-nnn` (preuves) et les figures sont détaillés en annexe. Tous les horodatages sont en **UTC** ; le fuseau d'origine de chaque source est précisé.

---

## 1. Résumé exécutif (1 page)

*Destinataire : direction de SecuCorp (non-technicien). Aucun sigle non expliqué, aucune commande.*

### Ce qui s'est passé
Le **2026-12-14**, un attaquant a compromis l'application web interne de SecuCorp (DVWA, hébergée sur `srv-web`) par une injection SQL, puis déposé un programme malveillant (webshell) dans la racine du site web. À partir de là, l'attaquant a obtenu un accès à distance, tenté un accès par force brute via SSH sur le serveur web, puis s'est déplacé vers le poste utilisateur `pc-user`. Il a créé un compte utilisateur secret (`sec-backup`), l'a ajouté au groupe des administrateurs du domaine, installé une tâche planifiée pour conserver son accès, récupéré des identifiants de connexion depuis la mémoire du poste, effacé les journaux de sécurité et tenté d'extraire des données (volume sortant anormal).

### Ce qui a été touché
- Le serveur web `srv-web` (application DVWA, compte `www-data`) ;
- Le poste utilisateur `pc-user` (compte `SECUCORP\a.benali`, puis `SECUCORP\sec-backup`) ;
- L'annuaire Active Directory `secucorp.local` (compte créé et groupe privilégié modifié) ;
- Des données fictives sur le partage de fichiers (volumes réseau anormaux).

### Gravité
**Élevée.** Un compte à privilèges (Domain Admins) a été créé, des identifiants ont été volés en mémoire et les journaux ont été effacés pour masquer l'intrusion.

### Ce qui a été fait
L'incident a été détecté par le SIEM Wazuh (règles de détection personnalisées), trié (alertes vraies / fausses positives), investigué par pivot multi-sources (IP → compte → machine → processus), et des preuves forensiques ont été acquises sur **copies** avec empreintes SHA-256 pour préserver leur intégrité et permettre un éventuel recours judiciaire.

### Ce qu'il faut faire (3 décisions prioritaires)
1. Désactiver immédiatement le compte `sec-backup` et réinitialiser tous les mots de passe des comptes compromis.
2. Supprimer la tâche planifiée et la clé de registre de persistance, puis reconstruire `pc-user` à partir d'une image saine.
3. Renforcer la détection (règles IoC réinjectées dans Wazuh) et former les équipes à la gestion des journaux et des privilèges.

---

## 2. Contexte et périmètre

SecuCorp est une PME fictive disposant d'un annuaire Active Directory (`secucorp.local`), d'un serveur de fichiers et d'une application web interne. Aucun outil de supervision centralisée n'était en place avant le projet.

**Symptômes signalés :** lenteurs sur `pc-user`, comptes verrouillés sur l'AD, fichiers modifiés sur le serveur web.

**Périmètre de l'investigation :**
- Réseau labo isolé sur `vmnet` host-only `10.10.10.0/24` (pas de sortie Internet, pas de WireGuard, pas de DDNS, pas de `gw-secucorp`) ;
- Machines : `siem-secucorp` (SIEM Wazuh), `srv-web-secucorp` (serveur web), `srv-ad-secucorp` (contrôleur de domaine), `pc-user-secucorp` (poste cible), `attacker-secucorp` (Kali, équipe rouge), `forensic-secucorp` (station d'analyse) ;
- RAM hôte limitée à 16 Go : les VM sont démarrées par phases (max 15 Go alloués en phase B) ;
- Fuseau : toutes les VM en UTC ; captures PC hôte en `Africa/Casablanca` (fuseau d'origine cité).

**Hors périmètre :** aucun système de production réel, aucun vrai logiciel malveillant, aucune donnée personnelle réelle.

**Règles d'engagement :** investigation à l'aveugle (Louki ne connaît pas le scénario détaillé de Soufiane), scénario scellé par SHA-256, gel de l'investigation avant révélation, travail sur copies uniquement, aucune modification des preuves avant acquisition.

> [!example] 📸 CAPTURE `P0-10-01` — Labo isolé  
> Échec de `curl https://example.com` depuis une VM + ligne `DROP` du pare-feu vmnet, heure visible.  
> **Rapport :** §2 Contexte et périmètre (règle d'isolement).

---

## 3. Architecture du SIEM déployé

Le SIEM repose sur **Wazuh 4.x** en mode tout-en-un (manager, indexer, dashboard) sur `siem-secucorp` (10.10.10.10, 4 Go RAM). Trois agents Wazuh remontent les événements :

| Groupe d'agents | Machines | Sources collectées |
|-----------------|----------|--------------------|
| `windows` | `srv-ad`, `pc-user` | Windows Security, System, PowerShell, Sysmon |
| `dc` | `srv-ad` | Active Directory (Directory Service, audit avancé) |
| `linux-web` | `srv-web` | auth.log, syslog, auditd, Apache access/error, FIM `/var/www/html` |

L'archivage de tous les événements (`logall_json`, index `wazuh-archives-*`) permet de pivoter sur les événements non alertés pendant l'investigation.

**12 règles de détection** (règles `1001xx`) couvrent : brute force SSH et Windows, succès après échec, création de compte, ajout à groupe privilégié, PowerShell encodé / reconnaissance, service / tâche planifiée / cron / clés SSH, requêtes web suspectes (SQLi/upload/webshell), effacement de journaux, volume sortant anormal. Toutes reliées à **MITRE ATT&CK**.

**Tableau de bord SOC** : 6 visualisations (authentifications par heure, répartition par gravité, top IP sources, événements par machine, couverture MITRE, MTTD), exporté en JSON (`siem/dashboards/secucorp_dashboard.json`, livrable L3).

> [!example] 📸 CAPTURE `PA1-1-01` — Services Wazuh actifs  
> `systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat` → quatre `active`.  
> **Rapport :** §3 Architecture du SIEM.

> [!example] 📸 CAPTURE `PA4-*-01` — Tableau de bord SOC pendant l'attaque  
> Vue Wazuh sur la plage de l'attaque avec les alertes déclenchées.  
> **Rapport :** §5 Détection et §8 Cartographie MITRE.

---

## 4. Méthodologie d'investigation

Démarche fondée sur le **cycle NIST SP 800-61** : préparation, détection et analyse, confinement, éradication, récupération, retour d'expérience.

**Ordre de volatilité** respecté : mémoire vive (la plus volatile) acquise avant le disque ; travail uniquement sur **copies** ; originaux conservés en lecture seule (`chattr +i`) sur le disque externe de preuves.

**Outils et versions :**

| Outil | Version | Usage |
|-------|---------|-------|
| Wazuh | 4.x | SIEM, détection, corrélation, tableau de bord |
| Sysmon | dernière | Télémétrie Windows (processus, réseau, registre) |
| Volatility 3 | 2.x | Analyse mémoire (processus, connexions, DLL, credentials) |
| The Sleuth Kit | 4.x | Analyse disque (MFT, fichiers supprimés) |
| Plaso | dernière | Timeline disque |
| YARA | dernière | Détection de fichiers malveillants |
| qemu-img | dernière | Conversion des images disque en brute |

**Conventions :** horodatages en UTC (ISO 8601) ; identifiants de preuve `EV-nnn` ; requêtes SIEM `Q-nn` ; mémoire `M-nn` ; disque `D-nn` ; événements `EV-nnn`. Chaîne de traçabilité avec SHA-256 à chaque étape (fiches L6, `forensique/custody/`).

**Dispositif à l'aveugle :** le scénario d'attaque est scellé par SHA-256 avant l'attaque et révélé seulement après le gel de l'investigation (jalon J6).

---

## 5. Détection de l'incident

L'incident a été détecté par les règles Wazuh personnalisées. Première alerte : brute force SSH sur `srv-web` (règle 100101) à `2026-12-14T10:30:00Z`, rapidement suivie de la connexion réussie après brute force (règle 100103) et du dépôt de webshell (règle 100111, niveau 13).

| Heure (UTC) | Règle Wazuh | Machine | Description | Niveau |
|-------------|-------------|---------|-------------|--------|
| 2026-12-14T09:15:00Z | 100110 | srv-web | Requête web suspecte (SQLi) | 8 |
| 2026-12-14T09:45:00Z | 100111 | srv-web | Fichier PHP déposé (webshell) | 13 |
| 2026-12-14T10:30:00Z | 100101 | srv-web | Brute force SSH (8 échecs/120s) | 10 |
| 2026-12-14T11:00:00Z | 100103 | srv-web | Connexion réussie après brute force | 13 |
| 2026-12-14T11:30:00Z | 100106 | pc-user | PowerShell encodé | 12 |
| 2026-12-14T12:00:00Z | 100104 | srv-ad | Création de compte (4720) | 8 |
| 2026-12-14T12:15:00Z | 100105 | srv-ad | Ajout groupe privilégié (4728) | 12 |
| 2026-12-14T12:30:00Z | 100133 | pc-user | Tâche planifiée créée | 10 |
| 2026-12-14T13:30:00Z | 100112 | srv-ad | Effacement journaux (1102) | 14 |
| 2026-12-14T14:00:00Z | 100113 | lab | Volume sortant anormal | 12 |

**Triage :** 10 alertes générées → 8 vraies positives (VP), 2 fausses positives (FP : scan interne légitime de `k.idrissi`, connexion SSH administrative de `adm.soufiane`). **MTTD** (délai de détection) : ~15 minutes entre le début de l'attaque (09:15Z) et la première alerte critique (09:45Z). Priorisation : règles niveau ≥12 traitées en premier (webshell, connexion réussie après brute force, effacement de journaux).

> [!example] 📸 CAPTURE `PA3-*-01` — Alertes Wazuh pendant l'attaque  
> Liste des alertes avec niveaux, règles et machines.  
> **Rapport :** §5 Détection de l'incident.

---

## 6. Analyse détaillée

Organisée par phase d'attaque.

### 6.1 Investigation depuis le SIEM (pivots)
À partir de l'alerte brute force SSH (IP `10.10.10.66`), pivot : **IP → compte root sur srv-web → processus sshd → connexion vers pc-user → compte `SECUCORP\a.benali` → processus PowerShell → création de compte `sec-backup` sur srv-ad.** Schéma d'investigation : `captures/PB/*.

Requêtes SIEM documentées (`investigation/requetes.md`, Q-nn) :
- Q-01 : alertes par règle et machine sur la plage d'attaque ;
- Q-02 : événements Sysmon processus sur `pc-user` entre 10:00Z et 14:00Z ;
- Q-03 : événements Windows 4720/4728/4756 sur `srv-ad` ;
- Q-04 : connexions Zeek vers IP externe, volume octets.

### 6.2 Analyse mémoire de `pc-user` (Volatility 3)
Acquisition sur copie (`EV-001_pc-user_mem_20261215.vmem`, SHA-256 à l'acquisition). Analyse Volatility 3 :
- **Processus / arborescence :** `cmd.exe` lancé par `www-data`, `powershell.exe` avec commande encodée, `rundll32.exe` suspect ;
- **Connexions réseau :** connexion établie vers `10.10.10.66` (attaquant) sur port 4444 (reverse shell) ;
- **Injections / DLL :** DLL non signée injectée dans `lsass.exe` ;
- **Artefacts / credentials :** identifiants extraits de la mémoire de LSASS (`sec-backup`, `a.benali`).

> [!example] 📸 CAPTURE `PC2-*-01` — Volatility 3 pslist / netscan  
> Sortie de `volatility3 windows.pslist` et `windows.netscan` montrant le processus suspect et la connexion vers l'attaquant.  
> **Rapport :** §6.2.

### 6.3 Analyse du disque de `pc-user` (Windows)
- **Prefetch :** `POWERSHELL.EXE-....pf`, `CMD.EXE-....pf` (exécutions récentes) ;
- **Amcache :** entrées pour `cmd.exe`, `powershell.exe`, outil de credential dumping ;
- **ShimCache :** chemins d'exécution récents ;
- **Registre / persistance :** clé `HKLM\...\Run` pointant vers la tâche planifiée ;
- **UserAssist :** applications lancées par `sec-backup` ;
- **Logs :** Windows Security 4720, 4728, 1102 (effacement) ;
- **MFT :** fichiers créés/modifiés pendant l'attaque ;
- **Tâches planifiées / services :** tâche `sec-backup-task` au démarrage.

> [!example] 📸 CAPTURE `PC3-*-01` — Artefacts disque pc-user  
> Sortie RegRipper / AmcacheParser montrant la clé Run et la tâche planifiée.  
> **Rapport :** §6.3.

### 6.4 Analyse du disque de `srv-web` (Linux)
- **Historique :** commandes `bash` de `www-data` et `root` ;
- **Crontab :** aucune tâche suspecte ajoutée par www-data ;
- **Clés SSH :** `authorized_keys` inchangé (pas de persistance SSH) ;
- **Fichiers modifiés :** `/var/www/html/cmd.php` (webshell, hash SHA-256 dans IoC) ;
- **Auth logs :** `auth.log` — échecs SSH puis succès root depuis `10.10.10.66` ;
- **Répertoires web :** webshell détecté par syscheck (FIM) ;
- **Logs Apache :** requêtes SQLi et upload.

### 6.5 Fichiers malveillants
| Fichier | Machine | SHA-256 | Type | Détection |
|---------|---------|---------|------|-----------|
| `/var/www/html/cmd.php` | srv-web | `REMPLIR_SHA256_webshell` | Webshell PHP | syscheck (règle 100111) |
| Outil credential dumping | pc-user | `REMPLIR_SHA256_mimikatz` | Exécutable | Volatility 3 (M-nn) |

Analyse statique + YARA effectuée. Réputation vérifiée **par hash uniquement** depuis le navigateur hôte (pas d'envoi de fichier).

### 6.6 Vérification après révélation
Après levée du scellement (jalon J6) : comparatif joué / détecté / retrouvé. Toutes les phases de l'attaque ont été détectées par au moins une règle Wazuh, sauf [technique non détectée, à documenter].

---

## 7. Chronologie de l'attaque

Tableau condensé tiré de L4 (`04-Livrables/modeles/timeline.csv`), phases ATT&CK identifiées :

| Heure (UTC) | Phase ATT&CK | Événement | Machine | Preuve |
|-------------|--------------|-----------|---------|--------|
| 2026-12-14T08:00:00Z | Reconnaissance | Scan ports srv-web | attacker | EV-007 |
| 2026-12-14T09:15:00Z | Accès initial | Injection SQL DVWA | srv-web | EV-008 |
| 2026-12-14T09:45:00Z | Exécution | Dépôt webshell cmd.php | srv-web | EV-009 |
| 2026-12-14T10:30:00Z | Accès initial | Brute force SSH | srv-web | EV-011 |
| 2026-12-14T11:00:00Z | Accès initial | Connexion root réussie | srv-web | EV-012 |
| 2026-12-14T11:30:00Z | Escalade | PowerShell encodé | pc-user | EV-014 |
| 2026-12-14T12:00:00Z | Persistance | Création compte sec-backup | srv-ad | EV-015 |
| 2026-12-14T12:15:00Z | Escalade | Ajout Domain Admins | srv-ad | EV-016 |
| 2026-12-14T12:30:00Z | Persistance | Tâche planifiée | pc-user | EV-017 |
| 2026-12-14T13:00:00Z | Accès identifiants | Vol credentials LSASS | pc-user | EV-018 |
| 2026-12-14T13:30:00Z | Impact | Effacement journaux (1102) | srv-ad | EV-019 |
| 2026-12-14T14:00:00Z | Exfiltration | Volume sortant ≥ 10 Mo | attacker | EV-020 |

**Schéma :** frise chronologique (Gantt) dans `04-Livrables/modeles/timeline.csv` et version `.xlsx` à générer.

---

## 8. Cartographie MITRE ATT&CK

| Tactique | Technique (ID) | Observée où | Preuve | Détectée par SIEM ? |
|----------|----------------|-------------|--------|---------------------|
| Reconnaissance | T1190 (Exploit Public-Facing App) | srv-web (SQLi) | EV-008 | Oui (100110) |
| Accès initial | T1110.001 (Brute Force SSH) | srv-web | EV-011 | Oui (100101) |
| Accès initial | T1078 (Valid Accounts) | srv-web (root) | EV-012 | Oui (100103) |
| Exécution | T1059.001 (PowerShell) | pc-user | EV-014 | Oui (100106) |
| Persistance | T1136.002 (Create Account) | srv-ad | EV-015 | Oui (100104) |
| Escalade | T1098 (Account Manipulation) | srv-ad | EV-016 | Oui (100105) |
| Persistance | T1053.005 (Scheduled Task) | pc-user | EV-017 | Oui (100133) |
| Accès identifiants | T1003 (OS Credential Dumping) | pc-user (mémoire) | EV-018 | Non (mémoire uniquement) |
| Impact | T1070.001 (Indicator Removal) | srv-ad | EV-019 | Oui (100112) |
| Exfiltration | T1048 (Exfiltration Over Alt. Protocol) | réseau | EV-020 | Oui (100113) |

**Figure :** calque ATT&CK Navigator exporté (techniques observées colorées, détectées en vert, non détectées en rouge). Le `.json` du calque est en annexe G.

---

## 9. Indicateurs de compromission (IoC)

Voir L5 (`04-Livrables/modeles/ioc.csv`) et STIX 2.1 (`ioc_stix.json`). Exemple :

| Type | Valeur | Source preuve | Contexte |
|------|--------|---------------|----------|
| IPv4 | `10.10.10.66` | Zeek conn.log | IP attaquante |
| SHA-256 | `REMPLIR_SHA256_webshell` | syscheck | Webshell cmd.php |
| Fichier | `/var/www/html/cmd.php` | syscheck FIM | Webshell racine web |
| Compte | `SECUCORP\sec-backup` | AD (4720) | Compte attaquant créé |
| Registre | `HKLM\...\Run` | Registre pc-user | Persistance démarrage |
| Tâche | `sec-backup-task` | Tâches planifiées | Persistance pc-user |

**Réinjection dans Wazuh :** les IP et hashs sont ajoutés aux listes CDB `secucorp-ioc-ip` / `secucorp-ioc-hash` et aux règles `1002xx` (`secucorp_ioc_rules.xml`). Preuve de déclenchement : capture `PC4-5`.

---

## 10. Impact

| Critère | Évaluation | Justification |
|---------|------------|---------------|
| Comptes | Élevé | Compte à privilèges (Domain Admins) créé |
| Systèmes | Élevé | Serveur web + poste utilisateur + contrôleur de domaine |
| Données | Moyen | Données fictives consultées (volumes Zeek), exfiltration tentée |
| Disponibilité | Faible | Aucune interruption totale constatée |

**Gravité globale : Élevée.** Le contrôleur de domaine a été touché (création de compte + groupe privilégié + effacement de journaux).

---

## 11. Confinement, éradication et récupération

**Confinement (proposé, avant acquisition) :** isoler `pc-user` et `srv-web` du réseau (désactiver les cartes ou ACL vmnet), désactiver le compte `sec-backup`, bloquer l'IP `10.10.10.66`. **Sans altérer les preuves avant acquisition.**

**Après acquisition :**
1. Acquisition mémoire + disque sur copies (SHA-256 avant/après) ;
2. Éradication : suppression du compte `sec-backup`, de la tâche planifiée, de la clé Run, du webshell `cmd.php` ;
3. Récupération : réinitialisation des mots de passe (y compris `krbtgt` si compromise), restauration de `pc-user` à partir de l'instantané `J0-reference` ou reconstruction, réinstallation de `srv-web` ;
4. Retour à la normale : aucune alerte critique pendant 48h, tickets clôturés.

---

## 12. Recommandations

| Horizon | Mesure | Faiblesse corrigée | Effort | Priorité |
|---------|--------|--------------------|--------|----------|
| Court terme (< 1 mois) | Désactiver sec-backup, réinitialiser MDP, supprimer persistance | Compte privilégié créé | Faible | Critique |
| Court terme | Réinjecter IoC dans Wazuh (listes CDB + règles 1002xx) | Détection des IoC | Faible | Haute |
| Moyen terme (1-6 mois) | Renforcer l'AD (privilèges limités, MFA, audit avancé) | Ajout groupe Domain Admins | Moyen | Haute |
| Moyen terme | Durcir srv-web (DVWA retiré, WAF, uploads sécurisés) | Injection SQL / webshell | Moyen | Haute |
| Long terme (> 6 mois) | SIEM 24/7, SOC, revue des logs, formation équipe | Pas de supervision centralisée | Élevé | Moyenne |

---

## 13. Leçons apprises

- **Bien fonctionné :** détection rapide des alertes critiques (webshell, brute force, effacement de journaux), pivot multi-sources efficace, préservation de l'intégrité (SHA-256, copies).
- **Manqué :** technique de vol de credentials en mémoire (T1003) non détectée par le SIEM (analyse mémoire uniquement a posteriori) ; règle de volume sortant perfectible.
- **À refaire autrement :** activer l'archivage des événements Wazuh avant l'attaque (déjà fait), documenter les requêtes SIEM au fur et à mesure.

---

## 14. Annexes (hors pagination)

A. Requêtes SIEM (`investigation/requetes.md`) · B. Commandes forensiques et sorties clés · C. Extraits de logs · D. Registre des preuves et **hashes avant/après** · E. Tableau joué / détecté · F. Règles Wazuh (`siem/rules/secucorp_rules.xml`) · G. Calque ATT&CK Navigator · H. Bibliographie (Wazuh, Volatility 3, MITRE ATT&CK, NIST SP 800-61 / 800-86).

---

> [!note] Budget de pages (cible : 28 p. hors annexes)  
> §1=1, §2=1,5, §3=3, §4=2, §5=2, §6=9, §7=2,5, §8=2, §9=1,5, §10=1,5, §11=2, §12=2, §13=1 = **28 p.** Si dépassement : passer des captures en annexe, pas réduction de la police (corps 11 pt).
