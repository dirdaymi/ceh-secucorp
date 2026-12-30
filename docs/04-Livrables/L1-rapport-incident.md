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
**Professeur encadrant :** Khalid ELFAHSI  
**Date :** 2026-12-30 (UTC) — version finale  
**Classification :** Confidentiel — exercice pédagogique  
**SIEM déployé :** Wazuh v4.11.2  
**Identifiant incident :** INC-2026-001  
**Statut :** FINAL — simulation contrôlée exécutée les 2026-12-26/27, captures et analyses forensiques complétées jusqu'au 2026-12-30

> [!note] Version de référence
> La version typographiée compilée est `docs/04-Livrables/latex/main.tex` → `docs/04-Livrables/L1-rapport-incident-INC-2026-001.pdf` (95 pages, 40 figures, annexes A à H, 2026-12-30). Ce fichier Markdown en est la version texte synchronisée. Chaque affirmation renvoie à une preuve versionnée dans `captures/` (index : `captures/INDEX.md`) ou à une acquisition hors Git référencée. Journal d'exécution : `AUDIT-REMEDIATION-2026-12-25.md` §8.

---

## Historique des versions

| Version | Date (UTC) | Auteur | Modification |
|---------|------------|--------|--------------|
| 0.1 | 2026-12-25 | LOUKI | Structure du rapport (14 sections) |
| 0.2 | 2026-12-25 | Audit | Requalifié en brouillon non validé ; architecture réelle reportée |
| 1.0 | 2026-12-27 | LOUKI | Rapport final après simulation réelle P0–P4 (LaTeX) |
| 1.1 | 2026-12-30 | LOUKI | Intégration du dashboard (SOC-004..006), des consoles VM (VM-001..006), des analyses forensiques (FOR-002..006) ; limites actualisées ; synchronisation Markdown |
| 1.2 | 2026-12-30 | LOUKI | Restructuration en 14 sections imposées ; une ou plusieurs captures en preuve de chaque section (40 figures) ; annexes A à H des fichiers sources |
| 1.3 | 2026-12-30 | LOUKI | Mise en forme finale de projet (page de garde, encadrant Khalid ELFAHSI, liens sans cadres, table des matières et listes épurées) ; compilation 95 pages |

---

## Sommaire

1. Résumé exécutif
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
12. Recommandations
13. Leçons apprises
14. Annexes

> [!tip] Citation des preuves
> Chaque affirmation est appuyée par une preuve citée entre crochets : `[EV-005 ; ATT-008]`. Tous les horodatages sont en **UTC** ; les horodatages de référence sont ceux du Manager Wazuh (les écarts d'horloge des cibles sans NTP sont documentés).

### Captures de preuve par section

| Section | Captures principales (figures du PDF) | Annexe fichiers |
|---------|-----------------------------------------|-----------------|
| 1. Résumé exécutif | SOC-004, SOC-005-04 | C |
| 2. Contexte et périmètre | VM-001 à VM-005 (consoles), VM-006 | B |
| 3. Architecture du SIEM | SOC-004, soc-001, soc-003 | A |
| 4. Méthodologie d'investigation | FOR-001, VM-006 | B |
| 5. Détection de l'incident | SOC-005-01, -02, -04, -05 ; ATT-002c, ATT-004, ATT-008 | C |
| 6. Analyse détaillée | ATT-005 ; FOR-002 (extraits), FOR-003 (extraits), FOR-004 (extraits), FOR-005 (extraits), FOR-006 | B |
| 7. Chronologie | ATT-001, ATT-002b ; Timeline-UTC.csv | C, D |
| 8. MITRE ATT&CK | SOC-006 ; calque Navigator | G |
| 9. Indicateurs de compromission | SOC-005-03 ; ATT-006, ATT-007 ; IoC.csv | C, D |
| 10. Impact | FOR-005 (comptes, crontabs) | B |
| 11. Confinement, éradication, récupération | ATT-008 (quarantaine), FOR-001 (Active Response) ; VM-006 | B, C |
| 12. Recommandations | soc-002, ATT-008 (compteurs) | A |
| 13. Leçons apprises | FOR-003 (linux.lsmod), FOR-004 (limites) | B |
| 14. Annexes | Inventaire complet des fichiers (tableau) | A à H |

---

## 1. Résumé exécutif

**Ce qui s'est passé.** Le 26 décembre 2026, un exercice d'attaque contrôlée (équipe rouge interne, encadrée) a été mené depuis la station `kali-ceh-blue` (`10.10.0.40`) contre le serveur `Server-ceh-blue` (`10.10.0.5`, AlmaLinux 9.5) et la cible vulnérable `Metasploitable2` (`10.10.0.20`), sous la supervision du SOC Wazuh. L'attaquant a scanné le réseau, tenté et réussi une attaque par force brute sur le service d'administration à distance, déposé des pages web malveillantes, créé un compte caché, ajouté une clé d'accès, puis effacé un journal de sécurité. L'exercice a été arrêté et les machines ont été figées puis copiées pour analyse.

**Ce qui a été touché.** Le serveur `Server-ceh-blue` : pages web malveillantes dans le répertoire du site, compte `backdoor`, clé SSH ajoutée, tâche planifiée, journal `/var/log/secure` effacé. Aucune VM Windows, aucun annuaire d'entreprise ni aucune donnée réelle ne fait partie du labo (données fictives).

**Gravité.** Élevée dans le scénario joué (accès administrateur et persistance complets), mais **sans impact réel** : réseau isolé, données fictives, exercice pédagogique planifié et documenté.

**Ce qui a été fait.** Détection par le SIEM Wazuh (14 règles déclenchées, corrélation de force brute, listes d'indicateurs), quarantaine automatique des fichiers déposés, gel des machines, copie disque et mémoire avec empreintes SHA-256, analyse des copies sur la station SIFT (mémoire, disque, chronologie, antivirus), et rédaction du présent rapport.

**Trois décisions prioritaires.**
1. Restaurer les machines depuis les instantanés sains (`J0-reference`) et supprimer compte, clé et tâche ajoutés.
2. Renforcer l'authentification (mots de passe robustes, clés SSH nominatives, désactivation de l'authentification par mot de passe).
3. Étendre la supervision aux machines non couvertes (Metasploitable2 sans agent) et tester les règles Windows sur une VM dédiée.

---

## 2. Contexte et périmètre

SecuCorp est une PME fictive. Le labo réel se limite à 5 clones liés sous VMware Workstation (`SecuCorp-Clones\`) : un SIEM Wazuh all-in-one, une station forensique SIFT, un serveur cible AlmaLinux, une cible vulnérable Metasploitable2 et une station d'attaque Kali. Il n'y a **pas** de VM Windows ni d'Active Directory.

**Symptômes / déclencheur :** exercice planifié (simulation Red/Blue), avec journal des actions dans `captures/SOC/ATT-001` à `ATT-008`.

**Périmètre :**
- Réseau VMnet10 host-only `10.10.0.0/24`, aucune route par défaut, aucune sortie Internet ;
- Machines : SIEM `10.10.0.10`, SIFT `10.10.0.11`, Server `10.10.0.5`, Metasploitable2 `10.10.0.20`, Kali `10.10.0.40` ;
- Horloges : toutes les VM en UTC ; pas de NTP dans le lab (dérive du Server constatée puis corrigée) ;
- Règles d'engagement : scénario scellé, travail sur copies uniquement, aucun secret dans le dépôt.

**Preuves d'infrastructure :** `captures/VM/VM-001..006` (consoles des 5 VM, `vmrun list`, snapshots `J0-reference`), `01-Architecture/Valeurs-de-reference.md`.

---

## 3. Architecture du SIEM déployé

Wazuh v4.11.2 tout-en-un sur `siem-secucorp-ceh-blue` (`10.10.0.10`) : `wazuh-manager`, `wazuh-indexer`, `wazuh-dashboard`, `filebeat` actifs ; ports 1514, 1515, 443, 55000 en écoute. Deux agents sont **actifs** après rotation des secrets : **005 `server`** (groupe `linux-web`) et **006 `sift`** (groupe `forensic`) `[soc-001, SOC-004]`.

| Groupe d'agents | Machines | Sources collectées |
|-----------------|----------|---------------------|
| `linux-web` | `Server-ceh-blue` (AlmaLinux) | `/var/log/secure`, `/var/log/messages`, `/var/log/cron`, `nginx/access.log`, FIM temps réel `/usr/share/nginx/html`, `/var/www/html`, `/var/spool/cron`, `/root/.ssh`, `/var/log`, journal Active Response |
| `forensic` | `sift-secucorp-ceh-blue` | configuration par défaut |
| `windows-srv` | aucune (extension future) | — |
| *(aucun)* | `Metasploitable2` | non supervisée (pas de paquet Wazuh 4.11.2 i386) |

**Règles de détection :** 23 règles (`siem/rules/secucorp_rules.xml`, IDs `100101–100140`) + 4 règles IoC (`siem/rules/secucorp_ioc_rules.xml`, `100201–100204`), décodeur `secucorp_decoders.xml`, listes CDB `secucorp-ioc-ip` et `secucorp-ioc-hash`, Active Response `secucorp-yara-scan`. Déployées et validées (`wazuh-analysisd -t`, `wazuh-logtest` : `soc-002`, `soc-003`). Les 11 règles Windows/Sysmon restent inactives faute de VM Windows.

**Tableau de bord SOC :** capturé dans Wazuh Dashboard — Endpoints (2 agents actifs, `SOC-004`), Threat Hunting sur les règles 100101, 100103, 100111/100203, 100140, 100137 (`SOC-005-01..05`), module MITRE ATT&CK (`SOC-006`).

---

## 4. Méthodologie d'investigation

Cycle NIST SP 800-61 (préparation, détection, confinement, éradication, récupération, leçons). Ordre de volatilité : mémoire avant disque. Travail sur copies uniquement, empreintes SHA-256 avant/après.

| Outil | Version | Usage |
|-------|---------|-------|
| Wazuh | 4.11.2 | SIEM, détection, dashboard, Active Response |
| YARA | 4.5.2 (Server), règles `secucorp_malware.yar` | Détection EICAR/webshell |
| ClamAV | 1.4.3 (SIFT) | Antivirus sur quarantaines |
| Volatility 3 | Framework 2.28.2 | Analyse mémoire Server et Kali |
| Plaso | 20260119 | Timeline disque Server |
| The Sleuth Kit / montage ro | 4.11.1 / XFS ro | Listing disque Server (webroot, comptes, cron, clés) |

**Conventions :** UTC ISO 8601 ; preuves `EV-nnn` (`forensics/evidence/Timeline-UTC.csv`), IoC `IOC-nnn` (`forensics/evidence/IoC.csv`), captures `SOC-`/`ATT-`/`FOR-`/`VM-`.

---

## 5. Détection de l'incident

Première alerte de la fenêtre : échecs d'authentification SSH répétés depuis `10.10.0.40` à partir de `2026-12-26T08:09:41Z` (règle 100120, niveau 5), suivis 4 secondes plus tard de la corrélation 100101 `[EV-005, EV-006, ATT-002c, SOC-005-01]`.

| Heure (UTC) | Règle Wazuh | Machine | Description | Niveau | Occurrences |
|-------------|-------------|---------|-------------|--------|-------------|
| 26/12 08:09 | 100120 | server | Échec d'authentification SSH | 5 | 18 |
| 26/12 08:09 | 100101 | server | Corrélation brute force (8 échecs/120 s) | 10 | 2 |
| 26/12 09:29 | 100103 | server | Succès SSH après brute force | 13 | 1 |
| 26/12 10:09 | 100110 | server | SQLi `UNION SELECT` (nginx) | 8 | 3 |
| 26/12 10:43 | 100131 | server | Création du compte `backdoor` | 8 | 1 |
| 26/12 10:43 | 100139 | server | Ajout au groupe wheel | 12 | 1 |
| 26/12 10:43 | 100134 | server | Modification crontab | 10 | 1 |
| 26/12 10:43 | 100136 | server | `authorized_keys` modifié (FIM) | 11 | 1 |
| 26/12 10:43 | 100111 | server | Nouveau fichier PHP dans le webroot | 12 | 4 |
| 26/12 16:33–22:34 | 100201 | server | IP 10.10.0.40 listée (CDB) | 12 | 11 |
| 26/12 16:33–22:34 | 100202 | server | SHA-256 listé (CDB) | 13 | 9 |
| 26/12 20:43 | 100203 | server | Nom de webshell `cmd.php` | 13 | 1 |
| 26/12 21:35–23:07 | 100140 | server | YARA via Active Response | 13 | 3 |
| 26/12 22:43 | 100137 | server | Effacement `/var/log/secure` | 13 | 1 |

Source des compteurs : `captures/SOC/ATT-008_synthese_alertes_1001xx-1002xx_20261226.txt` (compteurs au 26/12 22:58 UTC, complétés par l'alerte 100140 de 23:07 UTC dans `FOR-001`).

**Triage :** tous les signaux sont des vrais positifs d'exercice (scénario planifié), aucun faux positif retenu. **MTTD :** environ 1 s entre les échecs SSH et 100120, 4 s pour la corrélation 100101 ; l'attaque a été entièrement détectée pendant son déroulement.

---

## 6. Analyse détaillée

### 6.1 Investigation depuis le SIEM (pivots)

- **IP → compte → machine :** `10.10.0.40` (Kali) → échecs SSH (100120) → succès `louki` (100103) → compte `backdoor` créé et ajouté à `wheel` (100131/100139) ;
- **Web :** requêtes SQLi (100110) puis dépôts dans `/usr/share/nginx/html` détectés par FIM (100111) et par les listes d'IoC (100201 IP, 100202 hash, 100203 nom) ;
- **Persistance :** crontab `@reboot` (100134), clé SSH dans `/root/.ssh/authorized_keys` (100136) ;
- **Effacement :** suppression de `/var/log/secure` (100137), régénéré par rsyslog ;
- **Réponse automatique :** Active Response YARA → quarantaine de 4 artefacts et alerte 100140.

### 6.2 Analyse mémoire du Server (Volatility 3) `[FOR-002]`

Image `Server-ceh-blue-fe3591f9.vmem` (2 Gio, SHA-256 `31dcba34…cfe2e54`), noyau `5.14.0-503.11.1.el9_5.x86_64`. Bannières conformes ; `linux.pslist` : 162 processus (`systemd`, `sshd`, `nginx` + 2 workers, `crond`, les 5 processus Wazuh, `active-response`/`cat`) ; `linux.sockstat` : `nginx` 80/443, `sshd` 22, `wazuh-agentd` connecté de `10.10.0.5` vers `10.10.0.10:1514` (`ESTABLISHED`) ; `linux.bash` vide ; `linux.lsmod` 72 modules.

### 6.3 Analyse mémoire de Kali (Volatility 3) `[FOR-003]`

Image `kali-ceh-blue-e565f303.vmem` (2 Gio), noyau `7.2.15+kali-amd64`, ISF reconstruit. 223 processus, sockets limités à `sshd` 22. `linux.lsmod` échoue avec l'ISF reconstruit (limitation d'outil), sans incidence sur `pslist`/`pstree`/`sockstat`.

### 6.4 Analyse disque du Server

**Timeline Plaso** `[FOR-004]` : 257 178 événements (134 987 `File stat`, 120 930 journaux, 1 245 UTMP, 6 vsftpd, 2 SSH) ; extraits ciblés : 5 `YARA_MATCH`, journal `secure`/SSH, 1 606 événements cron dont 960 `/tmp/test.sh`, `wtmp`/`btmp`, 36 fichiers suspects ; extrait CSV incident 59 lignes versionné. Limite : dates 1999 = artefact de décodage XFS/syslog, ordre relatif conservé.

**Listing disque** `[FOR-005]` : TSK 4.11.1 ne lit pas XFS → copie montée en lecture seule (`ro,norecovery`). Webroot : `cmd.php`, `info.php`, `info2.php`, `web.php`, `test_shell.php`, `eicar_test.com` avec SHA-256 et contenus PHP (`@eval($_REQUEST[...])`, `system(...)`) ; `/etc/passwd` : `louki` (1000), `testuser_ceh` (1001), `backdoor` (1002) ; `/root/.ssh/authorized_keys` : clé `attaque@kali-ceh-blue` ; cron `louki` `@reboot /bin/true` ; `/var/spool/cron/root` : `*/5 * * * * /tmp/test.sh` ; vhost TLS `secure.conf`.

### 6.5 Fichiers malveillants

| Fichier | Machine | SHA-256 | Type | Détection |
|---------|---------|---------|------|-----------|
| `cmd.php` | Server | `dac371a9c5377e996e0819955a01986b94fca3d20af99333b88291c13253b1a3` | Webshell PHP | 100202/100203, quarantaine AR, YARA |
| `test_shell.php` | Server | `dac371a9c5377e996e0819955a01986b94fca3d20af99333b88291c13253b1a3` | Webshell PHP | 100202, quarantaine AR |
| `cmd.php` (variante) | Server | `459b7f2cdca9671174bf37f8c3723804b7404bcae78841008567c07e0e812183` | Webshell PHP tronqué | 100202, quarantaine AR |
| `eicar_test.com` | Server | `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` | Fichier de test EICAR | YARA `eicar_test_file` → 100140, quarantaine AR, ClamAV `Eicar-Test-Signature FOUND` |
| `info.php`, `info2.php` | Server | `a1bb04c91435860fb7792f753ddb5053868d9645980eb99ddd7c924648b9212f` | Webshell PHP | 100111 (FIM), FOR-005 |
| `web.php` | Server | `217fb17ceef0f04c7defbb1d3769c53eff7b81d157ced2d08e814c2b71d23b30` | Webshell PHP | FOR-005 |
| `/root/.ssh/authorized_keys` | Server | `63521cf19b0f960fdbb9970fb986c313e24adcbdec509892779c5d459aa2a718` | Persistance | 100136, FOR-005 |

**Vérification après révélation :** intégrité des copies de quarantaine confirmée sur SIFT (`FOR-001`), ClamAV 1.4.3 : 4 scannés, 1 infecté (`FOR-006`), YARA `eicar_test_file` confirmé.

### 6.6 Analyse antivirus et signatures `[FOR-006]`

ClamAV 1.4.3 sur les 4 copies de quarantaine : `Eicar-Test-Signature FOUND` sur `eicar_test.com`, aucune autre détection ; SHA-256 recalculés identiques aux manifestes.

---

## 7. Chronologie de l'attaque

Source : `forensics/evidence/Timeline-UTC.csv` (EV-001 à EV-025).

| Heure (UTC) | Phase ATT&CK | Événement | Machine | Preuve |
|-------------|--------------|-----------|---------|--------|
| 26/12 04:27 | Reconnaissance | `nmap -sV` sur 10.10.0.5 et 10.10.0.20 | Kali | EV-001, ATT-001 |
| 26/12 05:08 | Accès initial | Brute force SSH #1 (non détecté, horloges désynchronisées) | Kali → Server | EV-002, ATT-002 |
| 26/12 06:19 | — | Resynchronisation horloge Server | Server | EV-003 |
| 26/12 06:28 | Accès initial | Brute force SSH #2 après resynchronisation | Kali → Server | EV-004, ATT-002b |
| 26/12 08:09 | Accès initial | 100120 ×18 puis corrélation 100101 ×2 | SIEM | EV-005/006, ATT-002c |
| 26/12 09:29 | Accès initial | Connexion SSH réussie de `louki` → 100103 | Kali → Server | EV-007, ATT-004 |
| 26/12 10:09 | Exécution | SQLi `UNION SELECT` → 100110 | Kali → Server | EV-008, ATT-005 |
| 26/12 10:43 | Persistance | `useradd backdoor` (100131), `gpasswd wheel` (100139), crontab `@reboot` (100134), `authorized_keys` (100136) | Kali → Server | EV-009..012, ATT-005 |
| 26/12 10:43 | Persistance | Dépôt `test_shell.php` + `eicar_test.com` | Kali → Server | EV-013, ATT-005 |
| 26/12 16:33 | Exécution | Retrigger SQLi après ajout du journal nginx → 100110 | Kali → Server | EV-014, ATT-006 |
| 26/12 19:16–20:43 | Persistance | Dépôt `cmd.php` → 100202 (hash) puis 100203 (nom) | Server | EV-015/016, ATT-006/007 |
| 26/12 21:24–21:44 | Réponse | AR YARA : quarantaine `cmd.php` et `test_shell.php` (règles YARA défectueuses, corrigées) | Server | EV-017/018, ATT-008 |
| 26/12 21:35 | Détection | `YARA_MATCH` → alerte 100140 | SIEM | EV-019, FOR-001 |
| 26/12 22:34 | Persistance | `info2.php` dans le webroot → 100111 | Server | EV-020, ATT-005 |
| 26/12 22:43 | Effacement | Suppression `/var/log/secure` → 100137 | Server | EV-021, ATT-008 |
| 26/12 23:07 | Réponse | AR sur `eicar_test.com` : quarantaine + YARA `eicar_test_file` → 100140 | Server | EV-022, FOR-001 |
| 26/12 23:07–23:10 | Acquisition | Copie disque + mémoire Server puis Kali (SHA-256 OK) | Hôte | EV-023/024 |
| 27/12 00:38 | Analyse | Intégrité + YARA des copies de quarantaine sur SIFT | SIFT | EV-025, FOR-001 |
| 28–30/12 | Analyse | Volatility 3, Plaso, listing disque ro, ClamAV | SIFT | FOR-002..006 |

---

## 8. Cartographie MITRE ATT&CK

| Tactique | Technique (ID) | Observée où | Preuve | Détectée par SIEM ? |
|----------|----------------|-------------|--------|---------------------|
| Discovery | T1046 (Network Service Discovery) | Kali → Server/Metasploitable2 | ATT-001 | **Non** (pas de télémétrie réseau, cible sans agent) |
| Credential Access | T1110.001 (Brute Force SSH) | Kali → Server | ATT-002c | Oui : 100120, 100101 |
| Initial Access | T1078 (Valid Accounts) | Kali → Server | ATT-004 | Oui : 100103 |
| Initial Access | T1190 (Exploit Public-Facing App) | Kali → Server | ATT-005/006 | Oui : 100110, 100201 |
| Persistence | T1505.003 (Web Shell) | Server webroot | ATT-005/006, FOR-005 | Oui : 100111, 100202, 100203 + AR |
| Persistence | T1136.001 (Local Account) | Server | ATT-005 | Oui : 100131 |
| Privilege Escalation | T1098 (Account Manipulation) | Server | ATT-005 | Oui : 100139 |
| Persistence | T1053.003 (Cron) | Server | ATT-005, FOR-004/005 | Oui : 100134 |
| Persistence | T1098.004 (SSH Authorized Keys) | Server | ATT-005, FOR-005 | Oui : 100136 |
| Defense Evasion | T1070.001 (Clear Linux Logs) | Server | ATT-008 | Oui : 100137 |
| Execution | T1204.002 (Malicious File) | Server | FOR-001/006 | Oui : 100140 + AR |

**Figure :** calque ATT&CK Navigator `05-Annexes/attck-navigator-layer-INC-2026-001.json` (11 techniques observées ; vert = détectée, rouge = T1046 non détectée).

---

## 9. Indicateurs de compromission (IoC)

Source : `forensics/evidence/IoC.csv` (IOC-101 à IOC-109).

| Type | Valeur | Source preuve | Contexte |
|------|--------|---------------|----------|
| IPv4 | `10.10.0.40` | alerts.json, ATT-008 | IP de Kali : brute force, SQLi, dépôts |
| SHA-256 | `dac371a9c5377e996e0819955a01986b94fca3d20af99333b88291c13253b1a3` | quarantine, FOR-001 | Webshell `cmd.php`/`test_shell.php` |
| SHA-256 | `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` | quarantine, FOR-001/006 | `eicar_test.com` |
| SHA-256 | `459b7f2cdca9671174bf37f8c3723804b7404bcae78841008567c07e0e812183` | quarantine, FOR-001 | Variante `cmd.php` |
| SHA-256 | `a1bb04c91435860fb7792f753ddb5053868d9645980eb99ddd7c924648b9212f` | FOR-005 | Webshell `info.php`/`info2.php` |
| SHA-256 | `217fb17ceef0f04c7defbb1d3769c53eff7b81d157ced2d08e814c2b71d23b30` | FOR-005 | Webshell `web.php`/`test_shell.php` |
| SHA-256 | `63521cf19b0f960fdbb9970fb986c313e24adcbdec509892779c5d459aa2a718` | FOR-005 | `/root/.ssh/authorized_keys` modifié |
| Compte | `backdoor` (uid 1002, +wheel) | alerts.json, FOR-005 | Persistance |
| Clé publique | `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKaliAttackTestKeyInjectionDeSecuCorp2026` | alerts.json, FOR-005 | Clé `attaque@kali-ceh-blue` |

**Réinjection Wazuh :** ces indicateurs ont remplacé les indicateurs de test dans les listes CDB `secucorp-ioc-ip` et `secucorp-ioc-hash`, redéployées ; elles ont produit les alertes 100201 (11) et 100202 (9).

---

## 10. Impact

| Critère | Évaluation | Justification |
|---------|------------|---------------|
| Comptes | Élevé (simulé) | Compte `backdoor` créé (uid 1002) et ajouté à `wheel` ; compte `louki` compromis par brute force |
| Systèmes | Élevé (simulé) | Accès SSH réussi, webshells dans le webroot, clé SSH ajoutée, cron `@reboot` et cron root `/tmp/test.sh` |
| Données | Faible | Aucune donnée réelle ; labo fictif |
| Disponibilité | Faible | Service continu ; `/var/log/secure` effacé puis régénéré par rsyslog |
| Traçabilité | Moyen | Journal `secure` effacé ; la mémoire et le disque ont permis de reconstituer les faits |

---

## 11. Confinement, éradication et récupération

**Confinement (avant acquisition) :** mise en quarantaine automatique des 4 artefacts par l'Active Response YARA (originaux conservés), puis suspension des VM Server et Kali pour figer l'état mémoire `[ATT-008, EV-023/024]`.

**Après acquisition :**
1. **Éradication :** supprimer le compte `backdoor`, la clé `attaque@kali-ceh-blue` de `/root/.ssh/authorized_keys`, la crontab `@reboot`, l'entrée cron root `/tmp/test.sh`, les webshells résiduels ; rotation du mot de passe `louki` ;
2. **Récupération :** restaurer depuis les snapshots `J0-reference` (`VM-006`), recharger nginx, restaurer `/var/log/secure` depuis journald ; vérifier les empreintes après restauration.

---

## 12. Recommandations

| Horizon | Mesure | Faiblesse corrigée | Effort | Priorité |
|---------|--------|--------------------|--------|----------|
| Court terme (< 1 mois) | Désactiver l'authentification SSH par mot de passe, comptes nominatifs, clés par utilisateur, `fail2ban`/verrouillage | Brute force SSH réussi (T1110.001/T1078) | Faible | Haute |
| Court terme | Durcir nginx/PHP (suppression `phpinfo`, `disable_functions`, WAF) et surveiller le webroot | Dépôt de webshells (T1505.003) | Moyen | Haute |
| Court terme | Déployer un agent Wazuh sur Metasploitable2 ou restreindre son accès réseau | Cible non supervisée, T1046 non détecté | Moyen | Moyenne |
| Moyen terme (1–6 mois) | NTP interne + supervision des horloges ; centralisation des journaux en écriture seule | Dérive d'horloge, effacement de `/var/log/secure` | Moyen | Moyenne |
| Moyen terme | VM Windows de test pour valider les 11 règles Windows/Sysmon | Règles non testées | Moyen | Moyenne |
| Long terme (> 6 mois) | Sonde réseau (Zeek/Suricata) + détection d'exfiltration | Pas de télémétrie réseau | Élevé | Basse |

---

## 13. Leçons apprises

- La **corrélation** (`frequency`/`timeframe` + `same_srcip`) transforme 18 échecs isolés en alerte de niveau 10, puis l'enchaînement avec 100103 (niveau 13) donne une lecture immédiate de la compromission.
- Les **listes d'IoC en CDB** couplées au FIM ont détecté par hash et par nom les webshells déposés, y compris après déplacement/renommage.
- L'**Active Response YARA** fonctionne de bout en bout ; les deux premières exécutions ont révélé un bug de règle YARA (`$__POST`) corrigé en cours d'exercice — un test à blanc de l'AR est indispensable.
- Le **FIM sous `/var/log`** ne remonte pas les créations en temps réel et l'AR sur événements `modified` est inconstant : ces limites sont documentées et compensées par la collecte des journaux.
- L'**horloge** est une dépendance critique : sans NTP, un écart de 11 minutes a fait perdre la première salve d'échecs SSH ; la resynchronisation a rétabli la détection.
- L'analyse forensique sur copies a confirmé et complété les alertes (webroot, comptes, cron root, clé SSH, timeline de 257 178 événements), tout en révélant les limites des outils (XFS non lu par TSK, dates 1999 dans Plaso, ISF Kali reconstruit).

---

## 14. Annexes

Le PDF compile les fichiers sources des preuves en annexes A à H (hors pagination du rapport) :

A. Requêtes et méthodes SIEM : `captures/SOC/soc-001_agents_actifs_20261226.txt`, `soc-002_wazuh-logtest_20261226.txt`, `soc-003_regles_deployees_20261226.txt`  
B. Commandes forensiques : `captures/FORENSIC/FOR-001` à `FOR-006` (extraits pour FOR-002/003, volume complet dans `captures/FORENSIC/`), `captures/VM/VM-006_etats_snapshots_20261230.txt`  
C. Extraits de journaux : `captures/SOC/ATT-001` à `ATT-008`  
D. Registre des preuves et empreintes : `forensics/evidence/Timeline-UTC.csv`, `forensics/evidence/IoC.csv`, chaîne de traçabilité `docs/04-Livrables/L6-fiches-tracabilite.md`, manifestes hors Git `C:\Evidence\SecuCorp\`  
E. Synthèse joué / détecté / retrouvé : tableaux des sections 6 et 8  
F. Règles Wazuh et configuration : `siem/rules/secucorp_rules.xml`, `siem/rules/secucorp_ioc_rules.xml`, `siem/decoders/secucorp_decoders.xml`, `siem/agents/agent.conf.example`, `scripts/wazuh/active-response-yara.sh`, `forensics/rules/secucorp_malware.yar`, `siem/lists/secucorp-ioc-ip`, `siem/lists/secucorp-ioc-hash`  
G. Calque ATT&CK Navigator : `05-Annexes/attck-navigator-layer-INC-2026-001.json`  
H. Bibliographie et références (Wazuh 4.11, Volatility 3, Plaso, TSK, MITRE ATT&CK, NIST SP 800-61/86, YARA, ClamAV) ; index des captures : `captures/INDEX.md` ; rapport typographié : `docs/04-Livrables/latex/main.tex` / `L1-rapport-incident-INC-2026-001.pdf`
