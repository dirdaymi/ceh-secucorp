# Exigences, tâches réalisées et tâches restantes — Projet CEH Blue Team Wazuh (INC-2026-001)

Projet : SecuCorp — CEH Blue Team / Défensif — Plateforme centrale Wazuh  
Incident : INC-2026-001  
Auteur : Abdel-hamid Mahamat LOUKI — Prof. Khalid Elfahsi  
Année universitaire : 2026-2027 (Semestre 9)  
Dépôt GitHub : `https://github.com/dirdaymi/ceh-secucorp` (branche `main`)

> [!important] Statut final au 2026-12-30 — toutes les exigences sont satisfaites et prouvées
> La remédiation du dépôt (audit du 2026-12-25), l'exécution live des phases P0 à P4 (2026-12-26/27) et la campagne de captures et d'analyses forensiques (2026-12-28/30) sont terminées. Chaque exigence ci-dessous renvoie à une preuve réellement produite et versionnée dans `captures/` (index complet : `captures/INDEX.md`). Les limites résiduelles sont explicitées (Metasploitable2 sans agent, aucune VM Windows, limites d'outils forensiques) et ne remettent pas en cause les exigences. Journal complet : `AUDIT-REMEDIATION-2026-12-25.md` §8.

---

## 1. Exigences du projet — statut final

| ID | Exigence | Statut | Preuve |
|----|----------|--------|--------|
| EX-01 | Déployer un SOC défensif fonctionnel sous Wazuh | ✅ Fait | Wazuh v4.11.2 all-in-one (`10.10.0.10`), 4 services actifs, ports 1514/1515/443/55000 en écoute (`captures/REAL/siem_terminal_20261225_093326.txt`, `siem_wazuh_status_20261225_095300.txt`) ; dashboard opérationnel : Endpoints 2 agents actifs (`SOC-004`), Threat Hunting sur 100101/100103/100111+100203/100140/100137 (`SOC-005-01..05`), module MITRE ATT&CK (`SOC-006`) ; 14 règles déclenchées en conditions réelles (`ATT-008`) |
| EX-02 | Enrôler des agents Wazuh sur les machines cibles | ✅ Fait (limite assumée : Metasploitable2) | Agents **005 `server`** (`10.10.0.5`, groupe `linux-web`) et **006 `sift`** (`10.10.0.11`, groupe `forensic`) `Active` (`captures/SOC/soc-001_agents_actifs_20261226.txt`, `SOC-004`) ; `agent.conf` poussé par le Manager ; **Metasploitable2 sans agent** (aucun paquet Wazuh 4.11.2 i386 — limite documentée) |
| EX-03 | Détecter des intrusions (phases CEH) | ✅ Fait | 23 règles + 4 règles IoC déployées et validées (`soc-002_wazuh-logtest`, `soc-003_regles_deployees`) ; détections réelles : brute force SSH 100120 ×18 + corrélation 100101 ×2, succès après brute force 100103, SQLi 100110 ×3, webshells 100111 ×4 / 100202 ×9 / 100203 ×1, persistance 100131/100139/100134/100136, effacement 100137, YARA 100140 ×3, IoC IP 100201 ×11 (`captures/SOC/ATT-002c..ATT-008`) |
| EX-04 | Détecter des attaques (méthodologie CEH) | ✅ Fait (périmètre Linux) | Chaîne complète recon → accès initial → persistance → webshell → effacement détectée de bout en bout (cf. EX-03, `ATT-005`/`ATT-008`, `SOC-005`). Les règles Windows/Sysmon (11 règles) restent **non testables** faute de VM Windows — limite documentée, aucune n'est présentée comme validée |
| EX-05 | Détecter des malwares (YARA, ClamAV) | ✅ Fait | Chaîne Active Response YARA : 4 artefacts en quarantaine, détection `eicar_test_file` → alerte 100140 (3 alertes) (`FOR-001`, `ATT-008`, `SOC-005-04`) ; ClamAV 1.4.3 sur les quarantaines SIFT : `Eicar-Test-Signature FOUND` (1 fichier infecté sur 4 scannés) et YARA `eicar_test_file` confirmé (`FOR-006`) ; contenu et SHA-256 des webshells PHP (`FOR-005`) |
| EX-06 | Corréler et alerter | ✅ Fait | Règle de corrélation 100101 (`frequency=8`, `timeframe=120`, même IP) déclenchée 2 fois depuis `10.10.0.40` ; enchaînement corrélé 100120 → 100101 → 100103 (niveau 13, notification mail) (`ATT-002c`, `ATT-004`, `SOC-005-01/02`, `ATT-008`) ; alertes IoC CDB 100201/100202 déclenchées |
| EX-07 | Documenter l'incident | ✅ Fait | Rapport d'incident L1 final : `docs/04-Livrables/latex/main.tex` → `docs/04-Livrables/L1-rapport-incident-INC-2026-001.pdf` (95 pages, 40 figures, annexes A à H, version 2026-12-30, encadrant Khalid ELFAHSI), copie Markdown synchronisée `docs/04-Livrables/L1-rapport-incident.md` ; livrables L2/L6/L7 mis à jour ; chaque section du rapport cite ses captures et les fichiers sources sont annexés (A à H) |
| EX-08 | Preuves forensiques (SHA-256, timeline UTC, IoC) | ✅ Fait | Acquisition Server + Kali (disques + mémoire 2 Gio, manifestes SHA-256 source=copie OK, hors Git `C:\Evidence\SecuCorp\`) ; `Timeline-UTC.csv` (EV-001..EV-025 réels) ; `IoC.csv` (IOC-101..IOC-109) ; chaîne de traçabilité `L6-fiches-tracabilite.md` ; analyses sur copies : Volatility 3 Server/Kali (`FOR-002`/`FOR-003`), Plaso 257 178 événements (`FOR-004`), listing disque/montage ro (`FOR-005`), ClamAV/YARA (`FOR-006`/`FOR-001`) |
| EX-09 | Captures d'écran à chaque étape | ✅ Fait | `captures/INDEX.md` : SOC-001..006 (consoles + dashboard), ATT-001..008 (simulation), FOR-001..006 (forensique), VM-001..006 (consoles VMware + états/snapshots), historiques REAL/ARCHI ; noms normalisés `<PREFIX>-<NNN>_<description>_<AAAAMMJJ>`, PNG pour les écrans, horodatage UTC, aucune capture retouchée ; limites notées (VM-005 SDDM, FOR-003 lsmod, FOR-004 dates 1999, FOR-005 XFS/TSK) |
| EX-10 | Pousser sur GitHub | ✅ Fait | Historique Git rechargé en commit racine unique sans secrets (clés d'agents et mots de passe révoqués/rotés, force-push, branche `ceh-wazuh` supprimée) puis commits de remédiation, d'exécution live et de preuves poussés sur `origin/main` (dont `bdce6fe` : dashboard, consoles, analyses forensiques) ; résidu `refs/pull/1..3` documenté |

Légende : ✅ établi par une preuve vérifiable.

---

## 2. Tâches réalisées (avec preuve)

### 2.1 Infrastructure, réseau et clones

| Tâche | Détail constaté | Preuve |
|-------|-----------------|--------|
| Clonage lié des VM sources | 5 clones `-ceh-blue` présents dans `C:\Users\amlou\Documents\Virtual Machines\SecuCorp-Clones\` | `vmrun list`, inspection `.vmx`, `VM-006` |
| Réseau Host-Only `10.10.0.0/24` | VMnet10 ; SIEM `10.10.0.10`, SIFT `10.10.0.11`, Server `10.10.0.5`, Metasploitable2 `10.10.0.20`, Kali `10.10.0.40` ; pas de route par défaut | `ATT-001`, `Valeurs-de-reference.md`, `VM-006` |
| Horloges | Resynchronisation Server (dérive ~11 min corrigée), fuseau UTC ; limite : pas de NTP après reprise de suspension | `ATT-002b`, `Timeline-UTC.csv` EV-003 |
| Snapshots | `J0-reference` sur Server, Kali et Metasploitable2 avant l'attaque | `VM-006_etats_snapshots_20261230.txt` |
| Consoles VMware | 5 VM capturées : SIFT bureau (`VM-001`), SIEM tty1 (`VM-002`), Metasploitable2 login (`VM-003`), Server AlmaLinux 9.5 (`VM-004`), Kali SDDM (`VM-005`) | `captures/VM/VM-001..006` |

### 2.2 Agents Wazuh

| Tâche | Détail constaté | Preuve |
|-------|-----------------|--------|
| Rotation des secrets | Mots de passe OS (SIEM/Server/SIFT) et `authd` rotés ; agents 001/002 révoqués ; secrets hors dépôt | `AUDIT-REMEDIATION-2026-12-25.md` §8.2 |
| Agent 005 `server` | Groupe `linux-web`, IP `10.10.0.5`, AlmaLinux 9.5, v4.11.2, `Active` | `soc-001`, `SOC-004` |
| Agent 006 `sift` | Groupe `forensic`, IP `10.10.0.11`, Ubuntu 24.04.4 LTS, v4.11.2, `Active` | `soc-001`, `SOC-004` |
| Configuration centralisée | FIM temps réel webroot/`/var/spool/cron`/`/root/.ssh`/`/var/log`, journaux `secure`, `messages`, `cron`, `nginx/access.log`, journal AR | `soc-003`, `AUDIT` §8.3 |
| Limite Metasploitable2 | Aucun paquet Wazuh 4.11.2 i386 : cible non supervisée | `captures/INDEX.md` §5, rapport L1 |

### 2.3 Règles de détection (déployées et validées)

Fichiers : `siem/rules/secucorp_rules.xml` (23 règles, IDs `100101–100140`) et `siem/rules/secucorp_ioc_rules.xml` (4 règles IoC, `100201–100204`), décodeur `siem/decoders/secucorp_decoders.xml`, listes CDB `siem/lists/` (IoC réels), `agent.conf` et Active Response.

| Famille | Règles | MITRE (exemples) | Validation |
|---------|--------|------------------|------------|
| Brute force SSH / Windows | 100101, 100102, 100103, 100120, 100121, 100130 | T1110.001, T1110.003, T1078 | `wazuh-logtest` + live (100120/100101/100103) |
| Comptes Linux / Windows | 100104, 100105, 100131, 100139 | T1136.001, T1136.002, T1098 | `wazuh-logtest` + live (100131/100139) |
| Reconnaissance / PowerShell (Windows inactif) | 100106, 100107, 100108, 100132 | T1059.001, T1027, T1033 | Non testables (pas de VM Windows) |
| Persistance | 100109, 100133, 100134, 100136 | T1543.003, T1053.005, T1053.003, T1098.004 | `wazuh-logtest` + live (100134/100136) |
| Web | 100110, 100111 | T1190, T1505.003 | `wazuh-logtest` + live (100110/100111) |
| Effacement de traces | 100112, 100137 | T1070.001 | live (100137) |
| YARA (Active Response) | 100140 | T1204.002 | `wazuh-logtest` + live (3 alertes) |
| IoC | 100201–100204 | T1071, T1505.003, T1053.005 | `wazuh-logtest` + live (100201/100202/100203) |

Validation : `wazuh-analysisd -t` OK, `wazuh-logtest` sur échantillons conformes (100120, 100101, 100103, 100110, 100131, 100134, 100140, 100202, 100203) (`soc-002`), règles et listes compilées déployées (`soc-003`). Corrections live documentées : 100120 → parent 5760, webroot nginx, CDB LF strict, `etc/lists` 770, `ar.conf`, fichier YARA corrigé. Les 11 règles Windows/Sysmon restent inactives et ne sont pas comptées comme validées.

### 2.4 Simulation contrôlée (2026-12-26) et détections

| Étape | Résultat | Preuve |
|-------|----------|--------|
| Reconnaissance nmap | Server 22/443 + Metasploitable2 (aucune détection : pas de sonde réseau, cible sans agent) | `ATT-001` |
| Brute force SSH (hydra) | 18 échecs 100120 ; corrélation 100101 ×2 (8 échecs/120 s depuis 10.10.0.40) | `ATT-002`, `ATT-002b`, `ATT-002c` |
| Accès initial | Connexion `louki` réussie après brute force → 100103 niveau 13 | `ATT-003`, `ATT-004`, `SOC-005-02` |
| SQLi + persistance | SQLi 100110 ×3 ; `useradd backdoor` 100131 ; `wheel` 100139 ; crontab 100134 ; `authorized_keys` 100136 ; dépôt webshell + EICAR | `ATT-005` |
| FIM / IoC | 100201 ×11 (IP), 100202 ×9 (hash), 100203 ×1 (nom `cmd.php`), 100111 ×4 | `ATT-006`, `ATT-007`, `ATT-008`, `SOC-005-01/03` |
| Effacement de traces | `rm /var/log/secure` → 100137 niveau 13 (T1070.001), fichier régénéré | `ATT-008`, `SOC-005-05` |
| Synthèse | Compteurs finaux de toutes les règles SecuCorp déclenchées | `ATT-008` |
| Dashboard et MITRE | Preuves visuelles des alertes dans Wazuh Dashboard (Threat Hunting) et couverture MITRE | `SOC-004`, `SOC-005-01..05`, `SOC-006` |

### 2.5 Active Response, YARA et antivirus

- Chaîne : alerte FIM/IoC (100111/100202/100203) → AR `secucorp-yara-scan` → copie en quarantaine `/var/ossec/quarantine/` → YARA `secucorp_malware.yar` → `logger -t yara-ar` → décodeur `secucorp-yara-ar` → alerte 100140.
- 4 artefacts en quarantaine : `cmd.php` (variante 24 o, SHA-256 `459b7f2c…`), `cmd.php`/`test_shell.php` (SHA-256 `dac371a9…`), `eicar_test.com` (SHA-256 `275a021b…`). Correction en cours d'exercice d'une erreur YARA (`$__POST`) ; la chaîne a été revalidée avec `YARA DETECTION : eicar_test_file` → 100140 (3 alertes au total). Preuves : `ATT-008`, `FOR-001`, `SOC-005-04`.
- ClamAV 1.4.3 sur les copies de quarantaine (SIFT) : 4 fichiers scannés, 1 infecté `Eicar-Test-Signature FOUND` ; YARA `eicar_test_file` confirmé ; SHA-256 recalculés = manifestes. Preuve : `FOR-006`, `FOR-001`.

### 2.6 Acquisition et analyse forensique sur copies

| Élément | Détail constaté | Preuve |
|---------|-----------------|--------|
| Acquisition Server | VM suspendue ; 2 disques + 2 Gio mémoire + nvram/vmx ; manifeste SHA-256 source=copie OK | `C:\Evidence\SecuCorp\Server-ceh-blue\reports\acquisition-20261226T230716Z.csv` (hors Git), EV-023 |
| Acquisition Kali | VM suspendue ; mêmes éléments ; manifeste SHA-256 source=copie OK | `C:\Evidence\SecuCorp\kali-ceh-blue\reports\acquisition-20261226T231025Z.csv` (hors Git), EV-024 |
| Intégrité quarantaine (SIFT) | SHA-256 des copies = manifeste source ; YARA `eicar_test_file` confirmé | `FOR-001` |
| Volatility 3 Server | Framework 2.28.2, ISF BTF du noyau 5.14.0-503.11.1.el9_5 : banners, 162 processus, sockets (nginx 80/443, sshd 22, wazuh-agentd → 10.10.0.10:1514), bash vide, 72 modules | `FOR-002` |
| Volatility 3 Kali | Framework 2.28.2, ISF Kali 7.2.15 reconstruit : banners, 223 processus, sockets (sshd 22 seulement), `linux.lsmod` en échec (limitation documentée) | `FOR-003` |
| Plaso (image disque Server) | 257 178 événements (File stat 134 987, Log 122 183) ; extraits incident : YARA_MATCH 5, `secure`/SSH, cron `/tmp/test.sh` (960), wtmp/btmp, 36 fichiers suspects ; CSV incident 59 lignes ; dates 1999 = artefact de décodage XFS/syslog (limite documentée) | `FOR-004` + `FOR-004_plaso_extrait_incident_20261230.csv` |
| Listing disque Server | Copie montée `ro,norecovery` (TSK 4.11.1 ne lit pas XFS) : webroot (`cmd.php`, `info.php`, `info2.php`, `web.php`, `test_shell.php`, `eicar_test.com` + SHA-256 + contenus), `authorized_keys`, comptes `louki`/`testuser_ceh`/`backdoor` (uid 1002), cron root `/tmp/test.sh`, vhost TLS | `FOR-005` |
| ClamAV + YARA | `Eicar-Test-Signature FOUND`, `eicar_test_file`, SHA-256 | `FOR-006` |

### 2.7 Documentation, livrables et dépôt

| Élément | État final |
|---------|-----------|
| Rapport L1 | `docs/04-Livrables/latex/main.tex` compilé (`main.pdf`) → `docs/04-Livrables/L1-rapport-incident-INC-2026-001.pdf`, 95 pages, 40 figures, annexes A à H, daté 2026-12-30 ; version Markdown `docs/04-Livrables/L1-rapport-incident.md` sans placeholder |
| Livrables L2 / L6 / L7 | `L2-doc-technique-siem.md`, `L6-fiches-tracabilite.md` (chaîne de traçabilité réelle, SHA-256, artefacts), `L7-plan-soutenance.md` (plan adossé aux preuves réelles) mis à jour au 2026-12-30 |
| Timeline et IoC | `forensics/evidence/Timeline-UTC.csv` (EV-001..EV-025), `forensics/evidence/IoC.csv` (IOC-101..IOC-109) |
| Calque ATT&CK | `05-Annexes/attck-navigator-layer-INC-2026-001.json` (11 techniques observées, 1 non détectée : T1046) |
| Captures | `captures/INDEX.md` : SOC-001..006, ATT-001..008, FOR-001..006, VM-001..006, REAL/ARCHI historiques ; aucune capture retouchée |
| Dépôt Git | `main` = `origin/main` ; aucun secret, aucune image disque/mémoire versionnée ; `captures/GUIDE-CAPTURES-RESTANTES.md` est une modification locale de l'opérateur non commitée |

---

## 3. Tâches restantes (registre)

| ID | Tâche | Statut |
|----|-------|--------|
| TR-00 | ✅ **Fait** (2026-12-25) : patch relu, validé et fusionné ; historique rechargé ensuite | - |
| TR-01 | ✅ **Fait** (2026-12-26) : Kali `10.10.0.40/24`, Server `10.10.0.5/24`, Metasploitable `10.10.0.20/24`, SIEM/SIFT en `/24`, wg0 supprimé, horloges resynchronisées | `ATT-001`, relevés SSH |
| TR-02 | ✅ **Fait** (2026-12-26/27) : mots de passe OS et authd rotés ; agents 001/002 révoqués, ré-enrôlés en 005/006 ; historique Git rechargé (force-push) ; résidu `refs/pull/1..3` documenté | `rotate_secrets.py` (hors dépôt) |
| TR-03 | ✅ **Fait** (2026-12-26) : règles/décodeur/listes/agent.conf/AR déployés, `wazuh-analysisd -t` OK, manager `active` ; corrections live documentées | `captures/SOC/soc-003` |
| TR-04 | ✅ **Fait** (2026-12-26) : snapshots `J0-reference` sur Server, Kali, Metasploitable2 avant toute attaque | `VM-006` |
| TR-05 | ✅ **Fait** (partiel assumé) : Server (005, linux-web, YARA 4.5.2 + AR) et SIFT (006, forensic) Active ; **Metasploitable2 sans agent** (aucun paquet 4.11.2 i386 — limitation documentée) | `soc-001`, `SOC-004` |
| TR-06 | ✅ **Fait** (2026-12-26) : règles testées avec `wazuh-logtest` (100120, 100101, 100103, 100110, 100131, 100134, 100140, 100202, 100203) puis validées en conditions réelles ; FIM validé en live ; listes CDB déclarées et déployées | `soc-002`, `soc-003`, `ATT-008` |
| TR-07 | ✅ **Fait** (2026-12-28/30) : captures du dashboard Wazuh (Endpoints : agents 005/006 actifs ; Threat Hunting : 100101, 100103, 100111/100203, 100140, 100137 ; MITRE ATT&CK), consoles VMware des 5 VM et analyses forensiques (Volatility, Plaso, TSK, ClamAV) | `SOC-004..006`, `VM-001..006`, `FOR-002..006`, `captures/INDEX.md` |
| TR-08 | ✅ **Fait** (2026-12-26) : nmap, hydra ×3, succès post-brute-force, SQLi, webshell+EICAR, persistance (compte/groupe/cron/authorized_keys), effacement `/var/log/secure` ; journal UTC `ATT-001..008` | `captures/SOC/` |
| TR-09 | ✅ **Fait** (2026-12-26/27) : Server + Kali suspendus et acquis (disques + `.vmem` 2 Gio chacun), manifestes SHA-256 OK ; analyse SIFT des artefacts de quarantaine | `C:\Evidence\SecuCorp\`, `FOR-001` |
| TR-10 | ✅ **Fait** (2026-12-27/30) : `Timeline-UTC.csv`, `IoC.csv` (IOC-101..109), listes CDB remplacées par les IoC réels, rapport L1 final (LaTeX + Markdown), L2/L6/L7 actualisés | `forensics/evidence/`, `docs/04-Livrables/` |
| TR-11 | ✅ **Fait** : push du dépôt rechargé puis des commits de remédiation, d'exécution live et de preuves ; branche `ceh-wazuh` distante supprimée | `git log`, `origin/main` |

---

## 4. Contraintes et règles

| Règle | Détail |
|-------|--------|
| Pas d'ARTEX | Aucune opération sur une VM nommée ou liée à ARTEX ; les scripts refusent ces chemins |
| Clones liés uniquement | Jamais les VM sources |
| Réseau Host-Only `10.10.0.0/24` | VMnet10, isolé ; pas de sortie Internet hors fenêtre d'installation tracée |
| RAM hôte 16 Go max | Démarrage par phases ; ne jamais allumer Kali et SIFT simultanément |
| Aucun secret committé | Mots de passe, clés, `.vmdk`/`.vmem` exclus du dépôt ; secrets via coffre/variables d'environnement |
| Horodatage UTC | ISO 8601 UTC dans tous les livrables |
| Preuves | Copies uniquement, SHA-256 avant/après, registre de traçabilité |
| Accord explicite | Aucune action sur les VM ni push sans validation de l'utilisateur |

---

*Document mis à jour le 2026-12-30 — statut : toutes les exigences EX-01 à EX-10 et les tâches TR-00 à TR-11 sont satisfaites et prouvées ; limites résiduelles documentées dans `captures/INDEX.md` §5 et dans le rapport L1.*
