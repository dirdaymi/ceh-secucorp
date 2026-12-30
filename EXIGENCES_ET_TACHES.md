# Exigences, tâches réalisées et tâches restantes — Projet CEH Blue Team Wazuh (INC-2026-001)

Projet : SecuCorp — CEH Blue Team / Défensif — Plateforme centrale Wazuh  
Incident : INC-2026-001  
Auteur : Abdel-hamid Mahamat LOUKI — Prof. Khalid Elfahsi  
Année universitaire : 2026-2027 (Semestre 9)  
Dépôt GitHub : `https://github.com/dirdaymi/ceh-secucorp` (état audité : branche `main` `52b8765`, branche `ceh-wazuh` `9805e46`)

> [!warning] Mise à jour du 2026-12-25 — document remis en conformité avec les preuves
> La version précédente de ce fichier déclarait « réalisés » le SOC, les 8 règles, les preuves forensiques, le rapport 30 pages et le push. L'audit du dépôt et le relevé en lecture seule des clones montrent que **seuls le déploiement Wazuh, la déclaration de 2 agents et des fichiers de test SIFT sont établis**. Tout le reste est soit corrigé dans le dépôt (sans déploiement), soit non fait. Détail : `AUDIT-REMEDIATION-2026-12-25.md`.

---

## 1. Exigences du projet — statut réel

| ID | Exigence | Statut réel | Preuve ou motif |
|----|----------|-------------|-----------------|
| EX-01 | Déployer un SOC défensif fonctionnel sous Wazuh | 🟡 Partiel | Wazuh v4.11.2 installé, 4 services `active`, ports 1514/1515/443/55000 en écoute sur `10.10.0.10` (sortie terminal `captures/REAL/siem_terminal_20261225_093326.txt`). « Fonctionnel » non démontré : aucune alerte réelle, aucun tableau de bord capturé |
| EX-02 | Enrôler des agents Wazuh sur les machines cibles | 🔴 Non fait (déclaration seule) | 2 agents déclarés sur le Manager : ID 001 `server` (groupe `linux-web`), ID 002 `sift` (groupe `forensic`), IP `any`. Aucune activation prouvée sur les cibles |
| EX-03 | Détecter des intrusions (phases CEH) | 🔴 Non démontré | Règles réécrites dans le dépôt (23 règles, IDs 100101–100140, plage 100100–100199) mais non déployées ni testées sur le Manager ; aucune alerte |
| EX-04 | Détecter des attaques (méthodologie CEH) | 🔴 Non démontré | Idem EX-03. Les règles Windows/Sysmon ne peuvent pas se déclencher (aucune VM Windows) |
| EX-05 | Détecter des malwares (YARA, ClamAV) | 🟡 Partiel | YARA et ClamAV exécutés sur SIFT sur 5 fichiers de **test** (0 détection ClamAV attendue pour ces échantillons inoffensifs). Aucune détection sur trafic ou fichier réel |
| EX-06 | Corréler et alerter | 🔴 Non démontré | Règles de corrélation (`if_matched_sid` + `frequency`/`timeframe` + `same_srcip`) réécrites ; jamais exécutées |
| EX-07 | Documenter l'incident | 🔴 Non fait | `docs/04-Livrables/latex/main.tex` et son PDF sont un **brouillon d'état d'avancement** ; aucun incident réel n'a eu lieu |
| EX-08 | Preuves forensiques (SHA-256, timeline UTC, IoC) | 🔴 Non fait (hors fichiers de test) | `C:\Evidence\SecuCorp` ne contient que 3 dossiers vides. Seuls existent 5 SHA-256 de fichiers de test SIFT (reconnaissables dans `forensics/evidence/IoC.csv`). La timeline EV-001..EV-025 était incohérente et a été retirée |
| EX-09 | Captures d'écran à chaque étape | 🔴 Insuffisant | Captures `REAL/` = écrans de login texte (SIEM tty1, Kali SDDM), doublons octet pour octet, PNG 1×1 pour SIFT, fichier dashboard de 5 Ko inexploitable. Aucune capture de dashboard ni d'alerte |
| EX-10 | Pousser sur GitHub | 🟡 Partiel / à ne pas refaire tel quel | Les branches publiques existent, mais elles contiennent aussi des secrets (clés d'agents, mots de passe) et des documents contradictoires. Aucun push de la remédiation n'a été fait |

Légende : ✅ établi par une preuve vérifiable · 🟡 partiel · 🔴 non fait ou non démontré.

---

## 2. Tâches réalisées (avec preuve)

### 2.1 Infrastructure et clones (vérifié en lecture seule le 2026-12-25)

| Tâche | Détail constaté | Preuve |
|-------|-----------------|--------|
| Clonage lié des VM sources | 5 clones `-ceh-blue` présents dans `C:\Users\amlou\Documents\Virtual Machines\SecuCorp-Clones\` | `vmrun list`, inspection `.vmx` |
| Réseau Host-Only | VMnet10 (`ethernet0.connectionType = "custom"`) ; IP observées `10.10.0.10`, `10.10.0.11`, `172.16.1.223` | `vmrun getGuestIPAddress` |
| Déploiement Wazuh Manager | Wazuh v4.11.2 sur `siem-secucorp-ceh-blue` | `manage_agents -V` dans `captures/REAL/siem_terminal_20261225_093326.txt` |
| Services Wazuh actifs | `wazuh-manager`, `wazuh-indexer`, `wazuh-dashboard`, `filebeat` : 4 × `active` | `captures/REAL/siem_wazuh_status_20261225_095300.txt` |
| Ports Wazuh en écoute | 1514, 1515, 443, 55000 | `ss -tlnp` dans le même fichier |

### 2.2 Agents Wazuh

| Tâche | Détail constaté | Preuve |
|-------|-----------------|--------|
| Groupes d'agents | `linux-web` et `forensic` (le groupe `windows-srv` n'a pas lieu d'être sans VM Windows) | `agent_groups -l` (à re-vérifier sur le Manager) |
| Agent déclaré ID 001 | `server`, groupe `linux-web`, IP `any` | `manage_agents -l` dans `captures/REAL/siem_terminal_20261225_093326.txt` |
| Agent déclaré ID 002 | `sift`, groupe `forensic`, IP `any` | idem |
| Clés d'agents | ⚠️ L'ancien fichier `forensics/evidence/agent_keys.csv` exposait les clés : **retiré du dépôt** ; rotation obligatoire des clés | Voir `AUDIT-REMEDIATION-2026-12-25.md` |

### 2.3 Règles de détection (réécrites, non déployées)

Fichiers : `siem/rules/secucorp_rules.xml` (23 règles, IDs `100101–100140`) et `siem/rules/secucorp_ioc_rules.xml` (4 règles IoC, `100201–100204`). Les identifiants sont uniques ; la syntaxe XML est valide.

| Famille | Règles | MITRE (exemples) | Parent corrigé |
|---------|--------|------------------|----------------|
| Brute force SSH / Windows | 100101, 100102, 100103, 100120, 100121, 100130 | T1110.001, T1110.003, T1078 | 5710/5716/5715/60105/60106 |
| Comptes Linux / Windows | 100104, 100105, 100131, 100139 | T1136.001, T1136.002, T1098 | 5902, 2960/2961, 60109, 60113 |
| Reconnaissance / PowerShell (Windows inactif) | 100106, 100107, 100108, 100132 | T1059.001, T1027, T1033 | 91802, 61603 |
| Persistance | 100109, 100133, 100134, 100136 | T1543.003, T1053.005, T1053.003, T1098.004 | 61138, 60228, 2832/2833, FIM 550/554 |
| Web | 100110, 100111 | T1190, T1505.003 | 31100 + `<url>`, FIM 554 |
| Effacement de traces | 100112, 100137 | T1070.001 | 60117, FIM 553 |
| YARA (Active Response) | 100140 | T1204.002 | décodeur `secucorp-yara-ar` |
| IoC | 100201–100204 | T1071, T1505.003, T1053.005 | listes CDB, champ `sha256` |

> [!note] Ce qui n'est **pas** une détection
> La « D12 volume sortant anormal » citée dans les anciens documents **n'existe pas** depuis la réécriture (aucune télémétrie réseau Zeek/Suricata dans le lab). Les règles Windows/Sysmon sont présentes pour une extension future mais restent inactives ici. Les règles n'ont été validées ni par `wazuh-analysisd -t` ni par `wazuh-logtest`.

### 2.4 Fichiers de test et empreintes (SIFT)

5 fichiers de test ont été créés sur SIFT. Leurs SHA-256 sont cohérents entre les documents ; ce sont **des indicateurs de test, pas des preuves d'incident**. L'emplacement de stockage annoncé (`C:\Evidence\SecuCorp\original\`) est vide au 2026-12-25 : l'existence des originaux sur SIFT n'a pas été re-vérifiée.

| Fichier de test (SIFT) | SHA-256 |
|------------------------|---------|
| `EICAR_test.com` | `fe42dcc3454c3193434b4ee6029c9b898d8f48765b3fc547ac38c009b91a3b8a` |
| `webshell_test.php` | `70f04c5346d3cd402f8f2b42e93fcf48e96a4780f5bd1cc9a58c01356d6a9f18` |
| `reverse_shell_test.sh` | `4a27ff8b0cc4eb1f75d799da2db491024acf696e216582fc9c67eb5e8c76f7bc` |
| `cron_test.txt` | `a4b1c786973417ffc15d1bcdc939016c1162f1b50358a1e8def8b9dee764312a` |
| `authorized_keys_test.txt` | `9a16d17beaba38a952c684c9619331c758a31c4e791bec5bdae754b190631fe3` |

YARA : règles `forensics/rules/secucorp_malware.yar` (EICAR, webshell, reverse shell). ClamAV : 5 fichiers scannés, 0 infecté (résultat attendu pour ces tests inoffensifs). Ces résultats sont **des tests d'outillage**, pas une détection d'incident.

### 2.5 Captures et documentation

| Élément | État réel |
|---------|-----------|
| `captures/REAL/siem_20261225_093105.png` et `siem_terminal_20261225_094945.png` | Écran de login texte Ubuntu (tty1), identiques octet pour octet |
| `captures/REAL/siem_dashboard_20261225_094945.png` | 5 Ko, non exploitable (pas un dashboard) |
| `captures/REAL/sift_*.png` | PNG 1×1 pixel (69 octets), identiques |
| `captures/REAL/kali_*.png` | Écran de login Kali (SDDM), identiques à 5 octets près, pas une attaque |
| `captures/REAL/siem_terminal_*.txt`, `siem_wazuh_status_*.txt` | Sorties texte réelles Wazuh v4.11.2 (services, ports, 2 agents déclarés) |
| Fichiers annoncés absents | `sift_terminal*.txt`, `server_terminal*.txt`, `captures/FORENSIC/`, `captures/SOC/`, `captures/VM/`, `captures/SIEM/*.md` |
| Rapport L1 | Ancien PDF 30 pages retiré (contenu fictif) ; remplacé par un brouillon d'état d'avancement non validé |

---

## 3. Tâches restantes (à valider avant toute exécution live)

| ID | Tâche | Prérequis / remarque |
|----|-------|----------------------|
| TR-00 | ✅ **Fait** (2026-12-25) : patch relu, validé et fusionné ; historique rechargé ensuite | - |
| TR-01 | ✅ **Fait** (2026-12-26) : Kali `10.10.0.40/24` (carte parasite retirée, `ethernet0.present` ajouté, sshd activé hors ligne), Server `10.10.0.5/24` (2e carte retirée), Metasploitable `10.10.0.20/24` (config statique hors ligne), SIEM/SIFT en `/24`, wg0 du SIEM supprimé, horloges resynchronisées | Captures `ATT-001`, relevés SSH |
| TR-02 | ✅ **Fait** (2026-12-26/27) : mots de passe OS (SIEM/Server/SIFT) et authd rotés ; agents 001/002 révoqués, ré-enrôlés en 005/006 ; historique Git rechargé (force-push) ; résidu `refs/pull/1..3` documenté | `rotate_secrets.py` (hors dépôt) |
| TR-03 | ✅ **Fait** (2026-12-26) : règles/décodeur/listes/agent.conf/AR déployés, `wazuh-analysisd -t` OK, manager `active` ; corrections live documentées (100120→5760, webroot nginx, CDB LF, etc/lists 770, ar.conf) | `captures/SOC/soc-003` |
| TR-04 | ✅ **Fait** (2026-12-26) : snapshots `J0-reference` sur Server, Kali, Metasploitable2 avant toute attaque | `vmrun listSnapshots` |
| TR-05 | ✅ **Fait** (partiel, assumé) : Server (005, linux-web, YARA 4.5.2 + AR) et SIFT (006, forensic) Active ; **Metasploitable2 sans agent** (aucun paquet 4.11.2 i386 — limitation documentée) | `captures/SOC/soc-001` |
| TR-06 | Tester chaque règle avec `wazuh-logtest` et des entrées contrôlées ; corriger faux positifs/négatifs | Inclut les listes CDB déclarées dans `<ruleset>` d'`ossec.conf` |
| TR-07 | ✅ **Fait** (2026-12-28/30) : captures du dashboard Wazuh (Endpoints : agents 005/006 actifs ; Threat Hunting : 100101, 100103, 100111/100203, 100140, 100137 ; MITRE ATT&CK), consoles VMware des 5 VM et analyses forensiques (Volatility, Plaso, TSK, ClamAV) | `captures/SOC/SOC-004..006`, `captures/VM/VM-001..006`, `captures/FORENSIC/FOR-002..006`, `captures/INDEX.md` |
| TR-08 | ✅ **Fait** (2026-12-26) : nmap, hydra ×3, succès post-brute-force, SQLi, webshell+EICAR, persistance (compte/groupe/cron/authorized_keys), effacement `/var/log/secure` ; journal UTC `ATT-001..008` | `captures/SOC/` |
| TR-09 | ✅ **Fait** (2026-12-26/27) : Server + Kali suspendus et acquisis (disques + .vmem 2 Go chacun), manifestes SHA-256 OK ; analyse SIFT des artefacts de quarantaine (intégrité + YARA `eicar_test_file`) | `C:\Evidence\SecuCorp\`, `captures/FORENSIC/FOR-001` |
| TR-10 | ✅ **Fait** (2026-12-27) : `Timeline-UTC.csv` (EV-001..025 réels), `IoC.csv` (IOC-101..106 réels), listes CDB remplacées par les IoC réels, rapport L1 final (LaTeX) | `forensics/evidence/`, `docs/04-Livrables/` |
| TR-11 | ✅ **Fait** : push du dépôt rechargé puis des commits de remédiation/live ; branche `ceh-wazuh` distante supprimée | `git ls-remote` |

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

*Document mis à jour le 2026-12-25 — statut : dépôt remis en conformité, exécution live non commencée.*
