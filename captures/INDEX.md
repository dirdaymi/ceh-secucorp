# Index des captures — SecuCorp CEH Blue Team (INC-2026-001)

> [!note] Mise à jour du 2026-12-27 : la simulation contrôlée (P3) et l'acquisition (P4) ont été exécutées réellement. Les preuves sont réparties dans `captures/SOC/` (détection), `captures/FORENSIC/` (analyse sur copies) et `C:\Evidence\SecuCorp\` (acquisitions brutes, hors Git). Les relevés du 2026-12-25 (`captures/REAL/`, `captures/ARCHI/`) sont conservés en annexe historique — voir le tableau de requalification plus bas.
>
> [!note] Mise à jour du 2026-12-30 : captures du dashboard Wazuh (SOC-004..006), consoles VMware (VM-001..006) et analyses forensiques sur copies (FOR-002..006 : Volatility 3, Plaso, TSK, ClamAV) ajoutées. Toutes les captures listées dans `captures/GUIDE-CAPTURES-RESTANTES.md` sont désormais produites ; les limites sont inchangées ci-dessous.

## 1. Preuves de la simulation (2026-12-26/27) — `captures/SOC/`

| ID | Fichier | Contenu vérifié | État |
|----|---------|-----------------|------|
| SOC-001 | `SOC/soc-001_agents_actifs_20261226.txt` | `agent_control -l` : agents **005 `server`** et **006 `sift`** `Active` après rotation des clés ; groupes `linux-web` (1) / `forensic` (1) | ✅ réel |
| SOC-002 | `SOC/soc-002_wazuh-logtest_20261226.txt` | Validation `wazuh-logtest` : 100120, 100101 (corrélation), 100103, 100110, 100131, 100134, 100140, 100202, 100203 | ✅ réel |
| SOC-003 | `SOC/soc-003_regles_deployees_20261226.txt` | Règleset déployé (fichiers, listes CDB compilées, bloc Active Response) | ✅ réel |
| ATT-001 | `SOC/ATT-001_recon_nmap_20261226.txt` | nmap -sV : Server (22 OpenSSH 8.7, 443 nginx 1.20.1) et Metasploitable2 (21 vsftpd 2.3.4, etc.) | ✅ réel |
| ATT-002 | `SOC/ATT-002_brute_force_ssh_hydra_20261226.txt` | hydra 10 essais SSH (fenêtre avant resync horloge) | ✅ réel |
| ATT-002b/c | `SOC/ATT-002b…` / `ATT-002c…` | Rejeux après resynchronisation ; corrélation **100101** déclenchée (2×) | ✅ réel |
| ATT-003/004 | `SOC/ATT-003…` / `ATT-004…` | Connexion SSH réussie après brute force → **100103** (niveau 13, mail) | ✅ réel |
| ATT-005 | `SOC/ATT-005_persistance_web_ioc_20261226.txt` | useradd backdoor (**100131**), gpasswd wheel (**100139**), crontab (**100134**), authorized_keys (**100136**), dépôt webshell+EICAR, SQLi (**100110**), empreintes SHA-256 des dépôts | ✅ réel |
| ATT-006/007 | `SOC/ATT-006…` / `ATT-007…` | Retriggers FIM/listes IoC : **100201** (IP), **100202** (hash), **100203** (nom webshell) | ✅ réel |
| ATT-008 | `SOC/ATT-008_synthese_alertes_1001xx-1002xx_20261226.txt` | Synthèse finale des compteurs d'alertes (toutes les règles 1001xx/1002xx tirées) + quarantaine AR + journal AR + lignes `YARA_MATCH` | ✅ réel |
| SOC-004 | `SOC/SOC-004_dashboard_agents_20261228.png` | Dashboard Wazuh « Endpoints » : **Agents (2)** — 005 `server` (10.10.0.5, AlmaLinux 9.5, `linux-web`, v4.11.2) et 006 `sift` (10.10.0.11, Ubuntu 24.04.4 LTS, `forensic`, v4.11.2) `active` ; 2 actifs, 0 déconnecté | ✅ réel |
| SOC-005 | `SOC/SOC-005_dashboard_alertes-01…-05_20261228.png` | Threat Hunting / Events, `manager.name: siem` : **-01** `rule.id: 100101` (2 hits, brute force SSH) ; **-02** `rule.id: 100103` ; **-03** `rule.id: 100111 or 100203` (webshell) ; **-04** `rule.id: 100140` (3 hits, YARA/AR) ; **-05** `rule.id: 100137` (effacement de journal) | ✅ réel |
| SOC-006 | `SOC/SOC-006_dashboard_mitre_20261228.png` | Module **MITRE ATT&CK** : évolution des alertes, top tactiques, techniques par agent (`server`, `siem`, `sift`) sur la fenêtre 26→28/12 | ✅ réel |

## 2. Preuves forensiques (2026-12-26/27) — `captures/FORENSIC/` et `C:\Evidence\SecuCorp\`

| ID | Emplacement | Contenu vérifié | État |
|----|-------------|-----------------|------|
| FOR-001 | `FORENSIC/FOR-001_analyse_sift_copies_quarantaine_20261227.txt` | SIFT : vérification d'intégrité (SHA-256 copies = manifeste source), scan YARA des copies de quarantaine (**eicar_test_file** confirmé), contenu des artefacts, journal AR, lignes `YARA_MATCH` | ✅ réel |
| ACQ-001 | `C:\Evidence\SecuCorp\Server-ceh-blue\` (hors Git) | Acquisition Server-ceh-blue : 2 disques + 2 Go de mémoire (.vmem/.vmss) + nvram/vmx ; manifeste `acquisition-20261226T230716Z.csv` (SHA-256 source=copie, statut OK) | ✅ réel |
| ACQ-002 | `C:\Evidence\SecuCorp\kali-ceh-blue\` (hors Git) | Acquisition kali-ceh-blue : idem ; manifeste `acquisition-20261226T231025Z.csv` | ✅ réel |
| SNAP-001 | vmrun `listSnapshots` | Snapshots **`J0-reference`** pris sur Server, Kali et Metasploitable2 **avant** la simulation | ✅ réel |
| FOR-002 | `FORENSIC/FOR-002_volatility_server_20261230.txt` | Volatility 3 (framework 2.28.2) sur `Server-ceh-blue-fe3591f9.vmem` (SHA-256 en tête) : banners (Linux 5.14.0-503.11.1.el9_5), pslist (162), pstree, sockstat (283 ; nginx 80/443, sshd 22, wazuh-agentd 10.10.0.5→10.10.0.10:1514), `linux.bash` (vide), `linux.lsmod` (72) | ✅ réel |
| FOR-003 | `FORENSIC/FOR-003_volatility_kali_20261230.txt` | Volatility 3 (framework 2.28.2) sur `kali-ceh-blue-e565f303.vmem` : banners (Kali 7.2.15), pslist (223), pstree, sockstat (480 ; sshd 22 seulement), bash (vide), `linux.lsmod` en échec (ISF reconstruit sans type `taint_flag`) — limitation outil documentée | ✅ réel |
| FOR-004 | `FORENSIC/FOR-004_plaso_timeline_20261230.txt` + `FOR-004_plaso_extrait_incident_20261230.csv` | Plaso 20260119 sur l'image disque Server : 257 178 événements (File stat 134 987, Log File 120 930, UTMP 1 238, vsftpd 6, SSH 2) ; extraits YARA_MATCH (5), `/var/log/secure`+SSH, cron `/tmp/test.sh` (960), wtmp/btmp, fichiers suspects (36) ; CSV incident 59 lignes. Dates XFS/syslog en 1999 = artefact de décodage (limites détaillées dans le fichier). Sortie complète 107 Mo conservée sur SIFT (hors Git) | ✅ réel |
| FOR-005 | `FORENSIC/FOR-005_tsk_webroot_20261230.txt` | Listing webroot nginx sur copie montée ro (TSK 4.11.1 ne lit pas XFS) : `cmd.php`, `info.php`, `info2.php`, `web.php`, `test_shell.php`, `eicar_test.com` (SHA-256 + contenus PHP) ; `/root/.ssh/authorized_keys` ; comptes `louki` (1000), `testuser_ceh` (1001), `backdoor` (1002) ; cron root `*/5 * * * * /tmp/test.sh` ; `/home/*` ; vhost TLS `secure.conf` | ✅ réel |
| FOR-006 | `FORENSIC/FOR-006_clamscan_20261230.txt` | ClamAV 1.4.3 sur les quarantaines SIFT : `Eicar-Test-Signature FOUND` ; rappel YARA `eicar_test_file` | ✅ réel |

## 3. Consoles VMware et états des VM (2026-12-28/30) — `captures/VM/`

| ID | Fichier | Contenu vérifié | État |
|----|---------|-----------------|------|
| VM-001 | `VM/VM-001_sift_console_20261228.png` | Console SIFT : bureau SIFT Workstation, terminal ouvert, horloge « Dec 28 23:16 » | ✅ réel |
| VM-002 | `VM/VM-002_siem_console_20261228.png` | Console SIEM : tty1 `Ubuntu 24.04.5 LTS siem tty1` / `siem login:` | ✅ réel |
| VM-003 | `VM/VM-003_metasploitable2_console_20261230.png` | Console Metasploitable2 (après redémarrage invité, console noire au 1er boot) : séquence de boot et invite `metasploitable login:` | ✅ réel |
| VM-004 | `VM/VM-004_server_console_20261230.png` | Console Server : `AlmaLinux 9.5 (Teal Serval)` noyau 5.14.0-503.11.1.el9_5, `server login:` | ✅ réel |
| VM-005 | `VM/VM-005_kali_console_20261230.png` | Console Kali : écran de login **SDDM** `kali-ceh-blue`, horloge « 30 déc. 03:53 » (pas de session graphique ouverte : identifiants utilisateur Kali hors dépôt, sshd clé uniquement) | ✅ réel |
| VM-006 | `VM/VM-006_etats_snapshots_20261230.txt` | `vmrun list` (3 VM allumées à 02:17 UTC : siem, sift, Server) + `listSnapshots` des 5 VM : `J0-reference` sur Server, Kali et Metasploitable2 ; aucun snapshot sur siem/sift | ✅ réel |

## 4. Relevés historiques du 2026-12-25 (`captures/REAL/`, `captures/ARCHI/`)

| ID | Fichier | Contenu réel | État |
|----|---------|--------------|------|
| CAP-001/002 | `REAL/siem_*.png` | Écran de login texte Ubuntu (tty1), doublons | ⚠️ annexe |
| CAP-003 | `REAL/siem_dashboard_*.png` | 5 Ko non exploitables (pas le dashboard) | ❌ inutilisable |
| CAP-004/005 | `REAL/kali_*.png` | Écran de login Kali SDDM | ⚠️ annexe |
| CAP-006/007 | `REAL/sift_*.png` | PNG 1×1 | ❌ inutilisable |
| CAP-008/009 | `REAL/siem_*_*.txt` | Wazuh v4.11.2, services actifs, 2 agents d'origine (001/002 — clés depuis révoquées) | ✅ sortie réelle (historique) |
| CAP-010 | `ARCHI/architecture_reseau_20261225.txt` | Relevé d'architecture du 2026-12-25 | ✅ relevé réel |

## 5. Limites connues (inchangées)

1. **VM-005** : la console Kali est capturée à l'écran de login SDDM ; l'ouverture de session utiliserait un mot de passe utilisateur Kali hors dépôt (non accessible à la session d'audit). La preuve d'activité Kali reste les captures d'attaque `ATT-*` et l'analyse mémoire FOR-003.
2. **FOR-003** : `linux.lsmod` échoue avec l'ISF Kali reconstruit (`StructType has no attribute: symbol_table_name1!taint_flag.module`) — limitation documentée, sans incidence sur pslist/pstree/sockstat.
3. **FOR-004** : les dates 1999 de certains événements (XFS bigtime et journaux syslog sans année) sont un artefact de décodage Plaso ; l'ordre relatif est conservé et les dates de référence sont celles de FOR-005 / ATT-008 (2026-12-26).
4. **FOR-005** : TSK 4.11.1 (`fls`) ne prend pas en charge XFS ; le listing a été fait sur la copie montée en lecture seule (`ro,norecovery`).
5. **FOR-002/FOR-003/FOR-004** : les images sources (`.vmem`, disques convertis, `.plaso`, CSV complet 107 Mo) restent hors Git sur SIFT ; seuls les rapports texte et l'extrait CSV incident sont commités.
