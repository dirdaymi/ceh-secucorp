# Index des captures — SecuCorp CEH Blue Team (INC-2026-001)

> [!note] Mise à jour du 2026-12-27 : la simulation contrôlée (P3) et l'acquisition (P4) ont été exécutées réellement. Les preuves sont réparties dans `captures/SOC/` (détection), `captures/FORENSIC/` (analyse sur copies) et `C:\Evidence\SecuCorp\` (acquisitions brutes, hors Git). Les relevés du 2026-12-25 (`captures/REAL/`, `captures/ARCHI/`) sont conservés en annexe historique — voir le tableau de requalification plus bas.

> [!tip] Captures restantes (dashboard, consoles VM, Volatility/Plaso/TSK)
> Procédure, emplacement et **nommage normalisé** de chaque capture encore attendue :
> voir **`captures/GUIDE-CAPTURES-RESTANTES.md`**.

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

## 2. Preuves forensiques (2026-12-26/27) — `captures/FORENSIC/` et `C:\Evidence\SecuCorp\`

| ID | Emplacement | Contenu vérifié | État |
|----|-------------|-----------------|------|
| FOR-001 | `FORENSIC/FOR-001_analyse_sift_copies_quarantaine_20261227.txt` | SIFT : vérification d'intégrité (SHA-256 copies = manifeste source), scan YARA des copies de quarantaine (**eicar_test_file** confirmé), contenu des artefacts, journal AR, lignes `YARA_MATCH` | ✅ réel |
| ACQ-001 | `C:\Evidence\SecuCorp\Server-ceh-blue\` (hors Git) | Acquisition Server-ceh-blue : 2 disques + 2 Go de mémoire (.vmem/.vmss) + nvram/vmx ; manifeste `acquisition-20261226T230716Z.csv` (SHA-256 source=copie, statut OK) | ✅ réel |
| ACQ-002 | `C:\Evidence\SecuCorp\kali-ceh-blue\` (hors Git) | Acquisition kali-ceh-blue : idem ; manifeste `acquisition-20261226T231025Z.csv` | ✅ réel |
| SNAP-001 | vmrun `listSnapshots` | Snapshots **`J0-reference`** pris sur Server, Kali et Metasploitable2 **avant** la simulation | ✅ réel |

## 3. Relevés historiques du 2026-12-25 (`captures/REAL/`, `captures/ARCHI/`)

| ID | Fichier | Contenu réel | État |
|----|---------|--------------|------|
| CAP-001/002 | `REAL/siem_*.png` | Écran de login texte Ubuntu (tty1), doublons | ⚠️ annexe |
| CAP-003 | `REAL/siem_dashboard_*.png` | 5 Ko non exploitables (pas le dashboard) | ❌ inutilisable |
| CAP-004/005 | `REAL/kali_*.png` | Écran de login Kali SDDM | ⚠️ annexe |
| CAP-006/007 | `REAL/sift_*.png` | PNG 1×1 | ❌ inutilisable |
| CAP-008/009 | `REAL/siem_*_*.txt` | Wazuh v4.11.2, services actifs, 2 agents d'origine (001/002 — clés depuis révoquées) | ✅ sortie réelle (historique) |
| CAP-010 | `ARCHI/architecture_reseau_20261225.txt` | Relevé d'architecture du 2026-12-25 | ✅ relevé réel |

## 4. Ce qui reste à produire

1. Capture d'écran du **dashboard** Wazuh (navigateur) : agents actifs et alertes — nécessite une session graphique (non automatisable ici).
2. Analyse mémoire Volatility 3 des `.vmem` acquis (post-traitement long, non réalisé dans cette session).
3. Timeline Plaso/TSK sur les images disque acquises (les deltas de clones liés exigent la chaîne de parents complète pour un montage propre).
