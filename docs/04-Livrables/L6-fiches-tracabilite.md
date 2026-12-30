# L6 — Fiches de chaîne de traçabilité et empreintes SHA-256

**Incident :** INC-2026-001 — simulation contrôlée des 2026-12-26/27  
**Date du registre :** 2026-12-30 (UTC) — version finale  
**Périmètre :** acquisitions Server et Kali, artefacts en quarantaine, copies analysées sur SIFT ; images brutes conservées **hors Git** sous `C:\Evidence\SecuCorp\` et `~/evidence/` sur SIFT.

> [!note] Statut
> Le registre de chaîne de traçabilité est constitué pour l'incident réel INC-2026-001 : acquisitions disque + mémoire avec manifestes SHA-256 source = copie, intégrité des copies de quarantaine revérifiée avant analyse, empreintes des artefacts et sorties d'outils conservées. Les images volumineuses (`.vmdk`, `.raw`, `.vmem`, `.plaso`, CSV complet) sont exclues de Git conformément à `.gitignore`.

---

## 1. Fiches d'acquisition

| Réf. | Machine | Contenu acquis | Manifeste SHA-256 | Vérification | Preuve |
|------|---------|----------------|-------------------|--------------|--------|
| ACQ-001 | `Server-ceh-blue` (VM suspendue le 2026-12-26T23:07:16Z) | 2 disques (`AlmaLinux-cl2-000001.vmdk` + chaîne, `AlmaLinux-cl2-000000.vmdk`) + mémoire 2 Gio (`.vmem`/`.vmss`) + nvram + vmx | `C:\Evidence\SecuCorp\Server-ceh-blue\reports\acquisition-20261226T230716Z.csv` | SHA-256 source = copie : **OK** (reports) | EV-023, `AUDIT-REMEDIATION-2026-12-25.md` §8.5 |
| ACQ-002 | `kali-ceh-blue` (VM suspendue le 2026-12-26T23:10:25Z) | idem : disques + mémoire 2 Gio (`.vmem`/`.vmss`) + nvram + vmx | `C:\Evidence\SecuCorp\kali-ceh-blue\reports\acquisition-20261226T231025Z.csv` | SHA-256 source = copie : **OK** | EV-024, `AUDIT` §8.5 |
| ACQ-003 | Quarantaine AR copiée du Server vers SIFT | 4 fichiers `.quarantined` (`/tmp/forensics-bundle/quarantine/`) | Manifeste source recopié dans `FOR-001` | SHA-256 copies = manifeste source : **OK** | EV-025, `captures/FORENSIC/FOR-001` |

Empreinte de l'image mémoire du Server (identifiée dans `FOR-002`) :
`31dcba34b03a591a8cddb3c8935ef09af7456cb556cf727916813c4ddcfe2e54`
(`Server-ceh-blue-fe3591f9.vmem`, 2 Gio). L'image mémoire Kali (`kali-ceh-blue-e565f303.vmem`) a été vérifiée sur SIFT contre le manifeste d'acquisition (`sha256sum OK`, `FOR-003`).

---

## 2. Registre des preuves de l'incident (EV-001 à EV-025)

Source : `forensics/evidence/Timeline-UTC.csv`. Toutes les preuves sont `verifie` et horodatées en UTC (Manager Wazuh).

| Réf. | Horodatage UTC | Fait | Preuve associée |
|------|----------------|------|-----------------|
| EV-001 | 2026-12-26T04:27:14Z | Reconnaissance nmap | `captures/SOC/ATT-001_recon_nmap_20261226.txt` |
| EV-002 | 2026-12-26T05:08:35Z | Brute force SSH #1 (avant resynchronisation) | `ATT-002_brute_force_ssh_hydra_20261226.txt` |
| EV-003 | 2026-12-26T06:19:10Z | Resynchronisation horloge Server | journal opérateur |
| EV-004 | 2026-12-26T06:28:10Z | Brute force SSH #2 | `ATT-002b_brute_force_ssh_rejeu_20261226.txt` |
| EV-005 | 2026-12-26T08:09:41Z | 100120 ×18 (échecs SSH) | `alerts.json`, `ATT-002c` |
| EV-006 | 2026-12-26T08:09:45Z | 100101 ×2 (corrélation) | `alerts.json`, `ATT-002c` |
| EV-007 | 2026-12-26T09:29:36Z | 100103 succès SSH après brute force | `alerts.json`, `ATT-004` |
| EV-008 | 2026-12-26T10:09:52Z | SQLi 100110 | `ATT-005`, `nginx/access.log` |
| EV-009 | 2026-12-26T10:43:24Z | 100131 création `backdoor` | `ATT-005`, `alerts.json` |
| EV-010 | 2026-12-26T10:43:25Z | 100139 ajout wheel | `ATT-005`, `alerts.json` |
| EV-011 | 2026-12-26T10:43:26Z | 100134 crontab | `ATT-005`, `alerts.json` |
| EV-012 | 2026-12-26T10:43:26Z | 100136 `authorized_keys` | `ATT-005`, `alerts.json`, `FOR-005` |
| EV-013 | 2026-12-26T10:43:27Z | Dépôt `test_shell.php` + `eicar_test.com` | `ATT-005`, `FOR-005` |
| EV-014 | 2026-12-26T16:33:11Z | Retrigger SQLi 100110 | `ATT-006` |
| EV-015 | 2026-12-26T19:16:06Z | 100202 IoC hash | `ATT-006/007` |
| EV-016 | 2026-12-26T20:43:33Z | 100203 IoC nom | `alerts.json` |
| EV-017 | 2026-12-26T21:24:27Z | AR YARA quarantaine `cmd.php` | journal AR Server, `ATT-008`, `FOR-001` |
| EV-018 | 2026-12-26T21:44:56Z | AR YARA quarantaine `cmd.php` (variante) | journal AR Server, `ATT-008` |
| EV-019 | 2026-12-26T21:35:28Z | 100140 `YARA_MATCH` | `alerts.json`, `FOR-001` |
| EV-020 | 2026-12-26T22:34:35Z | 100111 `info2.php` | `alerts.json`, `FOR-005` |
| EV-021 | 2026-12-26T22:43:56Z | 100137 effacement `/var/log/secure` | `alerts.json`, `ATT-008` |
| EV-022 | 2026-12-26T23:07:20Z | AR YARA `eicar_test.com` + 100140 | `FOR-001`, `alerts.json` |
| EV-023 | 2026-12-26T23:07:16Z | Acquisition Server | ACQ-001 |
| EV-024 | 2026-12-26T23:10:25Z | Acquisition Kali | ACQ-002 |
| EV-025 | 2026-12-27T00:38:33Z | Analyse SIFT copies de quarantaine | `FOR-001` |

---

## 3. Empreintes des artefacts de l'incident

### 3.1 Quarantaine Active Response (copies SIFT, `FOR-001`, `FOR-006`)

| Fichier en quarantaine | Taille | SHA-256 | Détection |
|------------------------|--------|---------|-----------|
| `cmd.php_.459b7f2cdca96711.quarantined` | 24 o | `459b7f2cdca9671174bf37f8c3723804b7404bcae78841008567c07e0e812183` | AR sur 100202 (YARA défectueux), quarantaine |
| `cmd.php_.dac371a9c5377e99.quarantined` | 32 o | `dac371a9c5377e996e0819955a01986b94fca3d20af99333b88291c13253b1a3` | AR sur 100202, quarantaine |
| `test_shell.php_.dac371a9c5377e99.quarantined` | 32 o | `dac371a9c5377e996e0819955a01986b94fca3d20af99333b88291c13253b1a3` | AR sur 100202 (19:03 UTC), quarantaine |
| `eicar_test.com_.275a021bbfb6489e.quarantined` | 68 o | `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` | AR sur 100202, YARA `eicar_test_file`, ClamAV `Eicar-Test-Signature FOUND` |

### 3.2 Webroot et persistance sur l'image disque du Server (`FOR-005`)

| Fichier | SHA-256 | Statut |
|---------|---------|--------|
| `/usr/share/nginx/html/cmd.php` | `dac371a9c5377e996e0819955a01986b94fca3d20af99333b88291c13253b1a3` | Webshell PHP (`@eval($_REQUEST[cmd])`) |
| `/usr/share/nginx/html/test_shell.php` | `217fb17ceef0f04c7defbb1d3769c53eff7b81d157ced2d08e814c2b71d23b30` | Webshell PHP (contenu réécrit après 22:15) |
| `/usr/share/nginx/html/web.php` | `217fb17ceef0f04c7defbb1d3769c53eff7b81d157ced2d08e814c2b71d23b30` | Webshell PHP |
| `/usr/share/nginx/html/info.php` | `a1bb04c91435860fb7792f753ddb5053868d9645980eb99ddd7c924648b9212f` | Webshell PHP (`phpinfo` + eval) |
| `/usr/share/nginx/html/info2.php` | `a1bb04c91435860fb7792f753ddb5053868d9645980eb99ddd7c924648b9212f` | Webshell PHP |
| `/usr/share/nginx/html/eicar_test.com` | `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` | Fichier de test EICAR |
| `/root/.ssh/authorized_keys` | `63521cf19b0f960fdbb9970fb986c313e24adcbdec509892779c5d459aa2a718` | Clé `attaque@kali-ceh-blue` ajoutée |

L'intégrité des copies de quarantaine a été vérifiée avant et après analyse (`FOR-001` : SHA-256 identiques au manifeste source ; `FOR-006` : hash recalculés identiques). Analyses réalisées uniquement sur copies (`~/evidence/original/...` et copies de travail sur SIFT).

---

## 4. Sorties d'outils archivées (versionnées)

| Réf. | Outil | Cible | Fichier | Remarque |
|------|-------|-------|---------|----------|
| FOR-001 | YARA + `sha256sum` | Copies de quarantaine | `captures/FORENSIC/FOR-001_analyse_sift_copies_quarantaine_20261227.txt` | Intégrité, YARA `eicar_test_file`, contenus, journal AR |
| FOR-002 | Volatility 3 2.28.2 | `.vmem` Server | `captures/FORENSIC/FOR-002_volatility_server_20261230.txt` | banners, pslist, pstree, sockstat, bash, lsmod |
| FOR-003 | Volatility 3 2.28.2 | `.vmem` Kali | `captures/FORENSIC/FOR-003_volatility_kali_20261230.txt` | `linux.lsmod` en échec (ISF reconstruit) — limite documentée |
| FOR-004 | Plaso 20260119 | Image disque Server (20 Gio, XFS/LVM) | `captures/FORENSIC/FOR-004_plaso_timeline_20261230.txt` + `..._extrait_incident_20261230.csv` | 257 178 événements ; sortie complète 107 Mio hors Git ; dates 1999 = artefact de décodage |
| FOR-005 | Montage ro + `ls`/`sha256sum` | Image disque Server | `captures/FORENSIC/FOR-005_tsk_webroot_20261230.txt` | TSK 4.11.1 ne lit pas XFS → copie montée `ro,norecovery` |
| FOR-006 | ClamAV 1.4.3 + YARA | Quarantaines SIFT | `captures/FORENSIC/FOR-006_clamscan_20261230.txt` | `Eicar-Test-Signature FOUND` sur 1 fichier / 4 |

---

## 5. Empreintes historiques des fichiers de test SIFT (avant incident)

Ces cinq fichiers étaient des **échantillons de test inoffensifs** créés sur SIFT avant la simulation (hors incident) :

| Réf. | Fichier de test | SHA-256 |
|------|-----------------|---------|
| TF-001 | `EICAR_test.com` | `fe42dcc3454c3193434b4ee6029c9b898d8f48765b3fc547ac38c009b91a3b8a` |
| TF-002 | `webshell_test.php` | `70f04c5346d3cd402f8f2b42e93fcf48e96a4780f5bd1cc9a58c01356d6a9f18` |
| TF-003 | `reverse_shell_test.sh` | `4a27ff8b0cc4eb1f75d799da2db491024acf696e216582fc9c67eb5e8c76f7bc` |
| TF-004 | `cron_test.txt` | `a4b1c786973417ffc15d1bcdc939016c1162f1b50358a1e8def8b9dee764312a` |
| TF-005 | `authorized_keys_test.txt` | `9a16d17beaba38a952c684c9619331c758a31c4e791bec5bdae754b190631fe3` |

---

## 6. Règles de traçabilité retenues

- Ne jamais analyser un original ; uniquement des copies.
- Recalculer SHA-256 avant et après chaque analyse ; toute différence invalide l'analyse.
- Horodatages ISO 8601 UTC partout.
- Aucun fichier volumineux (`.vmdk`, `.vmem`, `.raw`, `.plaso`, `.E01`) dans Git (voir `.gitignore`).
- Aucun secret dans Git (clés d'agents révoquées, mots de passe OS et `authd` rotés, secrets hors dépôt).
