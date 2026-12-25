# L6 — Fiches de chaîne de traçabilité et empreintes SHA-256

> [!warning] Statut au 2026-12-25 — registre non constitué pour un incident réel
> Aucune acquisition forensique n'a été réalisée : `C:\Evidence\SecuCorp\` ne contient que 3 dossiers vides (`captures`, `original`, `work`). L'ancien registre `EV-001` à `EV-025` (30 pages / 25 preuves / snapshot `J0-reference` / `SHA256_AVANT.txt` / `SHA256_APRES.txt`) était incohérent (horodatages antérieurs au démarrage du SIEM, chemins inexistants) et a été retiré. Ce document ne conserve que les **empreintes de fichiers de test SIFT** rapportées, qui ne sont pas des preuves d'incident.

## 1. Empreintes de fichiers de test (SIFT) — indicateurs de test uniquement

| Réf. | Fichier de test | SHA-256 | Statut |
|------|-----------------|---------|--------|
| TF-001 | `EICAR_test.com` | `fe42dcc3454c3193434b4ee6029c9b898d8f48765b3fc547ac38c009b91a3b8a` | empreinte rapportée ; original non présent dans `C:\Evidence\SecuCorp\original\` |
| TF-002 | `webshell_test.php` | `70f04c5346d3cd402f8f2b42e93fcf48e96a4780f5bd1cc9a58c01356d6a9f18` | idem |
| TF-003 | `reverse_shell_test.sh` | `4a27ff8b0cc4eb1f75d799da2db491024acf696e216582fc9c67eb5e8c76f7bc` | idem |
| TF-004 | `cron_test.txt` | `a4b1c786973417ffc15d1bcdc939016c1162f1b50358a1e8def8b9dee764312a` | idem |
| TF-005 | `authorized_keys_test.txt` | `9a16d17beaba38a952c684c9619331c758a31c4e791bec5bdae754b190631fe3` | idem |

Ces cinq fichiers sont des **échantillons de test inoffensifs** créés sur SIFT (dont un fragment de test EICAR). Ils ne proviennent d'aucune attaque et ne constituent pas des IoC d'incident (voir `forensics/evidence/IoC.csv`).

## 2. Résultats d'outillage rapportés (non rejoués lors de l'audit)

| Outil | Cible annoncée | Résultat rapporté | Fichier de sortie archivé |
|-------|----------------|-------------------|---------------------------|
| ClamAV 1.4.3 | 5 fichiers de test SIFT | 5 scannés, 0 infecté (attendu pour des tests inoffensifs) | **absent** (`captures/FORENSIC/` inexistant) |
| YARA (`forensics/rules/secucorp_malware.yar`) | fichiers de test SIFT | règles EICAR / webshell / reverse shell | **absent** |
| The Sleuth Kit (`mmls`) | `EICAR_test.com` | analyse de la structure du fichier | **absent** |

> [!note] Ces résultats décrivent uniquement un test d'outillage. Aucun log, aucune sortie horodatée, aucun manifeste SHA-256 avant/après n'est archivé dans le dépôt. Ils ne doivent pas être présentés comme une analyse forensique d'incident.

## 3. Ce qui reste à produire pour un vrai registre L6

1. Acquisition des disques/mémoire des clones cibles avec `scripts/vmware/03-phase-c-acquire.ps1` (VM arrêtée ou suspendue, hash en flux, manifeste CSV, vérification SHA-256).
2. Stockage hors Git sous `C:\Evidence\SecuCorp\original\` (lecture seule) et copies de travail sous `work\`.
3. Calcul et archivage des SHA-256 avant/après analyse, avec horodatage UTC et opérateur.
4. Fiches `EV-nnn` par preuve réelle (machine, type, source, hash, stockage, statut), horodatées après le démarrage du SIEM et cohérentes avec `forensics/evidence/Timeline-UTC.csv`.
5. Conservation des sorties d'outils (ClamAV, YARA, TSK, Volatility 3, Plaso) dans `captures/FORENSIC/` ou annexes hors Git selon volume.

## 4. Règles de traçabilité retenues

- Ne jamais analyser un original ; uniquement des copies.
- Recalculer SHA-256 avant et après chaque analyse ; toute différence invalide l'analyse.
- Horodatages ISO 8601 UTC partout.
- Aucun fichier volumineux (`.vmdk`, `.vmem`, `.raw`, `.E01`) dans Git (voir `.gitignore`).
- Aucun secret dans Git (clés d'agents supprimées ; rotation à faire).
