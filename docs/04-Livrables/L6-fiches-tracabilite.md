# L6 - Fiches de chaîne de traçabilité et empreintes SHA-256

## Registre des preuves (EV-001 à EV-025)

| ID | Machine | Type | Description | Empreinte SHA-256 | Stockage |
|----|---------|------|-------------|-------------------|----------|
| EV-001 | siem-secucorp-ceh-blue | VM | Démarrage clone SIEM Wazuh | - | VMware snapshot |
| EV-002 | siem-secucorp-ceh-blue | Logiciel | Wazuh Manager v4.11.2 | - | /var/ossec/ |
| EV-003 | siem-secucorp-ceh-blue | Agent | Agent server (ID 001) - groupe linux-web | - | /var/ossec/etc/ |
| EV-004 | sift-secucorp-ceh-blue | Agent | Agent sift (ID 002) - groupe forensic | - | /var/ossec/etc/ |
| EV-005 | sift-secucorp-ceh-blue | Fichier | EICAR_test.com (original) | fe42dcc3454c3193434b4ee6029c9b898d8f48765b3fc547ac38c009b91a3b8a | C:\Evidence\SecuCorp\original\ |
| EV-006 | sift-secucorp-ceh-blue | Fichier | webshell_test.php (original) | 70f04c5346d3cd402f8f2b42e93fcf48e96a4780f5bd1cc9a58c01356d6a9f18 | C:\Evidence\SecuCorp\original\ |
| EV-007 | sift-secucorp-ceh-blue | Fichier | reverse_shell_test.sh (original) | 4a27ff8b0cc4eb1f75d799da2db491024acf696e216582fc9c67eb5e8c76f7bc | C:\Evidence\SecuCorp\original\ |
| EV-008 | sift-secucorp-ceh-blue | Fichier | cron_test.txt (original) | a4b1c786973417ffc15d1bcdc939016c1162f1b50358a1e8def8b9dee764312a | C:\Evidence\SecuCorp\original\ |
| EV-009 | sift-secucorp-ceh-blue | Fichier | authorized_keys_test.txt (original) | 9a16d17beaba38a952c684c9619331c758a31c4e791bec5bdae754b190631fe3 | C:\Evidence\SecuCorp\original\ |
| EV-010 | sift-secucorp-ceh-blue | Copie | Copie original -> work (_WORK) | - | C:\Evidence\SecuCorp\work\ |
| EV-011 | sift-secucorp-ceh-blue | Hash | SHA-256 avant - EICAR_test.com | fe42dcc3454c3193434b4ee6029c9b898d8f48765b3fc547ac38c009b91a3b8a | SHA256_AVANT.txt |
| EV-012 | sift-secucorp-ceh-blue | Hash | SHA-256 avant - webshell_test.php | 70f04c5346d3cd402f8f2b42e93fcf48e96a4780f5bd1cc9a58c01356d6a9f18 | SHA256_AVANT.txt |
| EV-013 | sift-secucorp-ceh-blue | Hash | SHA-256 avant - reverse_shell_test.sh | 4a27ff8b0cc4eb1f75d799da2db491024acf696e216582fc9c67eb5e8c76f7bc | SHA256_AVANT.txt |
| EV-014 | sift-secucorp-ceh-blue | Hash | SHA-256 avant - cron_test.txt | a4b1c786973417ffc15d1bcdc939016c1162f1b50358a1e8def8b9dee764312a | SHA256_AVANT.txt |
| EV-015 | sift-secucorp-ceh-blue | Hash | SHA-256 avant - authorized_keys_test.txt | 9a16d17beaba38a952c684c9619331c758a31c4e791bec5bdae754b190631fe3 | SHA256_AVANT.txt |
| EV-016 | sift-secucorp-ceh-blue | Scan | ClamAV sur work/ - 0 infecte | - | captures/FORENSIC/ |
| EV-017 | sift-secucorp-ceh-blue | Scan | YARA sur work/ | - | captures/FORENSIC/ |
| EV-018 | sift-secucorp-ceh-blue | Analyse | TSK (mmls) sur EICAR_test.com | - | captures/FORENSIC/ |
| EV-019 | sift-secucorp-ceh-blue | Hash | SHA-256 après - EICAR_test.com | fe42dcc3454c3193434b4ee6029c9b898d8f48765b3fc547ac38c009b91a3b8a | SHA256_APRES.txt |
| EV-020 | sift-secucorp-ceh-blue | Hash | SHA-256 après - webshell_test.php | 70f04c5346d3cd402f8f2b42e93fcf48e96a4780f5bd1cc9a58c01356d6a9f18 | SHA256_APRES.txt |
| EV-021 | sift-secucorp-ceh-blue | Hash | SHA-256 après - reverse_shell_test.sh | 4a27ff8b0cc4eb1f75d799da2db491024acf696e216582fc9c67eb5e8c76f7bc | SHA256_APRES.txt |
| EV-022 | sift-secucorp-ceh-blue | Hash | SHA-256 après - cron_test.txt | a4b1c786973417ffc15d1bcdc939016c1162f1b50358a1e8def8b9dee764312a | SHA256_APRES.txt |
| EV-023 | sift-secucorp-ceh-blue | Hash | SHA-256 après - authorized_keys_test.txt | 9a16d17beaba38a952c684c9619331c758a31c4e791bec5bdae754b190631fe3 | SHA256_APRES.txt |
| EV-024 | sift-secucorp-ceh-blue | Conclusion | Integrité préservée (SHA-256 identiques) | - | SHA256_APRES.txt |
| EV-025 | siem-secucorp-ceh-blue | Dashboard | Tableau de bord Wazuh SOC | - | captures/SOC/ |

## Empreintes SHA-256 avant et après analyse

### AVANT analyse (original/)
| Fichier | Empreinte SHA-256 |
|---------|-------------------|
| EICAR_test.com | fe42dcc3454c3193434b4ee6029c9b898d8f48765b3fc547ac38c009b91a3b8a |
| webshell_test.php | 70f04c5346d3cd402f8f2b42e93fcf48e96a4780f5bd1cc9a58c01356d6a9f18 |
| reverse_shell_test.sh | 4a27ff8b0cc4eb1f75d799da2db491024acf696e216582fc9c67eb5e8c76f7bc |
| cron_test.txt | a4b1c786973417ffc15d1bcdc939016c1162f1b50358a1e8def8b9dee764312a |
| authorized_keys_test.txt | 9a16d17beaba38a952c684c9619331c758a31c4e791bec5bdae754b190631fe3 |

### APRÈS analyse (work/)
| Fichier | Empreinte SHA-256 |
|---------|-------------------|
| EICAR_test.com | fe42dcc3454c3193434b4ee6029c9b898d8f48765b3fc547ac38c009b91a3b8a |
| webshell_test.php | 70f04c5346d3cd402f8f2b42e93fcf48e96a4780f5bd1cc9a58c01356d6a9f18 |
| reverse_shell_test.sh | 4a27ff8b0cc4eb1f75d799da2db491024acf696e216582fc9c67eb5e8c76f7bc |
| cron_test.txt | a4b1c786973417ffc15d1bcdc939016c1162f1b50358a1e8def8b9dee764312a |
| authorized_keys_test.txt | 9a16d17beaba38a952c684c9619331c758a31c4e791bec5bdae754b190631fe3 |

## Résultat : Intégrité préservée
Les empreintes SHA-256 sont **identiques** avant et après analyse pour tous les fichiers. La chaîne de traçabilité est respectée : les originaux sont en lecture seule (`original/`), les analyses ont été conduites sur les copies de travail (`work/`), et les empreintes ont été calculées à chaque étape.

## Stockage des preuves
- Originaux (lecture seule) : `C:\Evidence\SecuCorp\original\`
- Copies de travail : `C:\Evidence\SecuCorp\work\`
- Captures : `captures/`
- Aucun fichier de preuve volumineux (.vmdk, .vmem) n'est committé dans Git (.gitignore appliqué).

## Résultats des analyses forensiques

### Scan ClamAV
- Moteur : ClamAV 1.4.3, 3 627 837 signatures connues
- Fichiers scannés : 5
- Fichiers infectés : 0
- Résultat : Aucun malware connu détecté (fichiers de test inoffensifs)

### Scan YARA
- Règles appliquées : EICAR, webshells PHP, reverse shells bash/python
- Cible : /home/sansforensics/evidence/work/

### The Sleuth Kit
- mmls sur EICAR_test.com : analyse de structure de fichier
