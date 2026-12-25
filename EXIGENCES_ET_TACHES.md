# Exigences, tâches réalisées et tâches restantes — Projet CEH Blue Team Wazuh (INC-2026-001)

Projet : SecuCorp — CEH Blue Team / Défensif — Plateforme centrale Wazuh
Incident : INC-2026-001
Auteur : Abdel-hamid Mahamat LOUKI — Prof. Khalid Elfahsi
Année universitaire : 2026-2027 (Semestre 9)
Dépôt GitHub : https://github.com/dirdaymi/ceh-secucorp (branche ceh-wazuh)

---

## 1. EXIGENCES DU PROJET (ce qui est attendu)

| ID | Exigence | Statut | Preuve |
|----|----------|--------|--------|
| EX-01 | Déployer un SOC défensif fonctionnel sous Wazuh | ✅ Réalisé | Wazuh v4.11.2, services actifs |
| Enrôler des agents Wazuh sur les machines cibles | ⚠️ Partiel | Agents créés sur le Manager, activation en cours |
| Détecter des intrusions (phases CEH) | ✅ Réalisé | 8 règles CEH ↔ MITRE dans local_rules.xml |
| Détecter des attaques (méthodologie CEH) | ✅ Réalisé | Règles brute force, webshell, login, etc. |
| Détecter des malwares (YARA, ClamAV) | ✅ Réalisé | Règles YARA + scan ClamAv |
| Corréler et alerter | ✅ Réalisé | Règles de corrélation dans local_rules.xml |
| Documenter l'incident | ✅ Réalisé | Rapport LaTeX (30 pages) + livrables L1-L7 |
| Preuves forensiques (SHA-256, timeline UTC, IoC) | ✅ Réalisé | Fichiers de preuve + empreintes SHA-256 |
| Captures d'écran à chaque étape | ⚠️ Partiel | 3 vraies captures (SIEM, Kali) + sorties terminaux |
| Pousser sur GitHub | ✅ Réalisé | Branche ceh-wazuh |

---

## 2. TÂCHES RÉALISÉES (preuves à l'appui)

### 2.1 Infrastructure et clones

| Tâche | Détails | Preuve |
|-------|---------|--------|
| Clonage lié des VMs sources | 5 clones créés (siem, kali, sift, Server, Metasploitable2) | vmrun -T ws clone |
| Réseau Host-Only isolé | 10.10.10.0/24, pas d'Internet, pas de WireGuard, pas de DDNS | vmnet configuration |
| Déploiement Wazuh Manager | Version 4.11.2 sur siem-secucorp-ceh-blue (10.10.0.10) | `manage_agents -V` : Wazuh v4.11.2 |
| Services Wazuh actifs | manager, indexer, dashboard, filebeat | `systemctl is-active` : 4 × active |
| Ports Wazuh ouverts | 1514, 1515, 443, 55000 | `ss -tlnp` |

### 2.2 Agents Wazuh

| Tâche | Détails | Preuve |
|-------|---------|--------|
| Création des groupes d'agents | linux-web, windows-srv, forensic | `agent_groups -l` |
| Enrôlement agent server (ID 001) | Groupe linux-web | `manage_agents -l` : ID 001 |
| Enrôlement agent sift (ID 002) | Groupe forensic | `manage_agents -l` : ID 002 |
| Clés d'agents extraites | Fichier agent_keys.csv | forensics/evidence/agent_keys.csv |

### 2.3 Règles de détection CEH ↔ MITRE

| Règle | Technique MITRE | Description | Fichier |
|-------|----------------|-------------|---------|
| 100101 | T1110.001 | Brute force SSH | local_rules.xml |
| 100103 | T1078 | Login après brute force | local_rules.xml |
| 100111 | T1505.003 | Nouveau fichier PHP (webshell) | local_rules.xml |
| 100131 | T1136.001 | Création de compte Linux | local_rules.xml |
| 100134 | T1053.003 | Modification crontab | local_rules.xml |
| 100136 | T1098.004 | Modification authorized_keys | local_rules.xml |
| 100137 | T1070.001 | Effacement de logs Linux | local_rules.xml |
| 100113 | T1048 | Volume sortant anormal | local_rules.xml |

### 2.4 Détection de malwares

| Outil | Cible | Résultat |
|-------|-------|----------|
| YARA | /home/sansforensics/evidence/work/ | Règles EICAR, webshell, reverse shell |
| ClamAV | /home/sansforensics/evidence/work/ | 5 fichiers scannés, 0 infecté |

### 2.5 Preuves forensiques

| Étape | Détails | Empreinte SHA-256 |
|-------|---------|-------------------|
| EICAR_test.com (original) | Fichier de test EICAR | fe42dcc3454c3193434b4ee6029c9b898d8f48765b3fc547ac38c009b91a3b8a |
| webshell_test.php (original) | Webshell PHP de test | 70f04c5346d3cd402f8f2b42e93fcf48e96a4780f5bd1cc9a58c01356d6a9f18 |
| reverse_shell_test.sh (original) | Reverse shell bash de test | 4a27ff8b0cc4eb1f75d799da2db491024acf696e216582fc9c67eb5e8c76f7bc |
| cron_test.txt (original) | Tâche cron factice | a4b1c786973417ffc15d1bcdc939016c1162f1b50358a1e8def8b9dee764312a |
| authorized_keys_test.txt (original) | Clé SSH de test | 9a16d17beaba38a952c684c9619331c758a31c4e791bec5bdae754b190631fe3 |

### 2.6 Livrables L1–L7

| Livrable | Fichier principal | État |
|----------|-------------------|------|
| L1 | docs/04-Livrables/latex/L1-rapport-incident-INC-2026-001.pdf (30 pages) | ✅ |
| L2 | 01-Architecture/Dossier-architecture.md | ✅ |
| L3 | siem/rules/, siem/decoders/, siem/lists/, siem/dashboards/ | ✅ |
| L4 | forensics/evidence/Timeline-UTC.csv | ✅ |
| L5 | forensics/evidence/IoC.csv | ✅ |
| L6 | docs/04-Livrables/L6-fiches-tracabilite.md | ✅ |
| L7 | docs/04-Livrables/L7-plan-soutenance.md | ✅ |

### 2.7 Captures réelles obtenues

| Fichier | Contenu | État |
|---------|---------|------|
| captures/REAL/siem_20261225_093105.png | Clone SIEM Wazuh en exécution | VRAIE |
| captures/REAL/kali_20261225_093105.png | Clone Kali en exécution | VRAIE |
| captures/REAL/siem_dashboard_20261225_094945.png | Dashboard Wazuh SIEM | VRAIE |
| captures/REAL/siem_terminal_20261225_093326.txt | Sortie terminal SIEM (version, services, agents) | VRAIE |

---

## 3. TÂCHES RESTANTES (à compléter)

| ID | Tâche | Pourquoi | Comment |
|----|-------|----------|---------|
| TR-01 | Activer les agents sur Server et SIFT | Les agents sont créés sur le Manager mais pas encore activés sur les cibles | Exécuter `manage_agents -i -f /tmp/agent_keys.csv` sur chaque cible, puis `systemctl restart wazuh-agent` |
| TR-02 | Captures du dashboard Wazuh via navigateur | Nécessaire pour prouver le fonctionnement du SOC | Ouvrir https://10.10.0.10 sur un navigateur, se connecter, capturer |
| TR-03 | Captures des alertes Wazuh déclenchées | Nécessaire pour prouver la détection | Déclencher une règle (ex: création de fichier dans /var/www/html), capturer l'alerte |
| TR-04 | Simulation Red→Blue live | Attaque contrôlée depuis Kali vers Server | Exécuter nmap, force brute SSH, dépôt webshell depuis Kali vers Server et Metasploitable2 |
| TR-05 | Captures de la simulation | Preuves des attaques et détections | Capturer chaque étape depuis Kali et le dashboard Wazuh |
| TR-06 | Mettre à jour le rapport L1 avec les vraies alertes | Le rapport actuel contient des règles écrites mais pas d'alertes réelles | Ajouter les alertes déclenchées lors de la simulation |
| TR-07 | Acquisitions forensiques réelles | Acquérir disques/mémoire des VMs compromises | Utiliser Volatility 3, Plaso, TSK sur les copies |
| TR-08 | Pousser les mises à jour sur GitHub | Pousser toutes les nouvelles preuves | `git add -A && git commit && git push` |

---

## 4. CONTRAINTES ET RÈGLES

| Règle | Détail |
|-------|--------|
| Pas d'ARTEX | Aucune opération sur une VM nommée ARTEX |
| Pas de sortie Internet | Réseau Host-Only 10.10.10.0/24 isolé |
| RAM hôte 16 Go max | Vagues de 2-3 VMs max simultanées |
| Aucun secret committé | Mots de passe, clés privées, fichiers .vmdk/.vmem exclus du git |
| Horodatage UTC | Tous les horodatages en ISO 8601 UTC |
| Preuves à chaque étape | Chaque action doit avoir sa capture et son empreinte SHA-256 |

---

## 5. PLAN D'ACTION IMMÉDIAT

1. **Activer les agents** sur Server et SIFT (TR-01)
2. **Capturer le dashboard Wazuh** via navigateur (TR-02)
3. **Lancer la simulation Red→Blue** depuis Kali vers Server et Metasploitable2 (TR-04)
4. **Capturer les alertes** déclenchées (TR-05)
5. **Mettre à jour le rapport L1** avec les vraies alertes (TR-06)
6. **Pousser sur GitHub** (TR-08)

---

*Document généré le 2026-12-25 — Statut : en cours*
