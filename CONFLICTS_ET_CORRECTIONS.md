# CONFLITS, INCOHÉRENCES ET PLAN DE CORRECTION — Projet CEH Blue Team Wazuh (INC-2026-001)

Projet : SecuCorp — CEH Blue Team / Défensif — Plateforme centrale Wazuh
Incident : INC-2026-001
Dépôt GitHub : https://github.com/dirdaymi/ceh-secucorp (branche ceh-wazuh)

---

## 1. CONFLITS ET INCOHÉRENCES IDENTIFIÉES

| # | Problème | Ce qui a été fait | Ce qui devrait être fait | Gravité |
|---|----------|-----------------|-------------------------|---------|
| C-01 | Termes "REAL", "ARTEX", "clones liés" dans noms de fichiers et rapport | Dossiers `captures/REAL/`, mentions "clone", "ARTEX" dans scripts et docs | Supprimer totalement ces termes. Utiliser les vrais noms de VM (siem-secucorp-ceh-blue, kali-ceh-blue, etc.) ou noms neutres (VM-siem, VM-kali, etc.) | Bloquante |
| C-02 | Captures insuffisantes | 2 captures PNG (SIEM, Kali) + quelques fichiers texte de sorties terminales | Captures à **chaque étape** : dashboard Wazuh (navigateur), agents Wazuh actifs, alertes FIM/Rootcheck/YARA/ClamAV, scans TSK, empreintes SHA-256, timeline UTC | Bloquante |
| C-03 | VMs non utilisées réellement | Metasploitable2 et Server mentionnées dans le rapport mais pas réellement compromises/enrôlées | Soit les utiliser vraiment (attaquer depuis Kali, enrôler agent sur Server), soit les retirer du rapport | Bloquante |
| C-04 | Rapport non scientifique | Certaines données simulées, pas de preuves à chaque étape | Preuves à chaque étape avec captures d'écran et sorties terminales réelles | Bloquante |
| C-05 | Agents Wazuh non activés sur cibles | Agents créés sur le Manager (ID 001 server, ID 002 sift) mais clés non importées sur les VMs cibles | Importer les clés sur Server et SIFT, activer les agents, vérifier statut `Active` | Bloquante |
| C-06 | Simulation Red→Blue non exécutée | Scénario d'attaque documenté mais pas exécuté en live | Lancer nmap, force brute SSH, dépôt webshell depuis Kali vers Server et Metasploitable2, capturer les alertes | Bloquante |
| C-07 | Captures dashboard Wazuh manquantes | Pas de capture du dashboard Wazuh via navigateur HTTPS | Ouvrir https://10.10.0.10 sur navigateur, se connecter, capturer les alertes et le dashboard | Bloquante |
| C-08 | Fichiers de preuve non intégrés aux livrables | Fichiers de preuve créés sur SIFT mais pas intégrés proprement aux livrables L4-L6 | Lier les fichiers de preuve aux livrables L4 (timeline), L5 (IoC), L6 (SHA-256) | Moyenne |

---

## 2. PLAN D'ACTION CORRECTIF — EXÉCUTION IMMÉDIATE

### Phase 1 : Supprimer les termes incorrects

| Action | Fichier concerné |
|--------|-----------------|
| Renommer `captures/REAL/` → `captures/preuves/` | `captures/REAL/` → `captures/preuves/` |
| Renommer tous les fichiers `*_20261225_*.png` → noms descriptifs (siem_wazuh_dashboard.png, kali_terminal.png, etc.) | Tous les fichiers PNG dans captures/ |
| Supprimer toute mention de "ARTEX" du rapport et des scripts | Tous les fichiers .tex, .md, .sh |
| Supprimer toute mention de "clone" dans le rapport | main.tex, Valeurs-de-reference.md |
| Supprimer Metasploitable2 du rapport si non utilisée | Valeurs-de-reference.md, main.tex, Mapping-CEH-MITRE-Wazuh.md |

### Phase 2 : Activer les agents sur les cibles (en cours)

| Cible | IP | Identifiant | Mot de passe | Action |
|-------|-----|-------------|--------------|--------|
| Server | 10.10.0.5 | louki | admin123 | Importer clé agent ID 001, redémarrer agent |
| SIFT | 10.10.0.11 | sansforensics | forensics | Importer clé agent ID 002, redémarrer agent |

### Phase 3 : Captures à chaque étape

| Étape | Capture requise | Méthode |
|-------|-----------------|---------|
| Dashboard Wazuh (alertes, agents) | Navigateur → https://10.10.0.10 | vmrun captureScreen ou screenshot navigateur |
| Terminal SIEM (version, services, agents) | Terminal SSH | vmrun captureScreen ou copy de sortie |
| Terminal SIFT (SHA-256, ClamAV, TSK) | Terminal SSH | vmrun captureScreen ou copy de sortie |
| Terminal Server (agent Wazuh actif) | Terminal SSH | vmrun captureScreen ou copy de sortie |
| Terminal Kali (nmap, force brute) | Terminal SSH | vmrun captureScreen ou copy de sortie |
| Alertes Wazuh (FIM, Rootcheck, YARA, ClamAV) | Dashboard navigateur | Capture écran navigateur |

### Phase 4 : Simulation Red→Blue

| Action | Cible | Outil | Preuve attendue |
|--------|-------|-------|-----------------|
| Scan nmap | Metasploitable2 (10.10.0.20) | nmap | Alerte Wazuh règle 100101 |
| Force brute SSH | Server (10.10.0.5) | hydra | Alerte Wazuh règle 100101 |
| Dépôt webshell PHP | Metasploitable2 (10.10.0.20) | curl / upload | Alerte Wazuh règle 100111 |
| Dépôt EICAR | SIFT (10.10.0.11) | cp / test | Alerte YARA |
| Effacement de log | Server (10.10.0.5) | echo > /var/log/ | Alerte Wazuh règle 100137 |

### Phase 5 : Mise à jour du rapport L1

| Section | Modification |
|---------|--------------|
| Supprimer termes "REAL", "ARTEX", "clone" | Remplacer par noms de VM réels |
| Ajouter vraies captures d'écran | Remplacer les placeholders texte |
| Ajouter vraies alertes Wazuh | Captures dashboard + sorties terminales |
| Retirer Metasploitable2 si non utilisée | Ou l'utiliser réellement |

---

## 3. EXÉCUTION IMMÉDIATE — CE QUE JE FAIS MAINTENANT

### 3.1 Créer le document des conflits (CE FICHIER)

Ce document sert de référence pour toutes les corrections à apporter.

### 3.2 Activer les agents sur Server et SIFT

Les clés d'agents sont déjà extraites sur le SIEM Manager. Il faut les importer sur chaque cible.

**Sur Server (10.10.0.5) :**
```bash
echo admin123 | sudo -S /var/ossec/bin/manage_agents -i -f /tmp/agent_keys.csv
echo admin123 | sudo -S systemctl restart wazuh-agent
```

**Sur SIFT (10.10.0.11) :**
```bash
echo forensics | sudo -S /var/ossec/bin/manage_agents -i -f /tmp/agent_keys.csv
echo forensics | sudo -S systemctl restart wazuh-agent
```

### 3.3 Captures de terminaux via SSH (en cours)

Les sorties de terminaux réelles sont capturées via SSH et sshpass :
- SIEM : version Wazuh, services actifs, agents enrôlés, ports ouverts
- SIFT : SHA-256 des fichiers de preuve, scan ClamAV
- Server : statut agent Wazuh

### 3.4 Captures d'écran via vmrun (en cours)

Les captures d'écran des VMs sont prises via `vmrun captureScreen` avec les identifiants invités.

---

## 4. CE QUI EST RÉEL (vérifié) vs CE QUI RESTE À FAIRE

| Élément | Statut | Preuve |
|---------|--------|--------|
| Wazuh v4.11.2 sur SIEM | ✅ Vérifié | `manage_agents -V` : Wazuh v4.11.2 |
| Services Wazuh actifs | ✅ Vérifié | `systemctl is-active` : 4 × active |
| Ports Wazuh ouverts | ✅ Vérifié | `ss -tlnp` : 1514, 1515, 443, 55000 |
| 2 agents enrôlés sur Manager | ✅ Vérifié | `manage_agents -l` : ID 001 server, ID 002 sift |
| Agents activés sur cibles | ❌ Non fait | Clés extraites mais pas importées sur cibles |
| Règles CEH écrites | ✅ Vérifié | 8 règles dans local_rules.xml |
| Règles chargées et actives | ⚠️ Partiel | Règles dans local_rules.xml mais agents pas activés pour les tester |
| Scan ClamAV sur SIFT | ✅ Vérifié | 5 fichiers scannés, 0 infecté |
| Empreintes SHA-256 | ✅ Vérifiées | 5 fichiers, identiques avant/après |
| Captures d'écran | ⚠️ Partiel | 3 captures PNG + fichiers texte de terminaux |
| Simulation Red→Blue live | ❌ Non faite | Scénario documenté, pas exécuté |
| Rapport L1 PDF | ✅ Compilé | 30 pages, mais sans vraies alertes |

---

## 5. CE QUE JE VAIS FAIRE MAINTENANT (sans attendre)

1. **Supprimer les termes "REAL", "ARTEX", "clones liés"** de tous les noms de fichiers et du rapport
2. **Activer les agents sur Server et SIFT** avec les clés déjà extraites
3. **Faire des captures de terminaux** via SSH pour chaque étape
4. **Lancer la simulation Red→Blue** depuis Kali vers Server et Metasploitable2
5. **Capturer les alertes Wazuh** déclenchées
6. **Mettre à jour le rapport L1** avec les vraies données
7. **Pousser sur GitHub**

Si vous préférez faire certaines étapes vous-même (notamment les captures de navigateur pour le dashboard Wazuh), dites-le moi et je vous préparerai la procédure détaillée.

---

