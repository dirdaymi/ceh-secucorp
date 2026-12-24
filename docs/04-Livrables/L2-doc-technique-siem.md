---
titre: Documentation technique SIEM (L2)
tags: [siem, architecture, livrable-L2]
---

# Documentation technique du SIEM — SecuCorp (L2)

**Module :** Gestion des incidents et analyse forensique — Semestre 9  
**Société fictive :** SecuCorp  
**Date :** [A_COMPLETER_APRES_CAPTURE] (UTC)

---

## 1. Contexte et objectifs

SecuCorp est une PME fictive sans supervision centralisée. Le labo reproduit ce périmètre pour centraliser, corréler et visualiser les journaux (Partie A), détecter puis investiguer (Partie B), et acquérir/analyser les preuves (Partie C).

---

## 2. Schéma réseau (vmnet host-only isolé)

```
PC hôte (16 Go RAM) — vmnet host-only 10.10.10.0/24 — isolé, pas d'Internet
├── siem-secucorp      10.10.10.10  Wazuh manager+indexer+dashboard   4 Go
├── srv-web-secucorp   10.10.10.20  Apache + PHP + DVWA               2 Go
├── srv-ad-secucorp    10.10.10.30  DC secucorp.local + DNS            4 Go
├── pc-user-secucorp   10.10.10.40  Poste Windows cible forensique     3 Go
├── attacker-secucorp  10.10.10.66  Kali (équipe rouge, phase B)       2 Go
└── forensic-secucorp  (pas de carte après install) SIFT + Volatility  4 Go
```

> [!note] Démarrage par vagues (respect 16 Go) : voir scripts/vmware/phase-a-siem.ps1

---

## 3. Architecture Wazuh

- **wazuh-manager** : 1514/tcp (événements), 1515/tcp (enrôlement), 55000/tcp (API)
- **wazuh-indexer** : 9200/tcp (local)
- **wazuh-dashboard** : 443/tcp (HTTPS, uniquement depuis le réseau labo)

Groupes d'agents : `windows`, `dc`, `linux-web`. Configuration centralisée (`siem/agents/agent.conf.example`).

---

## 4. Installation et configuration

1. Déployer Wazuh 4.x tout-en-un sur `siem-secucorp` (4 Go RAM).
2. Enrôler les 3 agents (mot de passe `authd.pass` protégé, dans vault).
3. Activer `logall_json` pour archiver tous les événements (index `wazuh-archives-*`).
4. Déployer Sysmon sur les postes Windows (configuration modulaire).
5. Charger les règles `siem/rules/secucorp_rules.xml` (12 détections + 4 IoC).

> [!example] 📸 CAPTURE [A_COMPLETER_APRES_CAPTURE] — Services Wazuh actifs

---

## 5. Matrice des sources de logs

| Source | Machine | Canal / fichier | Format |
|--------|---------|-----------------|--------|
| Windows Security | srv-ad, pc-user | Security | eventchannel |
| Windows System | srv-ad, pc-user | System | eventchannel |
| PowerShell | srv-ad, pc-user | Microsoft-Windows-PowerShell/Operational | eventchannel |
| Sysmon | srv-ad, pc-user | Microsoft-Windows-Sysmon/Operational | eventchannel |
| Active Directory | srv-ad | Directory Service | eventchannel |
| Linux auth | srv-web | /var/log/auth.log | syslog |
| Linux syslog | srv-web | /var/log/syslog | syslog |
| auditd | srv-web | /var/log/audit/audit.log | audit |
| Apache access/error | srv-web | /var/log/apache2/*.log | apache |
| FIM | srv-web | /var/www/html | syscheck |

---

## 6. Règles de détection (≥ 8, MITRE ATT&CK)

Voir `siem/rules/secucorp_rules.xml` :
- D1 Brute force SSH (T1110.001)
- D2 Brute force Windows-AD (T1110.001, T1110.003)
- D3 Connexion réussie après brute force (T1078)
- D4 Création de compte (T1136.002, T1136.001)
- D5 Ajout groupe privilégié (T1098)
- D6 PowerShell encodé (T1059.001, T1027)
- D7 Reconnaissance (T1033, T1087.002, T1069.002)
- D8 Service/tâche/cron/SSH (T1543.003, T1053.005, T1053.003, T1098.004)
- D9 Requête web suspecte (T1190)
- D10 Webshell (T1505.003)
- D11 Effacement journaux (T1070.001)
- D12 Volume sortant (T1048, T1041)

---

## 7. Tableau de bord SOC (L3)

Export : `siem/dashboards/secucorp_dashboard.json`  
6 visualisations : authentifications, gravité, top IP, événements/machine, couverture MITRE, MTTD.

> [!example] 📸 CAPTURE [A_COMPLETER_APRES_CAPTURE] — Tableau de bord pendant l'attaque

---

## 8. Limites connues

| Limite | Conséquence | Mitigation |
|--------|-------------|------------|
| Wazuh 4 Go (au lieu de 8) | indexation plus lente | 3 agents, rétention courte |
| Pas de déchiffrement TLS | HTTPS invisible | DVWA en HTTP |
| Mémoire Linux non analysée | symboles noyau requis | pc-user seulement |
