---
titre: Documentation technique SIEM (L2)
tags: [siem, architecture, livrable-L2]
---

# Documentation technique du SIEM — SecuCorp (L2)

**Module :** Gestion des incidents et analyse forensique — Semestre 9  
**Société fictive :** SecuCorp  
**Date :** 2026-12-25 (UTC) — état constaté, non validé en exécution live

> [!warning] Périmètre réel
> Ce document décrit l'état vérifié au 2026-12-25. Source unique des valeurs : `01-Architecture/Valeurs-de-reference.md`. Registre d'audit : `AUDIT-REMEDIATION-2026-12-25.md`. La simulation Red/Blue n'a pas été exécutée et aucun agent n'est prouvé actif.

---

## 1. Contexte et objectifs

SecuCorp est une PME fictive. Le labo reproduit un périmètre réduit pour centraliser, corréler et visualiser les journaux (partie A), détecter puis investiguer (partie B), et acquérir/analyser les preuves (partie C). L'état actuel couvre la partie A (Wazuh déployé, règles préparées) ; les parties B et C restent à exécuter.

---

## 2. Schéma réseau réel (VMnet10 host-only, `10.10.0.0/24`)

```
PC hôte (16 Go RAM) — VMnet10 host-only isolé — pas de sortie Internet
├── siem-secucorp-ceh-blue         10.10.0.10 (observé)   Ubuntu, Wazuh 4.11.2 all-in-one        4 Go
├── sift-secucorp-ceh-blue         10.10.0.11 (observé)   SIFT (Volatility 3, Plaso, TSK, YARA)  4 Go
├── Server-ceh-blue                10.10.0.5  (à confirmer) AlmaLinux (PAS Windows)              2 Go
├── Metasploitable2-Linux-ceh-blue 10.10.0.20 (à confirmer) Cible Linux vulnérable (DVWA)      0,5 Go
└── kali-ceh-blue                  cible 10.10.0.40 ; relevé 172.16.1.223 (hors réseau, à corriger) Kali 2 Go
```

- RAM cumulée des 4 VM allumées au relevé : 12 Go / 16 Go.
- Aucun snapshot `J0-reference` n'existe.
- Démarrage par phases : `scripts/vmware/phase-a-siem.ps1` (contrôle RAM et incompatibilité Kali/SIFT).

---

## 3. Architecture Wazuh

- **wazuh-manager** : 1514/tcp (événements), 1515/tcp (enrôlement `authd`), 55000/tcp (API)
- **wazuh-indexer** : 9200/tcp (local)
- **wazuh-dashboard** : 443/tcp (HTTPS, réseau labo uniquement)
- **filebeat** : collecte vers l'indexer
- Version : **Wazuh v4.11.2** (Manager ; agents à aligner sur la même version)

Groupes d'agents retenus : `linux-web` (Server AlmaLinux, Metasploitable2) et `forensic` (SIFT). Le groupe `windows-srv` est réservé à une extension future sans objet dans le lab actuel. Configuration centralisée : `siem/agents/agent.conf.example` → `/var/ossec/etc/shared/linux-web/agent.conf`.

---

## 4. Installation et configuration

1. Wazuh v4.11.2 tout-en-un installé sur `siem-secucorp-ceh-blue` (fait).
2. Agents : deux entrées déclarées sur le Manager (ID 001 `server`, ID 002 `sift`, IP `any`) ; **activation sur les cibles non faite**. Enrôlement : `scripts/wazuh/enroll-agent-linux.sh` (mot de passe via `WAZUH_AUTHD_PASSWORD`, groupes `linux-web`/`forensic`).
3. `logall_json` : positionné par `scripts/wazuh/deploy-wazuh-server.sh` (à vérifier sur le Manager).
4. Règles et décodeurs : `scripts/wazuh/setup-ceh-rules.sh` copie `siem/rules/secucorp_rules.xml`, `siem/rules/secucorp_ioc_rules.xml`, `siem/decoders/secucorp_decoders.xml`, les listes CDB, déclare les listes dans `<ruleset>` d'`ossec.conf` et l'Active Response `secucorp-yara-scan`, publie `agent.conf`, puis valide par `wazuh-analysisd -t`. **Pas encore exécuté.**
5. Active Response YARA : `scripts/wazuh/active-response-yara.sh` installé sur les agents `linux-web` (lit le JSON Wazuh sur stdin, copie en quarantaine, hache, scanne avec `yara`, émet `YARA_MATCH file=… sha256=…` vers syslog, décodé par `secucorp-yara-ar`, règle 100140).

---

## 5. Matrice des sources (prévues, non collectées)

| Source | Machine | Canal / fichier | Format |
|--------|---------|-----------------|--------|
| Linux auth (Debian/Ubuntu) | Metasploitable2 | `/var/log/auth.log` | syslog |
| Linux auth (RHEL/Alma) | Server | `/var/log/secure` | syslog |
| Linux syslog | Server, Metasploitable2 | `/var/log/syslog`, `/var/log/messages` | syslog |
| Apache | Server, Metasploitable2 | `/var/log/apache2/access.log`, `/var/log/httpd/access_log` | apache |
| FIM | Server, Metasploitable2 | `/var/www/html`, `/var/spool/cron`, `/root/.ssh`, `/var/log` | syscheck |
| Windows (Security/System/PowerShell/Sysmon/AD) | aucune VM Windows | non collecté | — |

---

## 6. Règles de détection (fichiers réécrits, non validés sur le Manager)

`siem/rules/secucorp_rules.xml` (23 règles, IDs 100101–100140) :

- Brute force SSH (100101, 100103, 100120) — T1110.001, T1078.
- Brute force / compte Windows (100102, 100104, 100105, 100121, 100130) — présentes mais **inactives** sans VM Windows.
- Création de compte / ajout groupe Linux (100131 → 5902 ; 100139 → 2960/2961) — T1136.001, T1098.
- PowerShell et reconnaissance Windows (100106, 100107, 100108, 100132) — inactives sans VM Windows.
- Persistance (100109, 100133, 100134 crontab → 2832/2833, 100136 `authorized_keys` via FIM 550/554) — T1543.003, T1053.003/005, T1098.004.
- Web (100110 requête suspecte → 31100 + `<url>` ; 100111 nouveau `.php` via FIM 554) — T1190, T1505.003.
- Effacement de journaux (100137 → FIM 553 sous `/var/log` ; 100112 Windows inactif) — T1070.001.
- YARA via Active Response (100140 → décodeur `secucorp-yara-ar`) — T1204.002.

`siem/rules/secucorp_ioc_rules.xml` (100201–100204) : IP IoC (SSH/web via liste CDB `address_match_key`), hash SHA-256 en FIM (champ `sha256`, `match_key`), nom de webshell, persistance Windows (inactive).

**Limites :** aucune règle « volume sortant anormal » (pas de télémétrie réseau) ; les listes CDB ne contiennent que des indicateurs de test ; les champs FIM utilisés sont `file` et `sha256` (noms Wazuh 4.11.2). Validation à faire : `wazuh-analysisd -t`, puis `wazuh-logtest` sur des entrées contrôlées.

---

## 7. Tableau de bord SOC (L3)

Export : `siem/dashboards/secucorp_dashboard.json` — 6 visualisations (authentifications, gravité, top IP, événements/machine, couverture MITRE, MTTD). Aucune capture de dashboard réel n'existe ; à produire après activation des agents.

---

## 8. Limites connues

| Limite | Conséquence | Mitigation prévue |
|--------|-------------|-------------------|
| Aucun agent prouvé actif | Aucune remontée de logs | Enrôler et vérifier `agent_control -l` → `Active` |
| Aucune VM Windows | Règles Windows/Sysmon/AD inertes | Ne pas les présenter comme opérationnelles ; extension future ou retrait |
| Pas de télémétrie réseau (Zeek/Suricata) | Pas de détection d'exfiltration/volume sortant | Hors périmètre actuel |
| Règles non déployées/testées | Aucune détection prouvée | Déployer via `setup-ceh-rules.sh` puis `wazuh-logtest` |
| Liste CDB = indicateurs de test | Pas de valeur d'incident | Remplacer après la simulation réelle |
| Secrets dans l'historique Git | Risque de compromission du labo | Rotation des clés d'agents et mots de passe ; purge d'historique |
