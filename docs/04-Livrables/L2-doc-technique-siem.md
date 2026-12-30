---
titre: Documentation technique SIEM (L2)
tags: [siem, architecture, livrable-L2]
---

# Documentation technique du SIEM — SecuCorp (L2)

**Module :** Gestion des incidents et analyse forensique — Semestre 9  
**Société fictive :** SecuCorp  
**Date :** 2026-12-30 (UTC) — version finale après exécution live (2026-12-26/30)

> [!note] Périmètre
> Ce document décrit l'état **déployé et validé** du SOC Wazuh à l'issue de l'exercice INC-2026-001. Source unique des valeurs : `01-Architecture/Valeurs-de-reference.md`. Registre d'audit et journal d'exécution : `AUDIT-REMEDIATION-2026-12-25.md` §8. Preuves : `captures/INDEX.md`.

---

## 1. Contexte et objectifs

SecuCorp est une PME fictive. Le labo reproduit un périmètre réduit pour centraliser, corréler et visualiser les journaux (partie A), détecter puis investiguer (partie B), et acquérir/analyser les preuves (partie C). Les trois parties ont été exécutées et prouvées : SOC opérationnel, simulation contrôlée détectée (14 règles déclenchées), acquisition et analyse forensique sur copies.

---

## 2. Schéma réseau réel (VMnet10 host-only, `10.10.0.0/24`)

```
PC hôte (16 Go RAM) — VMnet10 host-only isolé — pas de sortie Internet
├── siem-secucorp-ceh-blue         10.10.0.10   Ubuntu, Wazuh 4.11.2 all-in-one        4 Go
├── sift-secucorp-ceh-blue         10.10.0.11   SIFT (Volatility 3, Plaso, TSK, YARA, ClamAV)  4 Go
├── Server-ceh-blue                10.10.0.5    AlmaLinux 9.5 (nginx 1.20.1, SSH) — agent 005  2 Go
├── Metasploitable2-Linux-ceh-blue 10.10.0.20   Cible Linux vulnérable — sans agent        0,5 Go
└── kali-ceh-blue                  10.10.0.40   Attaquant contrôlé (équipe rouge)          2 Go
```

- Réseau host-only, aucune route par défaut ; wg0 supprimé du SIEM ; horloges en UTC (resynchronisées avant l'attaque, pas de NTP — dérive documentée).
- Snapshots `J0-reference` présents sur Server, Kali et Metasploitable2 (`captures/VM/VM-006`).
- Démarrage par phases : `scripts/vmware/phase-a-siem.ps1` (contrôle RAM et incompatibilité Kali/SIFT).
- Consoles capturées : `captures/VM/VM-001..005`.

---

## 3. Architecture Wazuh

- **wazuh-manager** : 1514/tcp (événements), 1515/tcp (enrôlement `authd`), 55000/tcp (API)
- **wazuh-indexer** : 9200/tcp (local)
- **wazuh-dashboard** : 443/tcp (HTTPS, réseau labo uniquement)
- **filebeat** : collecte vers l'indexer
- Version : **Wazuh v4.11.2** (Manager et agents 005/006 alignés)

Groupes d'agents : `linux-web` (Server) et `forensic` (SIFT) ; le groupe `windows-srv` reste réservé à une extension future sans objet dans le lab. Configuration centralisée : `siem/agents/agent.conf.example` → `/var/ossec/etc/shared/linux-web/agent.conf` (FIM temps réel webroot, `/var/www/html`, `/var/spool/cron`, `/root/.ssh`, `/var/log` ; journaux `secure`, `messages`, `cron`, `nginx/access.log`, journal AR).

Agents actifs (après rotation des secrets et ré-enrôlement) : **005 `server`** (`10.10.0.5`) et **006 `sift`** (`10.10.0.11`), `Active` (`captures/SOC/soc-001`, `SOC-004`).

---

## 4. Installation et configuration

1. Wazuh v4.11.2 tout-en-un installé sur `siem-secucorp-ceh-blue` (fait, services actifs).
2. Enrôlement des agents via `scripts/wazuh/enroll-agent-linux.sh` (mot de passe `WAZUH_AUTHD_PASSWORD` dans le coffre hors dépôt, `use_password=yes`).
3. `logall_json` : positionné par `scripts/wazuh/deploy-wazuh-server.sh`.
4. Règles et décodeurs : `scripts/wazuh/setup-ceh-rules.sh` copie `siem/rules/secucorp_rules.xml`, `siem/rules/secucorp_ioc_rules.xml`, `siem/decoders/secucorp_decoders.xml`, les listes CDB, déclare les listes dans `<ruleset>` d'`ossec.conf` et l'Active Response `secucorp-yara-scan`, publie `agent.conf`, puis valide par `wazuh-analysisd -t`. **Déployé et validé** (`soc-003`).
5. Active Response YARA : `scripts/wazuh/active-response-yara.sh` installé sur les agents `linux-web` (lit le JSON Wazuh sur stdin, copie en quarantaine, hache, scanne avec `yara` 4.5.2, émet `YARA_MATCH file=… sha256=…` vers syslog, décodé par `secucorp-yara-ar`, règle 100140).
6. Corrections live documentées : parent 5760 pour 100120 (renumérotation sshd 4.11.2), webroot `/usr/share/nginx/html`, listes CDB en LF strict, `etc/lists` en 770, commande AR déclarée dans `etc/shared/ar.conf`, fichier YARA corrigé (`$__POST` → `$_POST`).

---

## 5. Matrice des sources (collectées)

| Source | Machine | Canal / fichier | Format |
|--------|---------|-----------------|--------|
| Linux auth (RHEL/Alma) | Server | `/var/log/secure` | syslog |
| Linux syslog | Server | `/var/log/messages` | syslog |
| Cron | Server | `/var/log/cron` | syslog |
| Nginx | Server | `/var/log/nginx/access.log` | nginx |
| FIM | Server | `/usr/share/nginx/html`, `/var/www/html`, `/var/spool/cron`, `/root/.ssh`, `/var/log` | syscheck |
| Active Response | Server | journal `yara-ar` | syslog |
| Linux auth / syslog | Metasploitable2 | non collecté (pas d'agent Wazuh i386) | — |
| Windows (Security/System/PowerShell/Sysmon/AD) | aucune VM Windows | non collecté | — |

---

## 6. Règles de détection (déployées et validées)

`siem/rules/secucorp_rules.xml` (23 règles, IDs 100101–100140) :

- Brute force SSH (100101, 100103, 100120) — T1110.001, T1078. **Validées en live**.
- Brute force / compte Windows (100102, 100104, 100105, 100121, 100130) — présentes mais **inactives** sans VM Windows.
- Création de compte / ajout groupe Linux (100131 → 5902 ; 100139 → 2960/2961) — T1136.001, T1098. **Validées en live**.
- PowerShell et reconnaissance Windows (100106, 100107, 100108, 100132) — inactives sans VM Windows.
- Persistance (100109, 100133, 100134 crontab → 2832/2833, 100136 `authorized_keys` via FIM 550/554) — T1543.003, T1053.003/005, T1098.004. **Validées en live**.
- Web (100110 requête suspecte → 31100 + `<url>` ; 100111 nouveau `.php` via FIM 554) — T1190, T1505.003. **Validées en live**.
- Effacement de journaux (100137 → FIM 553 sous `/var/log` ; 100112 Windows inactif) — T1070.001. **Validée en live**.
- YARA via Active Response (100140 → décodeur `secucorp-yara-ar`) — T1204.002. **Validée en live**.

`siem/rules/secucorp_ioc_rules.xml` (100201–100204) : IP IoC (SSH/web via liste CDB `address_match_key`), hash SHA-256 en FIM (champ `sha256`, `match_key`), nom de webshell, persistance Windows (inactive). **100201/100202/100203 validées en live**.

**Validation :** `wazuh-analysisd -t` OK ; `wazuh-logtest` : 100120, 100101, 100103, 100110, 100131, 100134, 100140, 100202, 100203 (`soc-002`). FIM validé en conditions réelles. **Bilan : 14 règles SecuCorp déclenchées** (`ATT-008`, `SOC-005`, `SOC-006`).

**Limites :** aucune règle « volume sortant anormal » (pas de télémétrie réseau) ; 11 règles Windows/Sysmon non testables ; un seul type d'alerte par événement pour des règles sœurs partageant un `if_sid`.

---

## 7. Tableau de bord SOC (L3)

Tableau de bord Wazuh opérationnel et capturé (`captures/SOC/`) :

- `SOC-004` : module Endpoints — Agents (2), 005 `server` et 006 `sift` actifs ;
- `SOC-005-01..05` : Threat Hunting / Events, `manager.name: siem` — 100101 (2 hits), 100103, 100111 ou 100203, 100140 (3 hits), 100137 ;
- `SOC-006` : module MITRE ATT&CK — évolution des alertes, top tactiques, techniques par agent.

Export de référence : `siem/dashboards/secucorp_dashboard.json` (6 visualisations). Calque ATT&CK Navigator : `05-Annexes/attck-navigator-layer-INC-2026-001.json`.

---

## 8. Limites connues

| Limite | Conséquence | Traitement |
|--------|-------------|------------|
| Metasploitable2 sans agent | Cible non supervisée ; reconnaissance nmap non détectée (T1046) | Documentée ; recommandation d'extension/réseau isolé |
| Aucune VM Windows | 11 règles Windows/Sysmon/AD inertes | Documentées comme non testées ; proposition de VM de test |
| Pas de télémétrie réseau (Zeek/Suricata) | Pas de détection d'exfiltration/volume sortant ; T1046 non vu | Hors périmètre actuel, recommandation long terme |
| Pas de NTP | Dérive d'horloge après reprise de suspension | Horodatages Manager de référence ; recommandation NTP |
| FIM `/var/log` créations non temps réel ; AR sur `modified` inconstant | Effacement détecté seulement sur modification | Documenté ; collecte syslog complémentaire |
| YARA d'abord défectueux (`$__POST`) | 2 scans AR sans détection exploitable | Corrigé en cours d'exercice ; revalidé (`eicar_test_file` → 100140) |
| Secrets historiques dans l'ancien Git | Risque de compromission du labo | Historique rechargé sans secrets ; rotation des clés/mots de passe ; hors dépôt |
