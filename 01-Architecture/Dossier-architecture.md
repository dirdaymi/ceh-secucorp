titre: Dossier d'architecture et documentation technique du SIEM (L2)
tags: [siem, architecture, livrable-L2]
---

# Dossier d'architecture — Labo SecuCorp et SIEM Wazuh

> [!warning] Document hérité — audit du 2026-12-25
> Ce document décrit le scénario historique (réseau `10.10.10.0/24`, VM `srv-web`/`srv-ad`/`pc-user`, Server Windows) et non le lab réel. Source unique : `01-Architecture/Valeurs-de-reference.md` (VMnet10 `10.10.0.0/24`, 5 clones `-ceh-blue`, Server AlmaLinux, Kali hors réseau à corriger). Voir `AUDIT-REMEDIATION-2026-12-25.md`. Ne pas présenter ce document comme une preuve d'exécution.


Ce dossier est le livrable **L2** (documentation technique du SIEM). Il sert aussi de base aux sections 3 (*Architecture du SIEM déployé*) et 4 (*Méthodologie*) du rapport d'incident. Les valeurs chiffrées viennent de [[Valeurs-de-reference]].

## 1. Contexte et objectifs

SecuCorp est une PME fictive qui héberge une application web interne (DVWA), un serveur de fichiers et un annuaire Active Directory, sans supervision centralisée. Le labo reproduit ce périmètre pour :

1. centraliser, corréler et visualiser les journaux (partie A — SIEM) ;
2. détecter puis investiguer une attaque inconnue de l'analyste (partie B — Investigation) ;
3. acquérir et analyser les preuves en préservant leur intégrité (partie C — Forensique).

## 2. Exigences du sujet et réponse apportée

| Exigence | Réponse | Où |
|----------|---------|-----|
| Réseau virtuel local isolé (pas d'Internet) | `vmnet` host-only `10.10.10.0/24`, pas de `gw-secucorp`, pas de WireGuard, pas de DDNS | §3, [[Valeurs-de-reference]] |
| RAM hôte max 16 Go | VM démarrées par phases, max 15 Go alloués (phase B) | [[Valeurs-de-reference#3. Budget RAM]] |
| SIEM : Wazuh (recommandé par le sujet) | Wazuh 4.x tout-en-un (manager, indexer, dashboard) | §6, [[PA1-Deploiement-SIEM]] |
| Agents sur cibles Windows et Web | Agent Wazuh sur `srv-ad`, `pc-user`, `srv-web` | [[PA1-Deploiement-SIEM]] |
| Logs Windows (Security/System/PowerShell/Sysmon), Linux (auth.log/syslog/auditd), Web (Apache), AD | Matrice des sources | §7, [[PA2-Collecte-logs]] |
| ≥ 8 règles de détection reliées à MITRE ATT&CK | 12 détections (≥ 8 exigées), règles `1001xx` | §8, [[PA3-Regles-detection]] |
| Tableau de bord SOC | 1 tableau de bord, 6 visualisations, export JSON | [[PA4-Tableau-de-bord-SOC]] |
| Horodatage UTC | Toutes les VM en UTC, NTP interne | [[Valeurs-de-reference#6. Temps et horodatage]] |

## 3. Schéma réseau (vmnet host-only isolé)

```mermaid
flowchart LR
  subgraph HOTE["PC hôte unique — 16 Go RAM — vmnet host-only 10.10.10.0/24 (isolé, pas d'Internet)"]
    SIEM["siem-secucorp<br/>10.10.10.10<br/>Wazuh manager + indexer + dashboard<br/>4 Go RAM"]
    WEB["srv-web-secucorp<br/>10.10.10.20<br/>Apache + PHP + DVWA<br/>2 Go RAM"]
    AD["srv-ad-secucorp<br/>10.10.10.30<br/>DC secucorp.local + DNS<br/>4 Go RAM"]
    PC["pc-user-secucorp<br/>10.10.10.40<br/>Poste Windows (forensique)<br/>3 Go RAM"]
    ATK["attacker-secucorp<br/>10.10.10.66<br/>Kali (équipe rouge)<br/>2 Go RAM — phase B seulement"]
    FOR["forensic-secucorp<br/>aucune carte réseau après install<br/>SIFT + Volatility 3<br/>4 Go RAM — phase C seulement"]
  end
  NET((("Aucune sortie Internet<br/>(fenêtre d'installation tracée uniquement)")))
  SIEM -. "agent 1514/tcp" .- WEB
  SIEM -. "agent 1514/tcp" .- AD
  SIEM -. "agent 1514/tcp" .- PC
  HOTE -. "navigateur https:443" .- SIEM
  HOTE -. "accès console VMware" .- FOR
```

> [!note] Version « rapport »  
> Le schéma Mermaid suffit pour la navigation. Pour le PDF, redessiner le même schéma dans draw.io (`docs/figures/fig-01-architecture.drawio` puis `.png`).

### 3.1 Démarrage par phases (contrainte 16 Go)

| Phase | VM allumées | Objet |
|-------|-------------|-------|
| A | `siem`, `srv-web` | Déploiement Wazuh + agents Linux |
| A (suite) | `siem`, `srv-web`, `srv-ad`, `pc-user` | Enrôlement agents Windows, collecte logs |
| B | `siem`, `srv-web`, `srv-ad`, `pc-user`, `attacker` | Jeu du scénario d'attaque (uniquement pendant l'attaque) |
| C | `forensic` seule | Acquisition sur copies et analyse forensique (images sur disque externe) |

## 4. Choix techniques

| Domaine | Choix | Alternative écartée | Justification |
|---------|-------|---------------------|---------------|
| SIEM | **Wazuh 4.x** tout-en-un | ELK, Splunk Free, Graylog | Recommandé par le sujet ; décodeurs Windows/Sysmon/Apache/auditd natifs ; champ MITRE natif ; déjà pratiqué par l'équipe |
| Télémétrie Windows | **Sysmon** (config *sysmon-modular*, Olaf Hartong) | SwiftOnSecurity | Événements 1, 3, 7, 8, 10, 11, 13, 22 ; annotée MITRE |
| Télémétrie Linux | **auditd** (execve, comptes, cron, SSH) | Sysmon for Linux | Natif, décodé par Wazuh |
| Application web | **DVWA** | WordPress vulnérable | SQLi, upload fichier, exécution de commandes sans plugin |
| Station forensique | Ubuntu 22.04 + outils SIFT installés à la main | SIFT OVA complet | Plus léger, outils maîtrisés un par un |
| Mémoire Windows | Instantané VMware avec mémoire (`.vmem`) + WinPmem en contre-vérification | DumpIt | N'altère pas la machine analysée |
| Disque | Copie du `.vmdk` puis conversion image brute (`qemu-img`) | FTK Imager en direct | Acquisition « à froid », reproductible, hachée à chaque étape |

## 5. Isolation du laboratoire (règle d'or)

| Mesure | Effet | Test de preuve |
|--------|-------|----------------|
| `vmnet` host-only `10.10.10.0/24` | aucune route vers Internet | `curl -m 5 https://example.com` échoue depuis chaque VM |
| Pas de NAT, pas de pont vers la box | le labo n'atteint pas l'extérieur | `ip route` / `route print` sans passerelle par défaut |
| Fenêtre d'installation tracée | Internet ouvert temporairement pour installer, puis refermé avant J3 | [[Journal-de-bord]] + capture de la règle |
| Aucun vrai logiciel malveillant | l'attaque n'utilise que des outils Kali et des scripts écrits par l'équipe | revue du scénario après révélation |
| `forensic` sans carte réseau après installation | les preuves ne sortent pas | paramètres VMware (carte retirée) |

Le fait que le labo soit totalement isolé (pas de sortie Internet) est déclaré comme la configuration de référence. Un écart éventuel (fenêtre d'installation) est consigné dans [[Registre-ecarts]].

## 6. Architecture de Wazuh

```mermaid
flowchart TB
  subgraph agents["Agents Wazuh"]
    A1["srv-ad<br/>Security, System, Sysmon,<br/>PowerShell, Directory Service"]
    A2["pc-user<br/>Security, System, Sysmon, PowerShell"]
    A3["srv-web<br/>auth.log, syslog, auditd,<br/>Apache access/error, FIM /var/www"]
  end
  subgraph siem["siem-secucorp 10.10.10.10"]
    M["wazuh-manager<br/>décodeurs → règles → alertes"]
    I["wazuh-indexer<br/>index wazuh-alerts-* (+ archives)"]
    D["wazuh-dashboard<br/>https://10.10.10.10:443"]
  end
  A1 & A2 & A3 -- "1514/tcp chiffré" --> M
  M -- "Filebeat 9200" --> I
  D -- "9200" --> I
```

| Composant | Rôle | Port |
|-----------|------|------|
| wazuh-manager | reçoit les événements, décode, applique les règles, produit les alertes | 1514/tcp (événements), 1515/tcp (enrôlement), 55000/tcp (API) |
| wazuh-indexer | stocke et indexe les alertes (`wazuh-alerts-4.x-*`) et les événements (`wazuh-archives-*`) | 9200/tcp (local) |
| wazuh-dashboard | interface web, recherche, tableaux de bord, MITRE ATT&CK | 443/tcp |

### 6.1 Configuration centralisée par groupes

Les agents sont rangés en **groupes**. Chaque groupe a un `agent.conf` poussé par le manager ; la configuration de collecte est versionnée à un seul endroit (`siem/shared/<groupe>/agent.conf`).

| Groupe | Agents | Contenu principal |
|--------|--------|-------------------|
| `windows` | `srv-ad`, `pc-user` | canaux Sysmon, PowerShell, Security, System |
| `dc` | `srv-ad` | canal Directory Service, audit avancé |
| `linux-web` | `srv-web` | auditd, Apache, FIM temps réel sur `/var/www/html` |

### 6.2 Archivage de tous les événements

Pour l'investigation, il faut pouvoir chercher aussi les événements qui n'ont **pas** déclenché d'alerte. `logall_json` est activé sur le manager et l'index `wazuh-archives-*` est indexé par Filebeat. Coût : environ 1 à 3 Go de disque pour la durée du projet.

## 7. Matrice des sources de logs (A2)

| Source exigée | Machine | Canal / fichier | Format Wazuh | Exemples d'événements utiles |
|---------------|---------|-----------------|--------------|------------------------------|
| Windows Security | srv-ad, pc-user | `Security` | eventchannel | 4624, 4625, 4648, 4672, 4688, 4698, 4720, 4728, 4732, 4756, 4771, 1102 |
| Windows System | srv-ad, pc-user | `System` | eventchannel | 7045 (service installé), 104 (journal effacé) |
| PowerShell | srv-ad, pc-user | `Microsoft-Windows-PowerShell/Operational` | eventchannel | 4104 (script block) |
| **Sysmon** | srv-ad, pc-user | `Microsoft-Windows-Sysmon/Operational` | eventchannel | 1 (processus), 3 (réseau), 10 (accès LSASS), 11 (fichier créé), 13 (registre), 22 (DNS) |
| Active Directory | srv-ad | `Security` (audit avancé par GPO) + `Directory Service` | eventchannel | Kerberos/NTLM, comptes, groupes, 5136 (objet modifié) |
| Linux auth | srv-web | `/var/log/auth.log` | syslog | sshd, sudo, useradd |
| Linux syslog | srv-web | `/var/log/syslog` | syslog | cron, services |
| auditd | srv-web | `/var/log/audit/audit.log` | audit | execve, modif `/etc/passwd`, crontab, clés SSH |
| Apache access / error | srv-web | `/var/log/apache2/access.log`, `error.log` | apache | requêtes DVWA, injections, webshell |
| Intégrité des fichiers | srv-web | FIM temps réel sur `/var/www/html` | syscheck | dépôt d'un webshell |

## 8. Règles de détection (A3) — résumé

| Détection | Règles | Contenu | Technique MITRE | Niveau |
|-----------|--------|---------|-----------------|--------|
| D1 | 100101 | Brute force SSH (≥ 8 échecs en 120 s, même IP) | T1110.001 | 10 |
| D2 | 100102 | Brute force / pulvérisation Windows-AD (4625, 4771, 4776 ; ≥ 8 en 120 s) | T1110.001, T1110.003 | 10 |
| D3 | 100103, 100130 | Connexion réussie après un brute force (SSH, Windows) | T1110, T1078 | 13 |
| D4 | 100104, 100131 | Création de compte (4720, `useradd`) | T1136.002, T1136.001 | 8 |
| D5 | 100105 | Ajout à un groupe privilégié (4728, 4732, 4756) | T1098 | 12 |
| D6 | 100106, 100132 | PowerShell encodé, caché ou téléchargement en mémoire | T1059.001, T1027 | 12 |
| D7 | 100107, 100108 | Commandes de reconnaissance, puis rafale (≥ 4 en 60 s) | T1033, T1087.002, T1069.002 | 6 / 10 |
| D8 | 100109, 100133, 100136, 100134 | Service, tâche planifiée, cron ou clé SSH ajoutés | T1543.003, T1053.005, T1053.003, T1098.004 | 10-11 |
| D9 | 100110 | Requête web suspecte (injection SQL, traversée, commande) | T1190 | 8 |
| D10 | 100111, 100135 | Fichier PHP déposé dans la racine web ; `www-data` lance un programme | T1505.003 | 13 |
| D11 | 100112, 100137 | Effacement de journaux (1102, 104, `wevtutil cl`) | T1070.001 | 14 |
| D12 | 100113 | Volume sortant anormal vers l'extérieur (≥ 10 Mo en une connexion) | T1048, T1041 | 12 |

Briques de niveau 5 (pas d'alerte seules) : 100120 (échec Windows), 100122 (échec SSH), 100125 (événement Zeek, niveau 0).

Le détail (XML, tests, captures) est dans [[PA3-Regles-detection]] et `siem/rules/secucorp_rules.xml`.

## 9. Station forensique

| Élément | Valeur |
|---------|--------|
| Système | Ubuntu 22.04 (+ outils SIFT installés à la main) ou appliance SIFT OVA |
| Réseau | aucune carte réseau après installation des outils |
| Disque des preuves | disque virtuel séparé de 150 Go, monté sur `/evidence` |
| Organisation | `/evidence/original/` (lecture seule après hachage), `/evidence/work/` (copies de travail), `/evidence/reports/` (sorties d'outils) |
| Outils | Volatility 3 (+ symboles Windows hors ligne), The Sleuth Kit, Autopsy, Plaso, RegRipper, Chainsaw, Hayabusa, python-evtx, `ewf-tools`, `qemu-utils`, YARA, Wireshark |
| Recherche de réputation | depuis le navigateur du PC hôte, **par hash uniquement**, jamais d'envoi de fichier |

## 10. Sécurité du SIEM lui-même

- Interface Wazuh accessible uniquement depuis le réseau labo ; mot de passe `admin` changé, rangé dans `<VAULT:wazuh-admin>`.
- Enrôlement des agents protégé par mot de passe (`authd.pass`).
- Instantané VMware `siem-J3-regles-validees` avant l'attaque : retour à un SIEM sain si nécessaire.
- Les journaux du SIEM sont eux-mêmes une preuve : export des alertes de la période d'attaque (`EV-0xx_siem_logs`) haché et inscrit dans la chaîne de traçabilité.

## 11. Limites connues

| Limite | Conséquence | Mitigation |
|--------|-------------|------------|
| Wazuh à 4 Go au lieu de 8 recommandés | indexation plus lente | 3 agents seulement, rétention courte, règles optimisées |
| Pas de déchiffrement TLS | contenu HTTPS invisible | DVWA servi en HTTP (labo) |
| Analyse mémoire Linux non exigée | Volatility Linux demande une table de symboles du noyau exact | mémoire analysée sur `pc-user` ; `srv-web` analysé au disque et aux journaux |
| Un seul hôte 16 Go | toutes les VM ne peuvent pas tourner ensemble | démarrage/arrêt par phases (voir §3.1) |
| Scénario joué par un membre de l'équipe | risque de biais | scénario scellé par hash, investigation gelée avant révélation |
