---
titre: Valeurs de référence (source unique) — CEH Blue Team Wazuh
tags: [siem, reference, ceh, adressage, wazuh]
---

# Valeurs de référence — source unique (CEH Blue Team / Wazuh)

> [!important] Règle
> Toute adresse, tout nom, tout port, toute version Wazuh et toute taille RAM utilisée dans les documents actifs vient d'ici. En cas de divergence avec un ancien document (`Dossier-architecture.md`, `02-Playbook/`, `README.md` d'une ancienne branche), **ce fichier prime**. Les valeurs marquées « observé » ont été relevées en lecture seule sur les clones le 2026-12-25 ; celles marquées « cible » restent à confirmer ou à configurer.

## 1. Réalité constatée le 2026-12-25 (UTC)

Relevé en lecture seule (`vmrun list`, `vmrun getGuestIPAddress`, lecture des `.vmx`, sorties terminal archivées dans `captures/REAL/`). Aucune VM n'a été démarrée, arrêtée ni modifiée pendant l'audit.

| Clone (`SecuCorp-Clones\`) | État au relevé | IP observée | Rôle réel constaté | RAM `.vmx` | Réseau |
|----------------------------|----------------|-------------|--------------------|------------|--------|
| `siem-secucorp-ceh-blue` | allumée | `10.10.0.10` | Wazuh Manager + Indexer + Dashboard + Filebeat v4.11.2 (4 services `active`), ports 1514, 1515, 443, 55000 en écoute | 4096 Mo | VMnet10 (host-only) |
| `sift-secucorp-ceh-blue` | allumée | `10.10.0.11` | SIFT (forensique, ClamAV/YARA/TSK/Volatility 3 installés) | 4096 Mo | VMnet10 (host-only) |
| `Server-ceh-blue` | suspendue (acquisie) | `10.10.0.5/24` (**confirmé** par SSH) | **AlmaLinux 9.5**, 1 carte (eth0/ens160), agent Wazuh **005 Active** (groupe `linux-web`), YARA 4.5.2 + AR installés | 2048 Mo | VMnet10 seul (2e carte retirée du .vmx) |
| `kali-ceh-blue` | suspendue (acquisie) | `10.10.0.40/24` (**configuré et confirmé** par SSH à clé) | Kali 2026.3, hostname `kali-ceh-blue`, sshd actif (clé uniquement, mot de passe désactivé) | 2048 Mo | VMnet10 seul (`ethernet0.present` ajouté, carte parasite supprimée) |
| `Metasploitable2-Linux-ceh-blue` | allumée | `10.10.0.20/24` (**confirmé** par ping/SSH) | Cible Linux vulnérable ; **pas d'agent Wazuh** (pas de paquet 4.11.2 pour i386/Ubuntu 8.04) | 512 Mo | VMnet10 seul (config statique posée hors ligne) |

- RAM cumulée des 4 VM allumées : **12 Go** (hôte 16 Go). Avec Metasploitable2 en plus : 12,5 Go.
- Snapshots : **aucun** sur les 5 clones (`vmrun listSnapshots` = 0). Le snapshot `J0-reference` cité dans d'anciens documents **n'existe pas**.
- Aucune preuve de VM invitée n'a été vérifiée par SSH pendant l'audit (accès invité non autorisé).

## 2. Architecture canonique retenue

Réseau host-only VMware **VMnet10**, adressage `10.10.0.0/24` (masque à confirmer par `ip -4 addr` sur les invites ; les adresses `.10` et `.11` observées sont compatibles). Pas de passerelle, pas d'OPNsense, pas de `gw-secucorp`, pas de WireGuard, pas de DDNS, pas de sortie Internet hors fenêtre d'installation tracée.

| VM (clone lié) | IP cible | Rôle | Groupe Wazuh | Phase d'usage |
|----------------|----------|------|--------------|---------------|
| `siem-secucorp-ceh-blue` | `10.10.0.10` (observé) | SIEM Wazuh all-in-one (Manager, Indexer, Dashboard, Filebeat) | — (Manager) | A, B, C (veille) |
| `sift-secucorp-ceh-blue` | `10.10.0.11` (observé) | Station forensique (Volatility 3, Plaso, TSK, YARA, ClamAV) | `forensic` | C uniquement |
| `Server-ceh-blue` | `10.10.0.5/24` (confirmé 2026-12-26) | Serveur cible **AlmaLinux 9.5** (agent **005 Active**) | `linux-web` | A, B |
| `Metasploitable2-Linux-ceh-blue` | `10.10.0.20/24` (confirmé 2026-12-26) | Cible Linux vulnérable — **sans agent** (i386 non supporté par Wazuh 4.x) | - | A, B |
| `kali-ceh-blue` | `10.10.0.40` (**à configurer**, actuellement `172.16.1.223`) | Attaque contrôlée (équipe rouge) | — | B uniquement |

> [!warning] Corrections à faire avant tout test live
> 1. `kali-ceh-blue` : supprimer ou déconnecter la carte hors VMnet10 et lui attribuer une adresse en `10.10.0.x` (cible `.40`).
> 2. `Server-ceh-blue` : confirmer l'adressage (`.5`) et l'absence de 2e carte active ; démarrer les VMware Tools pour obtenir l'IP.
> 3. `Metasploitable2-Linux-ceh-blue` : confirmer l'IP (`.20`) au démarrage.
> 4. Créer un snapshot `J0-reference` **avant** toute simulation, via `vmrun snapshot`, sur les cibles (et non après l'attaque).
> 5. Ne pas laisser Kali et SIFT allumées simultanément (règle du projet). L'état relevé le 2026-12-25 les avait toutes deux allumées : appliquer `scripts/vmware/phase-a-siem.ps1` pour repasser par phases.

## 3. Groupes d'agents Wazuh (réels)

Les groupes `windows`, `dc`, `srv-ad`, `pc-user`, `srv-web` n'existent pas dans le lab actuel (aucune VM Windows). Groupes retenus, alignés sur la configuration de `agent_groups` :

| Groupe | Machines | Contenu centralisé |
|--------|----------|--------------------|
| `linux-web` | `Server-ceh-blue` (AlmaLinux), `Metasploitable2-Linux-ceh-blue` | `siem/agents/agent.conf.example` → `etc/shared/linux-web/agent.conf` (FIM `/var/www/html`, `/var/spool/cron`, `/root/.ssh`, `/var/log` ; localfiles auth/secure/syslog/messages/apache) |
| `forensic` | `sift-secucorp-ceh-blue` | configuration par défaut (aucun `agent.conf` spécifique requis) |
| `windows-srv` | aucun (réservé extension future) | ne pas créer tant qu'aucune VM Windows n'existe |

## 4. Wazuh : version, ports, fichiers

| Élément | Valeur |
|---------|--------|
| Version Manager (observée) | **Wazuh v4.11.2** (`/var/ossec/bin/wazuh-control info`) |
| Version Agents | identique au Manager (4.11.2) |
| Port événements agents | TCP 1514 |
| Port enrôlement (`authd`) | TCP 1515 |
| API Wazuh | TCP 55000 |
| Dashboard | TCP 443 (HTTPS uniquement depuis le réseau labo) |
| Règles de détection | `siem/rules/secucorp_rules.xml`, plage `100100–100199` (23 règles, IDs 100101–100140, dont blocs Windows conservés mais inactifs sans VM Windows) |
| Règles IoC | `siem/rules/secucorp_ioc_rules.xml`, plage `100200–100299` (4 règles : 100201–100204) |
| Décodeur local | `siem/decoders/secucorp_decoders.xml` (`secucorp-yara-ar`) |
| Listes CDB | `siem/lists/secucorp-ioc-ip`, `siem/lists/secucorp-ioc-hash` (à déclarer dans `<ruleset>` d'`ossec.conf`) |
| Configuration agent centralisée | `siem/agents/agent.conf.example` → `etc/shared/linux-web/agent.conf` |
| Déploiement | `scripts/wazuh/deploy-wazuh-server.sh`, `setup-ceh-rules.sh`, `enroll-agent-linux.sh`, `active-response-yara.sh` |
| État de validation | **non validé sur le Manager** : ni `wazuh-analysisd -t`, ni `wazuh-logtest` n'ont été exécutés après réécriture (à faire en phase P2) |

> [!note] Listes IoC
> Les listes CDB versionnées ne contiennent que des **indicateurs de test** (5 SHA-256 de fichiers de test SIFT et l'IP `10.10.0.99` du simulateur de reverse shell). Ce ne sont pas des IoC d'incident. Elles seront remplacées par les indicateurs réels après la simulation.

## 5. Budget RAM par phase (hôte 16 Go)

| Phase | VM allumées simultanément | RAM allouée |
|-------|---------------------------|-------------|
| A — Déploiement SIEM | `siem` 4 Go + `Metasploitable2` 0,5 Go | **4,5 Go** |
| A2 — Collecte logs (agent Server) | `siem` 4 + `Metasploitable2` 0,5 + `Server` 2 | **6,5 Go** |
| B — Attaque contrôlée | `siem` 4 + `Metasploitable2` 0,5 + `Server` 2 + `kali` 2 | **8,5 Go** |
| C — Forensique | `sift` 4 Go seule (Kali et cibles arrêtées) | **4 Go** |

**Règle d'or :** ne jamais allumer `kali` et `sift` en même temps. `scripts/vmware/phase-a-siem.ps1` contrôle le cumul (`-MaxRamGo`, défaut 10 Go) et refuse Kali + SIFT.

## 6. Comptes et secrets

| Compte | Où | Remarque |
|--------|----|----------|
| `louki` | `siem`, `sift` (observation relevée) | administration Linux côté bleu — mot de passe **hors dépôt** |
| `soufiane` | `Metasploitable2`, `kali` | administration Linux infra/rouge — mot de passe **hors dépôt** |
| `admin` | Wazuh Dashboard/API | mot de passe dans le coffre KeePassXC (`<VAULT:wazuh-admin>`), jamais dans Git |
| Enrôlement `authd` | Manager | mot de passe fourni par variable d'environnement `WAZUH_AUTHD_PASSWORD` (coffre), jamais dans Git |

> [!danger] Secrets à révoquer
> Un fichier `forensics/evidence/agent_keys.csv` (clés d'agents) et des mots de passe en clair (ancien `CONFLICTS_ET_CORRECTIONS.md`) ont été présents dans l'historique Git public. Ils ont été retirés de la branche de remédiation, mais **restent dans l'historique** : rotation obligatoire des clés d'agents et des mots de passe concernés, puis purge d'historique (voir `AUDIT-REMEDIATION-2026-12-25.md`).

## 7. Temps et horodatage

| Élément | Valeur |
|---------|--------|
| Fuseau de toutes les VM | **UTC** (`timedatectl set-timezone UTC`) |
| Format dans les livrables | ISO 8601 UTC, ex. `2026-12-25T09:33:26Z` |
| Horloge observée sur le SIEM | `Fri Dec 25 09:33:26 UTC 2026` (capture terminal) |
| Fuseau de l'hôte Windows | `Africa/Casablanca` (à préciser si des captures hôte sont utilisées) |

## 8. Preuves et traçabilité

| Élément | Valeur |
|---------|--------|
| Identifiant de preuve | `EV-<nnn>` (le registre EV-001..EV-025 antérieur est retiré : voir `forensics/evidence/Timeline-UTC.csv`) |
| Stockage des preuves volumineuses | `C:\Evidence\SecuCorp\` (hors Git) — **vide au 2026-12-25** (3 dossiers vides : `captures`, `original`, `work`) |
| Captures | `captures/REAL/` (nom conservé ; contenu requalifié dans `captures/INDEX.md`) |
| Empreintes | SHA-256 des fichiers de test SIFT uniquement (voir `forensics/evidence/IoC.csv`) |

## 9. Statut des acquis (à ne pas suréclamer)

| Élément | Statut réel au 2026-12-25 |
|---------|---------------------------|
| Wazuh v4.11.2 installé, 4 services actifs, ports en écoute | ✅ vérifié (sortie terminal SIEM) |
| 2 agents déclarés sur le Manager : ID 001 `server` (groupe `linux-web`), ID 002 `sift` (groupe `forensic`), IP `any` | ✅ vérifié ; **activation sur les cibles non prouvée** |
| Règles/décodeurs/listes corrigés dans le dépôt | ✅ réécrits ; **non déployés ni testés sur le Manager** |
| Simulation Red/Blue | ❌ jamais exécutée |
| Alertes Wazuh réelles, captures dashboard, timeline d'attaque | ❌ inexistantes |
| Acquisition disque/mémoire | ❌ non réalisée (`C:\Evidence\SecuCorp` vide) |
| Snapshot `J0-reference` | ❌ absent |
| Rapport L1 final | ❌ brouillon non validé (`docs/04-Livrables/latex/main.tex` + PDF d'état d'avancement) |
