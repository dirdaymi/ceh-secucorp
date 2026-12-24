titre: Valeurs de référence (source unique)
tags: [siem, reference, adressage]
---

# Valeurs de référence — source unique

> [!important] Règle  
> Toute adresse, tout nom, tout port et toute taille RAM utilisée dans le playbook vient d'ici. Pour changer une valeur, changez-la **ici d'abord**, cherchez-la dans le coffre (`Ctrl+Shift+F`) et mettez à jour les pages concernées dans le **même commit**.

## 1. Variables du projet

| Variable | Valeur | Remarque |
|----------|--------|----------|
| Société fictive | SecuCorp | imposée par le sujet |
| Domaine AD | `secucorp.local` | NetBIOS : `SECUCORP` |
| Équipe | Abdel-hamid Mahamat LOUKI, Soufiane Majd | |
| Année universitaire | 2026-2027 | Semestre 9 |
| Réseau labo (LAN SecuCorp) | `10.10.10.0/24` | **vmnet host-only / interne uniquement**, isolé d'Internet |
| Passerelle interne (optionnelle) | `10.10.10.1` | hôte ou VM légère, aucun routage vers Internet |
| SIEM Wazuh (manager+indexer+dashboard) | `10.10.10.10` | |
| Port agent Wazuh | TCP 1514 | événements |
| Port enrôlement Wazuh | TCP 1515 | agents |
| Port API Wazuh | TCP 55000 | |
| Interface web Wazuh | TCP 443 (HTTPS) | uniquement depuis le réseau labo |
| Fuseau de toutes les VM | **UTC** | `timedatectl set-timezone UTC` / `tzutil /s "UTC"` |
| Format horodatage livrables | ISO 8601 | `2026-12-15T14:03:22Z` |
| Identifiant incident | `INC-2026-001` | |
| Fichier de référence sujet | `Projet SIEM Forensique.docx` | |

> [!warning] Réseau isolé  
> Ce laboratoire n'utilise **pas** de `gw-secucorp`, **pas** de WireGuard, **pas** de DDNS et **pas** de sortie Internet. Toutes les VM sont sur un `vmnet` host-only (ou interne) dédié. Une fenêtre d'installation tracée peut être ouverte temporairement pour télécharger les paquets, puis est refermée avant J3.

## 2. Machines virtuelles (périmètre réduit, 16 Go hôte)

Les VM sont créées à partir des images de `C:\Users\amlou\Documents\LOUKI\MUNDIAPOLIS\04_RESSOURCES\02_Appliances\OS` ou par clonage (hors `ARTEX`).  
Elles sont **démarrées par phases** pour ne jamais dépasser 16 Go de RAM allouée au total sur l'hôte.

| VM | Rôle (sujet) | OS (source) | vCPU | RAM | Disque | Réseau vmnet | Phase d'usage |
|----|--------------|-------------|------|-----|--------|--------------|----------------|
| `siem-secucorp` | SIEM Wazuh all-in-one | ubuntu-24.04.5-live-server-amd64.iso | 2 | 4 Go | 60 Go | host-only | A, B, C (veille) |
| `srv-web-secucorp` | SRV-WEB (Apache + PHP + MariaDB + DVWA) | ubuntu-24.04.5-live-server-amd64.iso | 1 | 2 Go | 20 Go | host-only | A, B |
| `srv-ad-secucorp` | SRV-AD (AD DS + DNS + PDC) | Win-SRV-2025-fr.iso | 2 | 4 Go | 60 Go | host-only | A, B |
| `pc-user-secucorp` | PC-USER (poste Windows, cible forensique) | Win-SRV-2025-fr.iso (clone) | 1 | 3 Go | 60 Go | host-only | B, C (image) |
| `attacker-secucorp` | ATTACKER (Kali) | kali-linux-2026.2-installer-netinst-amd64.iso | 2 | 2 Go | 40 Go | host-only | B uniquement (pendant l'attaque) |
| `forensic-secucorp` | FORENSIC (station d'analyse, SIFT) | sift-2026-04-22.ova | 2 | 4 Go | 80 Go + disque preuves 150 Go | host-only (carte retirée après install) | C uniquement |

> [!tip] Pourquoi Windows Server 2025 pour `pc-user`  
> Aucune ISO Windows 10 n'est disponible dans `04_RESSOURCES\02_Appliances\OS`. `pc-user` est donc un clone de `srv-ad` configuré en poste de travail (Prefetch, Amcache, UserAssist, registre, Sysmon disponibles). L'adaptation est documentée dans [[Registre-ecarts]].

## 3. Budget RAM par phase (hôte 16 Go — ne jamais dépasser)

| Phase | VM allumées simultanément | RAM allouée | Marge hôte |
|-------|---------------------------|-------------|------------|
| A — Déploiement SIEM | `siem` 4 Go + `srv-web` 2 Go | **6 Go** | ~10 Go |
| A — Collecte logs (agents) | `siem` 4 + `srv-web` 2 + `srv-ad` 4 + `pc-user` 3 | **13 Go** | ~3 Go |
| B — Attaque (équipe rouge) | `siem` 4 + `srv-web` 2 + `srv-ad` 4 + `pc-user` 3 + `attacker` 2 | **15 Go** | ~1 Go |
| C — Forensique (acquisition + analyse) | `forensic` 4 Go (seule, images copiées depuis le stockage externe) | **4 Go** | ~12 Go |

**Règle d'or :** ne jamais allumer `attacker` en même temps que `forensic` ; arrêter/mettre en pause les VM non nécessaires à la phase en cours. Total RAM allouée en phase B (la plus gourmande) : **15 Go < 16 Go**.

## 4. Flux réseau (vmnet host-only, pare-feu interne)

| Source | Destination | Ports | Règle |
|--------|-------------|-------|-------|
| Lab `10.10.10.0/24` | Lab `10.10.10.0/24` | tout | réseau plat PME (mouvement latéral possible) |
| Agents | `siem` | tcp/1514, tcp/1515 | envoi événements + enrôlement |
| Navigateur hôte (Louki) | `siem` | tcp/443 | interface Wazuh (via vmnet) |
| Tout | Internet réel | **refusé** | isolation absolue (sauf fenêtre d'installation tracée) |

> [!note] Pas de WireGuard  
> Contrairement à une version antérieure du coffre, il n'y a **pas** de hub WireGuard, pas de `lab-gw`, pas de tunnel chiffré et pas de DDNS. L'isolement est assuré par le `vmnet` host-only de VMware.

## 5. Comptes

| Compte | Où | Usage |
|--------|-----|-------|
| `louki` | `siem`, `forensic` | administration Linux côté bleu |
| `soufiane` | `srv-web`, `attacker` | administration Linux côté infra et rouge |
| `SECUCORP\Administrator` | AD | compte intégré, mot de passe `<VAULT:ad-administrator>` |
| `SECUCORP\adm.soufiane` | AD | administrateur du domaine nominatif |
| `SECUCORP\a.benali` | AD | employée fictive, session quotidienne sur `pc-user` |
| `SECUCORP\k.idrissi` | AD | technicien IT fictif, membre de `GG-IT-Support` |
| `SECUCORP\svc-backup` | AD | compte de service fictif |
| `admin` | Wazuh | interface, mot de passe `<VAULT:wazuh-admin>` |
| `admin` | DVWA | identifiants par défaut DVWA, niveau `low` |

## 6. Temps et horodatage

| Élément | Valeur |
|---------|--------|
| Fuseau de toutes les VM | **UTC** |
| Source NTP | `srv-ad` (PDC) pour Windows ; `siem` (chrony) pour Linux |
| Fuseau des PC hôtes | `Africa/Casablanca` (à citer comme fuseau d'origine des captures prises sur l'hôte) |
| Format dans tous les livrables | ISO 8601 `2026-12-15T14:03:22Z` |

## 7. Identifiants des preuves

| Élément | Format | Exemple |
|---------|--------|---------|
| Identifiant de preuve | `EV-<nnn>` | `EV-001` |
| Nom de fichier | `EV-<nnn>_<machine>_<type>_<AAAAMMJJ>.<ext>` | `EV-001_pc-user_mem_20261215.vmem` |
| Types | `mem`, `disk`, `logs`, `pcap`, `file` | |
| Copie de travail | même nom + `_WORK` | `EV-002_pc-user_disk_20261215_WORK.raw` |
| Stockage | disque externe « PREUVES-01 » + `/evidence` de `forensic` | **jamais dans Git** |

## 8. Identifiants des règles Wazuh

| Plage | Contenu |
|-------|---------|
| `100100-100199` | règles de détection de la partie A3 (voir [[PA3-Regles-detection]]) |
| `100200-100299` | règles issues des IoC (partie C5) |
| Fichier | `siem/rules/secucorp_rules.xml` et `siem/rules/secucorp_ioc_rules.xml` |
| Listes CDB | `siem/lists/secucorp-ioc-ip`, `siem/lists/secucorp-ioc-hash` |
