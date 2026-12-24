titre: Valeurs de référence (source unique) - CEH Blue Team Wazuh
tags: [siem, reference, ceh, adressage, wazuh]

# Valeurs de référence - source unique (orientation CEH Blue Team / Wazuh)

> [!important] Règle  
> Toute adresse, tout nom, tout port, toute version Wazuh et toute taille RAM utilisée dans le playbook vient d'ici. Pour changer une valeur, changez-la **ici d'abord**, cherchez-la dans le coffre (`Ctrl+Shift+F`) et mettez à jour les pages concernées dans le **même commit**.

## 1. Variables du projet

| Variable | Valeur | Remarque |
|----------|--------|----------|
| Société fictive | SecuCorp | imposée par le sujet |
| Domaine AD | `secucorp.local` | NetBIOS : `SECUCORP` |
| Équipe | Abdel-hamid Mahamat LOUKI, Soufiane Majd | |
| Professeur référent | Khalid Elfahsi | |
| Année universitaire | 2026-2027 | Semestre 9 |
| Incident | `INC-2026-001` | |
| Orientation | CEH — Blue Team / Défensif | Plateforme centrale : Wazuh |
| Phases CEH couvertes | Reconnaissance, Scanning, Gaining Access, Maintaining Access, Covering Tracks | Mapping MITRE ATT&CK sur chaque règle |
| Réseau labo (LAN SecuCorp) | `10.10.10.0/24` | **vmnet host-only / interne uniquement**, isolé d'Internet |
| Passerelle interne | `10.10.10.1` | hôte ou VM légère, aucun routage vers Internet |
| SIEM Wazuh (manager+indexer+dashboard) | `10.10.10.10` | clone `siem-secucorp-ceh-blue` |
| Port agent Wazuh (événements) | TCP 1514 | |
| Port enrôlement Wazuh (agents) | TCP 1515 | |
| Port API Wazuh | TCP 55000 | |
| Interface web Wazuh | TCP 443 (HTTPS) | uniquement depuis le réseau labo |
| Cible Linux/Web (DVWA) | `10.10.10.20` | clone `Metasploitable2-Linux-ceh-blue` |
| Station forensique (SIFT) | `10.10.10.30` | clone `sift-secucorp-ceh-blue` |
| Cible Windows / Server | `10.10.10.50` | clone `Server-ceh-blue` |
| Attaque contrôlée (Kali) | `10.10.10.40` | clone `kali-ceh-blue` — phase B uniquement |
| Fuseau de toutes les VM | **UTC** | `timedatectl set-timezone UTC` / `tzutil /s "UTC"` |
| Format horodatage livrables | ISO 8601 | `2026-12-15T14:03:22Z` |
| Fichier de référence sujet | `Projet SIEM Forensique.docx` | |

> [!warning] Réseau isolé  
> Ce laboratoire n'utilise **pas** de `gw-secucorp`, **pas** de WireGuard, **pas** de DDNS et **pas** de sortie Internet. Toutes les VM sont sur un `vmnet` host-only dédié. Une fenêtre d'installation tracée peut être ouverte temporairement pour télécharger les paquets, puis est refermée avant J3.

## 2. Machines virtuelles (clones liés, périmètre réduit, 16 Go hôte)

Les VM sont créées par **clonage lié** (`vmrun -T ws clone ... linked`) à partir des sources autorisées, avec suffixe `-ceh-blue`, dans `C:\Users\amlou\Documents\Virtual Machines\SecuCorp-Clones\`.  
Elles sont **démarrées par phases** pour ne jamais dépasser 16 Go de RAM allouée au total sur l'hôte.

| VM (clone) | Rôle (CEH Blue) | OS | vCPU | RAM | Disque | Réseau vmnet | Phase d'usage |
|------------|-----------------|-----|------|-----|--------|--------------|----------------|
| `siem-secucorp-ceh-blue` | SIEM Wazuh all-in-one (détection, corrélation, alertes) | ubuntu-64 | 2 | 4 Go | 60 Go | host-only | A, B, C (veille) |
| `Metasploitable2-Linux-ceh-blue` | Cible Linux vulnérable (web, reconnaissance, scan) | linux | 1 | 2 Go | 20 Go | host-only | A, B |
| `Server-ceh-blue` | Cible Windows / agents Wazuh + Sysmon | almalinux-64 | 2 | 2 Go | 60 Go | host-only | A, B |
| `kali-ceh-blue` | Attaque contrôlée (équipe rouge, simulation CEH) | debian13-64 | 2 | 2 Go | 40 Go | host-only | B uniquement (pendant l'attaque) |
| `sift-secucorp-ceh-blue` | Forensique (Volatility 3, Plaso, TSK, YARA, ClamAV) | ubuntu-64 | 4 | 4 Go | 80 Go + disque preuves 150 Go | host-only | C uniquement |

> [!tip] Pourquoi ces cibles  
> `Metasploitable2-Linux` et `Server` servent de cibles pour l'enrôlement des agents Wazuh et la simulation d'attaques CEH. `kali-ceh-blue` joue l'attaquant contrôlé (uniquement pendant la phase B). `sift-secucorp-ceh-blue` est la station d'analyse forensique (phase C).

## 3. Budget RAM par phase (hôte 16 Go - ne jamais dépasser)

| Phase | VM allumées simultanément | RAM allouée | Marge hôte |
|-------|---------------------------|-------------|------------|
| A - Déploiement SIEM | `siem` 4 Go + `Metasploitable2` 2 Go | **6 Go** | ~10 Go |
| A - Collecte logs (agents) | `siem` 4 + `Metasploitable2` 2 + `Server` 2 | **8 Go** | ~8 Go |
| B - Attaque (équipe rouge) | `siem` 4 + `Metasploitable2` 2 + `Server` 2 + `kali` 2 | **10 Go** | ~6 Go |
| C - Forensique (acquisition + analyse) | `sift` 4 Go (seule, images copiées depuis le stockage externe) | **4 Go** | ~12 Go |

**Règle d'or :** ne jamais allumer `kali` en même temps que `sift` ; arrêter/mettre en pause les VM non nécessaires à la phase en cours. Total RAM allouée en phase B (la plus gourmande) : **10 Go < 16 Go**.

## 4. Flux réseau (vmnet host-only, pare-feu interne)

| Source | Destination | Ports | Règle |
|--------|-------------|-------|-------|
| Lab `10.10.10.0/24` | Lab `10.10.10.0/24` | tout | réseau plat PME (mouvement latéral possible) |
| Agents | `siem` | tcp/1514, tcp/1515 | envoi événements + enrôlement |
| Navigateur hôte | `siem` | tcp/443 | interface Wazuh (via vmnet) |
| Tout | Internet réel | **refusé** | isolation absolue (sauf fenêtre d'installation tracée) |

> [!note] Pas de WireGuard  
> Contrairement à une version antérieure du coffre, il n'y a **pas** de hub WireGuard, pas de `lab-gw`, pas de tunnel chiffré et pas de DDNS. L'isolement est assuré par le `vmnet` host-only de VMware.

## 5. Comptes

| Compte | Où | Usage |
|--------|-----|-------|
| `louki` | `siem`, `sift` | administration Linux côté bleu |
| `soufiane` | `Metasploitable2`, `kali` | administration Linux côté infra et rouge |
| `SECUCORP\Administrator` | AD | compte intégré, mot de passe `<VAULT:ad-administrator>` |
| `admin` | Wazuh | interface, mot de passe `<VAULT:wazuh-admin>` |
| `admin` | DVWA | identifiants par défaut DVWA, niveau `low` |

## 6. Temps et horodatage

| Élément | Valeur |
|---------|--------|
| Fuseau de toutes les VM | **UTC** |
| Source NTP | `siem` (chrony) pour Linux ; `Server` pour Windows |
| Fuseau des PC hôtes | `Africa/Casablanca` (à citer comme fuseau d'origine des captures prises sur l'hôte) |
| Format dans tous les livrables | ISO 8601 `2026-12-15T14:03:22Z` |

## 7. Identifiants des preuves

| Élément | Format | Exemple |
|---------|--------|---------|
| Identifiant de preuve | `EV-<nnn>` | `EV-001` |
| Nom de fichier | `EV-<nnn>_<machine>_<type>_<AAAAMMJJ>.<ext>` | `EV-001_siem_mem_20261215.vmem` |
| Types | `mem`, `disk`, `logs`, `pcap`, `file` | |
| Copie de travail | même nom + `_WORK` | `EV-002_siem_disk_20261215_WORK.raw` |
| Stockage | disque externe PREUVES-01 + `C:\Evidence\SecuCorp\` | **jamais dans Git** |

## 8. Version Wazuh

| Élément | Valeur |
|---------|--------|
| Version Manager | à vérifier sur `siem-secucorp-ceh-blue` (`wazuh-version`) |
| Version Agents | identique au Manager (obligatoire pour FIM, SCA, inventaire, Active Response) |
| Format règles | `local_rules.xml` / `secucorp_rules.xml` (Wazuh 4.x) |
| Plage règles détection | `100100-100199` |
| Plage règles IoC | `100200-100299` |
| Fichiers règles | `siem/rules/secucorp_rules.xml`, `siem/rules/secucorp_ioc_rules.xml` |
| Listes CDB | `siem/lists/secucorp-ioc-ip`, `siem/lists/secucorp-ioc-hash` |
