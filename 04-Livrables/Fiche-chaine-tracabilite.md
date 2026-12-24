---
titre: Fiche de chaîne de traçabilité (modèle, L6)
tags: [forensique, livrable-L6, chain-of-custody]
---

# Fiche de chaîne de traçabilité — modèle

Une fiche **par preuve** : copier ce modèle dans `forensique/custody/EV-nnn.md`, remplir, exporter en PDF (livrable **L6**). Toutes les heures en UTC.

---

## FICHE DE CHAÎNE DE TRAÇABILITÉ — `EV-___`

**Incident :** INC-2026-001 — SecuCorp  **Classification :** Confidentiel — exercice pédagogique

### 1. Identification de la preuve

| Champ | Valeur |
|---|---|
| Identifiant | `EV-___` |
| Type | ☐ mémoire ☐ disque ☐ capture réseau ☐ journaux ☐ fichier |
| Description | |
| Machine source (nom, IP labo) | |
| Système d'exploitation | |
| État de la machine à l'acquisition | ☐ en marche ☐ suspendue ☐ éteinte |
| Nom du fichier | `EV-___ _<machine>_<type>_<AAAAMMJJ>.<ext>` |
| Taille (octets) | |

### 2. Acquisition

| Champ | Valeur |
|---|---|
| Acquise par | |
| Témoin | |
| Début / fin (UTC) | |
| Lieu (PC hôte) | |
| Méthode et outil (version) | ex. suspension VMware Workstation 17.x → `.vmem` + `.vmss` |
| Commande exacte | |
| Impact de l'acquisition sur la machine | ex. aucun processus lancé dans la VM |
| **SHA-256 à l'acquisition** | |
| Support de stockage | ex. disque externe « PREUVES-01 », n° de série ___ |

### 3. Mouvements (chaque copie, transfert ou remise)

| # | Date-heure (UTC) | De (nom, signature) | À (nom, signature) | Motif | Support | SHA-256 vérifié | Identique ? |
|---|---|---|---|---|---|---|---|
| 1 | | | | copie vers support externe | | | ☐ oui ☐ non |
| 2 | | Soufiane Majd | Louki {{nom}} | remise pour analyse | | | ☐ oui ☐ non |
| 3 | | Louki | `/evidence/original` (forensic) | réception, `chattr +i` | | | ☐ oui ☐ non |

### 4. Copies de travail dérivées

| Copie | Commande de dérivation | SHA-256 | Date (UTC) |
|---|---|---|---|
| `EV-___ _WORK.raw` | `qemu-img convert -f vmdk -O raw …` | | |

### 5. Analyses réalisées

| Date (UTC) | Analyste | Outil (version) | Sur (original / copie) | Sortie |
|---|---|---|---|---|
| | | | copie | |

### 6. Vérification finale

| Champ | Valeur |
|---|---|
| Date (UTC) | |
| SHA-256 de l'original après analyse | |
| Identique au SHA-256 d'acquisition | ☐ oui ☐ non (si non : explication) |
| Lieu de conservation finale | |
| Destruction prévue | ☐ à la fin du module ☐ autre : |

Signatures : Louki {{nom}} ______  Soufiane Majd ______
