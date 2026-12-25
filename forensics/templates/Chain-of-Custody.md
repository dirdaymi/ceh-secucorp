# ==============================================================================
# forensics/templates/Chain-of-Custody.md — Modèle de fiche de chaîne de traçabilité (L6)
# Une fiche PAR preuve. Exporter en PDF après remplissage.
# Toutes les heures en UTC. Fuseau d'origine des sources précisé.
# ==============================================================================

---
titre: Fiche de chaîne de traçabilité — EV-___
tags: [forensique, livrable-L6, chain-of-custody]
---

# FICHE DE CHAÎNE DE TRAÇABILITÉ — `EV-___`

**Incident :** INC-2026-001 — SecuCorp  
**Classification :** Confidentiel — exercice pédagogique  
**Date de création (UTC) :** [A_COMPLETER_APRES_CAPTURE]

## 1. Identification de la preuve

| Champ | Valeur |
|-------|--------|
| Identifiant | `EV-___` |
| Type | ☐ mémoire ☐ disque ☐ capture réseau ☐ journaux ☐ fichier |
| Description | [A_COMPLETER_APRES_CAPTURE] |
| Machine source (nom, IP labo) | [A_COMPLETER_APRES_CAPTURE] |
| Système d'exploitation | [A_COMPLETER_APRES_CAPTURE] |
| État de la machine à l'acquisition | ☐ en marche ☐ suspendue ☐ éteinte |
| Nom du fichier | `EV-____<machine>_<type>_<AAAAMMJJ>.<ext>` |
| Taille (octets) | [A_COMPLETER_APRES_CAPTURE] |
| Fuseau d'origine de l'horloge source | [A_COMPLETER_APRES_CAPTURE] (ex. UTC) |

## 2. Acquisition

| Champ | Valeur |
|-------|--------|
| Acquise par | [A_COMPLETER_APRES_CAPTURE] |
| Témoin | [A_COMPLETER_APRES_CAPTURE] |
| Début / fin (UTC) | [A_COMPLETER_APRES_CAPTURE] |
| Lieu (PC hôte) | [A_COMPLETER_APRES_CAPTURE] |
| Méthode et outil (version) | ex. suspension VMware → `.vmem` + `.vmss` / `qemu-img convert` |
| Commande exacte | [A_COMPLETER_APRES_CAPTURE] |
| Impact sur la machine | ex. aucun processus lancé dans la VM |
| **SHA-256 à l'acquisition** | [A_COMPLETER_APRES_CAPTURE] |
| Support de stockage | ex. disque externe « PREUVES-01 », n° de série ___ |

## 3. Mouvements (chaque copie, transfert, remise)

| # | Date-heure (UTC) | De | À | Motif | Support | SHA-256 vérifié | Identique ? |
|---|------------------|----|---|-------|---------|-----------------|-------------|
| 1 | | | | copie vers support externe | | | ☐ oui ☐ non |
| 2 | | | | remise pour analyse | | | ☐ oui ☐ non |
| 3 | | | | réception, `chattr +i` | | | ☐ oui ☐ non |

## 4. Copies de travail dérivées

| Copie | Commande de dérivation | SHA-256 | Date (UTC) |
|-------|----------------------|---------|------------|
| `EV-___ _WORK.raw` | `qemu-img convert -f vmdk -O raw …` | | |

## 5. Analyses réalisées

| Date (UTC) | Analyste | Outil (version) | Sur (original / copie) | Sortie |
|------------|----------|-----------------|------------------------|--------|
| | | | copie | |

## 6. Vérification finale

| Champ | Valeur |
|-------|--------|
| Date (UTC) | [A_COMPLETER_APRES_CAPTURE] |
| SHA-256 de l'original après analyse | [A_COMPLETER_APRES_CAPTURE] |
| Identique au SHA-256 d'acquisition | ☐ oui ☐ non (si non : explication) |
| Lieu de conservation finale | [A_COMPLETER_APRES_CAPTURE] |
| Destruction prévue | ☐ à la fin du module ☐ autre : |

Signatures : ____________________  ____________________
