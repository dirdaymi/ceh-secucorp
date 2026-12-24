---
titre: Modèles de timeline (L4) et d'IoC (L5)
tags: [forensique, livrable-L4, livrable-L5]
---

# Modèles de timeline (L4) et d'IoC (L5)

Fichiers fournis dans `04-Livrables/modeles/` : `timeline.csv`, `ioc.csv` (lignes d'exemple à remplacer), `ioc_to_stix.py`, `secucorp_ioc_rules.xml`. Procédure : [[PC4-Timeline-IoC]].

## Timeline — `timeline.csv` (L4)

Le sujet exige pour chaque événement : **horodatage (UTC), source, description, preuve associée**. Colonnes :

| Colonne | Contenu | Exemple |
|---|---|---|
| `id` | identifiant | `TL-014` |
| `horodatage_utc` | ISO 8601 | `2026-12-15T14:31:02Z` |
| `fuseau_origine_source` | fuseau de l'horloge qui a produit l'événement | `UTC (FIM Wazuh)` |
| `source` | SIEM / Mémoire / Disque / Réseau | `Disque` |
| `machine` | | `srv-web` |
| `compte` | | `www-data` |
| `phase` | reconnaissance, accès initial, exécution, persistance, élévation, mouvement latéral, exfiltration, impact | `Persistance` |
| `description` | une phrase factuelle | |
| `mitre` | ID technique (plusieurs : séparer par `;`) | `T1505.003` |
| `preuve_ev` | preuve(s) | `EV-006` |
| `artefact_ou_requete` | où exactement | `MFT ext4 / alerte 100111` |
| `reference` | capture ou constat | `PC3-5-02` |
| `confiance` | haute / moyenne / faible | `haute` |

Livrer aussi une version `.xlsx` (filtres, figeage de la 1ʳᵉ ligne, mise en couleur par phase).

## IoC — `ioc.csv` (L5)

Colonnes du sujet (**Type, Valeur, Source de la preuve, Contexte**) + compléments :

| Colonne | Contenu |
|---|---|
| `id` | `IOC-01` |
| `type` | `ipv4`, `sha256`, `fichier`, `compte`, `registre`, `tache` (ou `domaine`, `url`) |
| `valeur` | valeur exacte |
| `source_preuve` | Logs web, Disque, AD, Registre, Mémoire, Zeek |
| `preuve_ev` | `EV-nnn` |
| `contexte` | rôle dans l'attaque |
| `premiere_vue_utc`, `derniere_vue_utc` | |
| `mitre` | séparer par `;` |
| `confiance` | haute / moyenne / faible |
| `action_siem` | liste CDB ou règle créée |

Conversion STIX 2.1 : `python3 ioc_to_stix.py ioc.csv ioc_INC-2026-001_stix.json` (testé : produit un `Bundle` avec un `Indicator` par IoC, un `AttackPattern` par technique et les relations `indicates`).
