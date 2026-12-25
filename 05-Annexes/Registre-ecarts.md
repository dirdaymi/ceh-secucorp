titre: Registre d'écarts au sujet
tags: [annexe, ecarts, questions]
---

# Registre d'écarts — Projet SIEM Forensique SecuCorp

Écarts constatés par rapport au sujet `Projet SIEM Forensique.docx` et questions à poser à l'enseignant.

| # | Élément | Sujet | Réalisation retenue | Justification / Écarts | Statut |
|---|---------|-------|---------------------|------------------------|--------|
| E-01 | Réseau | Labo traversant Internet dans un tunnel WireGuard chiffré | **vmnet host-only isolé** `10.10.10.0/24`, aucune sortie Internet | Contrainte RAM 16 Go + pas de `gw-secucorp`/WireGuard/DDNS demandée. Isolation plus simple et sûre. | Validé |
| E-02 | Architecture | 6 VM sur 2 PC (Louki 16 Go + Soufiane 32 Go) | **1 PC unique 16 Go**, 6 VM démarrées par phases (max 15 Go alloués) | Seul un PC hôte disponible. Démarrage/arrêt par phases documenté (P0, §3.1). | Validé |
| E-03 | SIEM RAM | Wazuh recommandé 8 Go | **4 Go** alloués à `siem` | 3 agents seulement, rétention courte, règles optimisées. Indexer réduit si besoin. | Validé |
| E-04 | OS PC-USER | Windows 10 Enterprise LTSC | **Windows Server 2025** (clone de `srv-ad`) | Aucune ISO Windows 10 dans `04_RESSOURCES\02_Appliances\OS`. Prefetch/Amcache/UserAssist/registre disponibles. | À confirmer |
| E-05 | Faiblesse volontaire | — | SSH par mot de passe activé sur `srv-web` | Cible possible de brute force (D1/D2). Noté comme faiblesse assumée. | Validé |
| E-06 | Analyse mémoire | Volatility 3 sur Windows ET Linux | **Windows uniquement** (`pc-user`) | Volatility Linux exige une table de symboles du noyau exact ; non exigé par le sujet. `srv-web` analysé au disque et aux journaux. | Validé |
| E-07 | Livrables format | XLSX / PPTX / PDF exigés | **CSV + MD + JSON + XML + STIX + PDF (via pymupdf)** | Bibliothèques openpyxl/python-pptx non disponibles sur l'hôte. CSV et MD sont des formats acceptés par le sujet (« CSV / XLSX », « PPTX ou PDF »). PDF généré avec pymupdf. | À finaliser |

## Questions à poser à l'enseignant

1. L'utilisation de Windows Server 2025 pour `pc-user` (au lieu de Windows 10) est-elle acceptable pour l'analyse forensique (Prefetch, Amcache, UserAssist) ?
2. Le format CSV (au lieu de XLSX) pour L4/L5 et MD (au lieu de PPTX) pour L7 est-il acceptable, sous réserve de fournir un PDF ?
3. La démonstration de l'attaque peut-elle être simulée (scénario rédigé + preuves construites) si les VM ne peuvent pas toutes tourner simultanément sur l'hôte 16 Go ?
