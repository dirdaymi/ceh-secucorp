---
titre: Conventions — captures, commits, format des étapes
tags: [siem, playbook, conventions]
---

# Conventions du playbook

> [!warning] Document hérité — audit du 2026-12-25
> Ce document décrit le scénario historique (réseau `10.10.10.0/24`, VM `srv-web`/`srv-ad`/`pc-user`, Server Windows) et non le lab réel. Source unique : `01-Architecture/Valeurs-de-reference.md` (VMnet10 `10.10.0.0/24`, 5 clones `-ceh-blue`, Server AlmaLinux, Kali hors réseau à corriger). Voir `AUDIT-REMEDIATION-2026-12-25.md`. Ne pas présenter ce document comme une preuve d'exécution.


À lire **avant** la première étape. Toutes les pages du playbook suivent ces règles.

## 1. Format d'une étape

| Rubrique | Contenu |
|---|---|
| **ID** | `<page>-<n>` (ex. `PA3-4` = partie A3, étape 4). Les pages suivent la numérotation du sujet : A1→PA1, B→PB, C1→PC1… |
| **Responsable / Relecteur** | qui fait, qui relit avant le merge |
| **Où** | PC, VM et utilisateur. La première ligne de chaque bloc de commandes l'indique : `# [siem] en tant que louki` |
| **Prérequis** | étapes terminées avant |
| **Objectif** | ce qui doit être vrai à la fin |
| **Commandes** | à copier telles quelles |
| **Vérification** | commande + résultat attendu |
| 📸 **Capture** | ce qu'il faut capturer pour le rapport |
| 💾 **Commit** | ce qu'il faut versionner |
| **Dépannage** | erreurs fréquentes |

## 2. Les captures 📸

Chaque capture est annoncée par un encadré :

> [!example] 📸 CAPTURE `PA3-4-01` — titre
> **Quoi :** ce qui doit être visible.
> **Fichier :** `captures/PA3/PA3-4-01_siem_AAAAMMJJ_louki.png`
> **Rapport :** section du rapport où elle sera insérée.

### Règles obligatoires

1. **Le nom de la machine est visible** dans chaque capture de terminal (invite `louki@siem:~$`, ou `hostname` tapé juste avant).
2. **L'heure est visible** : barre des tâches du PC hôte, ou commande `date -u` / `Get-Date -AsUTC` exécutée juste avant. Le sujet exige que chaque affirmation soit appuyée par une preuve, et une capture sans heure ne date rien.
3. **Requêtes SIEM (B2) : la requête ET le résultat** sont visibles sur la même capture, avec la plage de temps du sélecteur Wazuh. La requête est aussi copiée en texte dans `investigation/requetes.md` (le sujet exige « capture d'écran + requête »).
4. Pas de secret visible : masquer les mots de passe et les clés privées avant le commit (outil de floutage, pas un simple rectangle semi-transparent).
5. Format PNG, nom en minuscules, sans espace ni accent.
6. Une capture = une ligne dans `captures/INDEX.md` (ID, fichier, section du rapport, auteur).

## 3. Les commits 💾

Chaque encadré 💾 indique la branche et le message :

> [!tip] 💾 COMMIT
> **Branche :** `louki/pa3-regles`
> **Fichiers :** `siem/wazuh/rules/secucorp_rules.xml`
> **Message :** `feat(regles): brute force SSH et AD (100101-100103)`

### Préfixes de message

| Préfixe | Usage |
|---|---|
| `feat(<zone>)` | nouvelle configuration, règle, script |
| `fix(<zone>)` | correction |
| `docs` | pages du coffre, rapport |
| `evidence` | **hashes**, fiches de traçabilité, sorties d'outils texte (jamais les images) |
| `chore` | rangement |

Zones : `infra`, `siem`, `collecte`, `regles`, `dashboard`, `investigation`, `forensique`, `timeline`, `ioc`, `rapport`.

### Branches et revue croisée

- Une branche par étape ou groupe d'étapes : `<prenom>/<id>-<sujet>`.
- Merge dans `main` **uniquement par Pull Request** relue par l'autre membre.
- **Exception à l'aveugle** : Soufiane ne pousse rien qui révèle le scénario avant le tag `investigation-gelee` (voir [[PS-Scenario-attaque]]).

## 4. Horodatage dans les notes

Chaque constat écrit dans `investigation/` ou `forensique/` commence par l'heure UTC et la source :

```text
2026-12-15T14:03:22Z | Wazuh alerte 100103 | srv-web | connexion SSH réussie de 10.20.99.66 après 37 échecs
```

## 5. Ce qu'on ne commit jamais

- Images disque et mémoire, fichiers `.vmdk`, `.vmem`, `.raw`, `.E01`, `.pcap` volumineux → stockés sur le disque preuves et la clé USB, **leur hash** va dans Git.
- Clés privées WireGuard, mots de passe, `authd.pass`, fichier KeePassXC.
- Webshell ou script malveillant récupéré : seulement son **hash** et un extrait **neutralisé** (`.txt`, lignes commentées) dans le rapport.
- Le scénario d'attaque en clair avant le tag `investigation-gelee`.
