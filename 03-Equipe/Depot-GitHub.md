titre: Procédure de dépôt GitHub (public)
tags: [equipe, depot, github]
---

# Dépôt GitHub — Procédure (livrable partagé)

Le projet doit être publié sur un **dépôt GitHub public** afin que l'enseignant puisse en prendre connaissance.

## Compte connecté

- Compte GitHub : `dirdaymi` (via `gh`, connecté, scope `repo`)
- E-mail git configuré : `benlouki235@gmail.com`
- Nom git : `dirdaymi`

## Nom du dépôt

`siem-forensique-secucorp` (public)

## Commandes exactes

Exécuter depuis la racine du projet (`SIEM-Forensique`) :

```powershell
# 1. Se placer dans le projet
cd "C:\Users\amlou\Documents\LOUKI\MUNDIAPOLIS\02_3A-CI-INFO-S\Semestre_9\03_Incidents_Forensique\04_Projet\SIEM-Forensique"

# 2. Initialiser le dépôt git (si ce n'est pas déjà fait)
git init
git branch -M main

# 3. Ajouter tout et faire le premier commit
git add .
git commit -m "feat: structure initiale du projet SIEM Forensique SecuCorp

- Architecture reseau vmnet host-only isole (pas de WireGuard/DDNS/gw-secucorp)
- Valeurs de reference (source unique, RAM calibree 16 Go)
- Règles de detection Wazuh (12 regles, MITRE ATT&CK) + dashboard JSON
- Timeline CSV (L4), IoC CSV + STIX 2.1 (L5), script de conversion
- Rapport d'incident L1 (14 sections), plan de soutenance L7
- Fiche de chaine de traçabilité L6, registres des preuves
- Annexes : ecarts, checklist, journal de bord
- Aucun secret ni preuve binaire commite"

# 4. Lier le depot distant et pousser (creer le depot public sur GitHub)
# Option A : si 'gh' est connecte (recommande)
gh repo create siem-forensique-secucorp --public --source=. --push --remote origin

# Option B : si l'authentification GitHub requiert une action manuelle,
# creer le depot vide sur github.com (dirdaymi/siem-forensique-secucorp, public,
# sans README, sans .gitignore, sans license), puis :
git remote add origin https://github.com/dirdaymi/siem-forensique-secucorp.git
git push -u origin main
```

## Ce qui NE doit JAMAIS être versionné

- Images disque et mémoire : `.vmdk`, `.vmem`, `.vmss`, `.raw`, `.E01`, `.pcap` → stockés sur le disque externe de preuves ; seuls leurs **hashs** vont dans Git (voir `.gitignore`)
- Clés privées WireGuard, mots de passe, `authd.pass`, `wazuh-passwords.txt`, fichier KeePassXC `.kdbx`
- Webshells ou scripts malveillants récupérés : uniquement leur **hash** et un **extrait neutralisé** (`.txt`, lignes commentées)
- Le scénario d'attaque en clair avant le tag `investigation-gelee`
- `.env.local` (config locale OpenCode)

## Branches et revue croisée

- Une branche par étape : `<prenom>/<id>-<sujet>` (ex. `louki/pa3-regles`)
- Merge dans `main` uniquement par Pull Request relue par l'autre membre
- Exception à l'aveugle : Soufiane ne pousse rien qui révèle le scénario avant le tag `investigation-gelee`

## Préfixes de commit

| Préfixe | Usage |
|---------|-------|
| `feat(<zone>)` | nouvelle configuration, règle, script |
| `fix(<zone>)` | correction |
| `docs` | pages du coffre, rapport |
| `evidence` | hashs, fiches de traçabilité, sorties d'outils texte |
| `chore` | rangement |

Zones : `infra`, `siem`, `collecte`, `regles`, `dashboard`, `investigation`, `forensique`, `timeline`, `ioc`, `rapport`.

## Vérification avant push

```powershell
git status               # rien d'inattendu
git log --oneline        # historique clair
git diff --cached --stat # ce qui va etre commite
# Verifier qu'aucun mot de passe / cle privee n'est presente :
git diff --cached | select-string "password|secret|VAULT|PRIVATE KEY"
```
