---
titre: PC2 — Analyse de la mémoire avec Volatility 3 (C2)
tags: [forensique, playbook, PC2, volatility]
---

# PC2 — Analyse de la mémoire (partie C2, jalon J6)

> [!warning] Document hérité — audit du 2026-12-25
> Ce document décrit le scénario historique (réseau `10.10.10.0/24`, VM `srv-web`/`srv-ad`/`pc-user`, Server Windows) et non le lab réel. Source unique : `01-Architecture/Valeurs-de-reference.md` (VMnet10 `10.10.0.0/24`, 5 clones `-ceh-blue`, Server AlmaLinux, Kali hors réseau à corriger). Voir `AUDIT-REMEDIATION-2026-12-25.md`. Ne pas présenter ce document comme une preuve d'exécution.


**Responsable :** Louki (à l'aveugle) · **Relecteur :** Soufiane après révélation
**Prérequis :** [[PC1-Acquisition-preuves]] : `EV-001` copié dans `/evidence/work/` avec son `.vmss`.

Le sujet demande d'identifier : processus suspects et leur arborescence, connexions réseau, injections de code ou DLL anormales, artefacts de commandes ou d'identifiants.

---

## PC2-1 — Lancer tous les plugins d'un coup

```bash
# [forensic] en tant que louki
MEM=/evidence/work/EV-001_pc-user_mem_20261215.vmem
OUT=/evidence/reports/vol/EV-001 && mkdir -p $OUT/dumps
vol -f $MEM windows.info | tee $OUT/00_info.txt      # doit afficher la version de Windows et l'heure système

for p in windows.pslist windows.pstree windows.psscan windows.cmdline windows.netscan \
         windows.malfind windows.ldrmodules windows.svcscan windows.getsids windows.envars \
         windows.registry.hivelist windows.registry.userassist windows.hashdump windows.lsadump windows.cachedump \
         windows.filescan; do
  echo "== $p"; vol -q -r csv -f $MEM $p > "$OUT/${p}.csv" 2> "$OUT/${p}.err"
done
sha256sum $OUT/*.csv > $OUT/SHA256SUMS
```

> [!warning] Si `windows.info` échoue
> Vérifier que `.vmem` et `.vmss` sont dans le **même dossier** avec le **même nom de base** (Volatility combine les deux), et que le paquet de symboles Windows hors ligne est installé ([[PC1-Acquisition-preuves#PC1-1 — Préparer la station forensique]]).

`windows.info` donne aussi l'**heure système au moment de l'acquisition** : la comparer à l'heure UTC notée par Soufiane en PC1-3 (écart d'horloge à mentionner dans le rapport).

> [!example] 📸 CAPTURE `PC2-1-01` — Image reconnue
> **Quoi :** sortie de `windows.info` (version, heure système), invite `louki@forensic`.
> **Fichier :** `captures/PC2/PC2-1-01_forensic_AAAAMMJJ_louki.png`

---

## PC2-2 — Processus suspects et arborescence

```bash
vol -q -f $MEM windows.pstree | tee $OUT/pstree.txt
```

Ce qu'on cherche :

| Indice | Exemple | Pourquoi c'est suspect |
|---|---|---|
| Parent anormal | `powershell.exe` enfant de `wmiprvse.exe`, `services.exe` → `cmd.exe` au nom aléatoire | exécution à distance (WMI, PsExec) |
| Chemin anormal | `svchost.exe` hors de `C:\Windows\System32` | binaire déguisé |
| Nom imité | `lsas.exe`, `scvhost.exe` | |
| Processus caché | présent dans `psscan` mais absent de `pslist` | dissimulation, ou processus terminé (à distinguer par l'heure de fin) |
| Ligne de commande | `-enc`, `IEX`, `-w hidden`, chemin vers `%TEMP%` | voir règles 100106 |
| Session | processus interactif en session 0 | service ou exécution à distance |

```bash
# processus présents dans psscan et absents de pslist
comm -13 <(cut -d, -f2 $OUT/windows.pslist.csv | sort -u) <(cut -d, -f2 $OUT/windows.psscan.csv | sort -u)
# lignes de commande suspectes
grep -iE 'enc|iex|hidden|downloadstring|\\temp\\|\\public\\|\.ps1|rundll32|comsvcs' $OUT/windows.cmdline.csv
```
⚠ À VÉRIFIER : numéro de colonne du PID selon la version (lire l'en-tête du CSV).

Pour chaque processus retenu : PID, PPID, heure de création, ligne de commande, utilisateur (`windows.getsids --pid <pid>`). Puis extraire l'exécutable pour l'analyse statique de [[PC3-Analyse-disque#PC3-4 — Fichiers malveillants]] :

```bash
vol -f $MEM -o $OUT/dumps windows.pslist --pid <pid> --dump
sha256sum $OUT/dumps/*
```

---

## PC2-3 — Connexions réseau

```bash
grep -E '10\.20\.99\.|ESTABLISHED|LISTENING' $OUT/windows.netscan.csv
```

Relier chaque connexion à son processus (PID → nom) et à Zeek (`conn.log` de `EV-003`) : même IP, même port, même heure à quelques secondes près. Une connexion vue en mémoire **et** dans Zeek est une preuve forte.

---

## PC2-4 — Injections de code et DLL anormales

```bash
vol -q -f $MEM windows.malfind | tee $OUT/malfind.txt
vol -q -f $MEM windows.ldrmodules --pid <pid>        # DLL non liées (InLoad/InInit/InMem = False)
vol -q -f $MEM windows.dlllist --pid <pid>           # DLL chargées depuis un chemin inhabituel
```

| Résultat `malfind` | Lecture |
|---|---|
| Protection `PAGE_EXECUTE_READWRITE` + en-tête `MZ` | exécutable injecté : **fort** |
| `PAGE_EXECUTE_READWRITE` sans `MZ`, début de code plausible | shellcode possible : à confirmer |
| Dans un processus .NET ou un navigateur | souvent un **faux positif** (compilation à la volée) : à justifier |

Extraire les zones suspectes : `vol -f $MEM -o $OUT/dumps windows.malfind --pid <pid> --dump`.

---

## PC2-5 — Commandes et identifiants

```bash
vol -q -f $MEM windows.cmdline > $OUT/cmdline.txt
strings -el $MEM | grep -iE 'invoke-|net user|net group|whoami|schtasks|wevtutil|password' | sort -u > $OUT/strings_cmd.txt
grep -iE 'run|userassist' -A2 $OUT/windows.registry.userassist.csv
vol -q -f $MEM windows.registry.printkey --key "Software\Microsoft\Windows\CurrentVersion\Run"
```

Identifiants (`hashdump`, `lsadump`, `cachedump`) : noter **quels comptes** ont des hashes en mémoire, **pas les hashes eux-mêmes** dans le rapport (les tronquer : `aad3b4…ee`). Ils indiquent les comptes à réinitialiser en priorité (section 11 du rapport).

> [!warning] Accès à LSASS
> Si un processus inhabituel a un handle sur `lsass.exe` (`windows.handles --pid <pid>`) ou si un fichier `.dmp` apparaît dans `filescan`, l'attaquant a peut-être vidé les identifiants : chercher l'événement Sysmon 10 correspondant dans le SIEM (requête « Accès à LSASS » de [[PB-Triage-investigation#PB-2b — Bibliothèque de requêtes de pivot]]).

---

## PC2-6 — Timeline mémoire

```bash
vol -q -f $MEM timeliner.Timeliner --create-bodyfile -o $OUT/
mactime -b $OUT/volatility.body -d -z UTC > $OUT/memoire_timeline.csv
```
⚠ À VÉRIFIER : nom exact du fichier `.body` produit. Ce CSV entre dans la timeline unifiée ([[PC4-Timeline-IoC]]).

---

## PC2-7 — Fiche de constats mémoire

`forensique/memoire-EV-001.md` :

```markdown
| # | Constat | Plugin / commande | Preuve (fichier de sortie, ligne) | Heure (UTC) | Lien SIEM (Q-nn / alerte) | MITRE |
|---|---|---|---|---|---|---|
| M-01 | powershell.exe (PID 4312) lancé par wmiprvse.exe avec -enc | windows.pstree, windows.cmdline | reports/vol/EV-001/windows.cmdline.csv l.87 | 2026-12-15T15:02:11Z | alerte 100106, Q-14 | T1047, T1059.001 |
```

> [!example] 📸 CAPTURE `PC2-7-01` à `PC2-7-05`
> **Quoi :** pour chaque constat majeur, la sortie Volatility qui le prouve (commande visible).
> **Fichier :** `captures/PC2/PC2-7-0n_forensic_AAAAMMJJ_louki.png`
> **Rapport :** §6 Analyse détaillée.

> [!tip] 💾 COMMIT
> **Branche :** `louki/pc2-memoire` · **Fichiers :** `forensique/memoire-EV-001.md`, `forensique/reports/vol/EV-001/*.csv` et `SHA256SUMS` (fichiers texte, pas les dumps binaires)
> **Message :** `docs(forensique): analyse mémoire de pc-user (M-01 à M-nn)`
