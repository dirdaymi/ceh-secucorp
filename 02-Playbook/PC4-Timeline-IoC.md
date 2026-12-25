---
titre: PC4 — Chronologie unifiée et indicateurs de compromission (C4, C5)
tags: [forensique, playbook, PC4, timeline, ioc, stix]
---

# PC4 — Timeline et IoC (parties C4 et C5, jalon J6)

> [!warning] Document hérité — audit du 2026-12-25
> Ce document décrit le scénario historique (réseau `10.10.10.0/24`, VM `srv-web`/`srv-ad`/`pc-user`, Server Windows) et non le lab réel. Source unique : `01-Architecture/Valeurs-de-reference.md` (VMnet10 `10.10.0.0/24`, 5 clones `-ceh-blue`, Server AlmaLinux, Kali hors réseau à corriger). Voir `AUDIT-REMEDIATION-2026-12-25.md`. Ne pas présenter ce document comme une preuve d'exécution.


**Responsable :** Louki (construction à l'aveugle) · **Relecteur :** Soufiane (vérification après révélation, réinjection des IoC dans Wazuh avec Louki)
**Prérequis :** constats `M-nn` ([[PC2-Analyse-memoire]]), `D-nn` ([[PC3-Analyse-disque]]), requêtes `Q-nn` ([[PB-Triage-investigation]]).

Modèles fournis dans ce coffre : `04-Livrables/modeles/timeline.csv`, `ioc.csv`, `ioc_to_stix.py`, `secucorp_ioc_rules.xml`. Détail des colonnes : [[Modeles-timeline-IoC]].

---

## PC4-1 — Produire les sous-timelines

| Source | Outil | Commande / méthode | Sortie |
|---|---|---|---|
| SIEM | Wazuh | export CSV de `wazuh-archives-*` filtré sur les machines et IP impliquées, plage de l'incident | `tl_siem.csv` |
| Mémoire | Volatility 3 | `timeliner` ([[PC2-Analyse-memoire#PC2-6 — Timeline mémoire]]) | `memoire_timeline.csv` |
| Disque Windows | Plaso | voir ci-dessous | `tl_pc-user.csv` |
| Disque Linux | Plaso | idem sur `EV-006` | `tl_srv-web.csv` |
| Journaux Windows | Hayabusa | `csv-timeline` ([[PC3-Analyse-disque#PC3-2 — Artefacts Windows]]) | `hayabusa.csv` |
| Réseau | Zeek / tshark | `conn.log` de `EV-003`, ou `tshark -r … -q -z conv,ip` | `tl_reseau.csv` |

```bash
# [forensic] Plaso — ⚠ À VÉRIFIER : selon la version, l'option s'écrit --storage_file ou --storage-file
cd /evidence/reports/plaso
log2timeline.py --storage_file pc-user.plaso /evidence/work/EV-005_pc-user_disk_20261215_WORK.raw
psort.py -o dynamic -w tl_pc-user.csv pc-user.plaso "date > '2026-12-14 00:00:00' AND date < '2026-12-17 00:00:00'"
sha256sum *.plaso *.csv > SHA256SUMS
```

Plaso traite d'un coup Prefetch, Amcache, registre, EVTX, MFT, LNK… Compter plusieurs heures pour un disque Windows de 60 Go : le lancer le soir.

> [!note] Timesketch
> Le sujet propose Plaso/Timesketch **ou un tableur**. Timesketch demande Docker et plusieurs Go de RAM, que la station n'a pas : on choisit le **tableur** (écart E-04, [[Registre-ecarts]]). Le fichier Plaso reste importable dans Timesketch plus tard.

---

## PC4-2 — Timeline unifiée

Ne pas fusionner des millions de lignes : la timeline unifiée ne contient que les **événements significatifs**, chacun **prouvé** par une ligne d'une sous-timeline.

1. Ouvrir `timeline.csv` (modèle) dans un tableur, une ligne par événement.
2. Pour chaque constat `Q-nn`, `M-nn`, `D-nn` et chaque alerte VP : une ligne avec heure UTC, **fuseau d'origine de la source**, source, machine, compte, phase, description, MITRE, preuve (`EV-nnn`), artefact ou requête, capture, confiance.
3. Trier par heure. Chercher les **trous** : une connexion réussie sans accès initial avant elle, un fichier qui apparaît sans processus qui l'écrit → retourner dans les sous-timelines.
4. Croiser : chaque étape importante devrait être vue par **au moins deux sources** (ex. webshell = FIM + `access.log` + MFT ext4). Indiquer la confiance : haute (≥ 2 sources), moyenne (1 source directe), faible (déduction).

### Phases du sujet

| Phase | Exemples d'événements qui la marquent |
|---|---|
| Reconnaissance | balayage Zeek, requêtes 404 en série |
| Accès initial | première requête d'exploitation réussie, première connexion valide |
| Exécution | premier processus lancé par l'attaquant |
| Persistance | tâche, service, cron, clé, compte créés |
| Élévation de privilèges | ajout à un groupe, `sudo`, 4672 nouveau |
| Mouvement latéral | 4624 type 3/10 vers une autre machine, service PsExec |
| Exfiltration | gros volume sortant vers EXT |
| Impact | fichiers modifiés, comptes verrouillés, défiguration |

### Schéma pour le rapport (§7)

```mermaid
gantt
  title INC-2026-001 — chronologie (exemple à remplacer)
  dateFormat  YYYY-MM-DDTHH:mm
  axisFormat  %H:%M
  section srv-web
  Reconnaissance        :a1, 2026-12-15T13:58, 25m
  Accès initial (web)   :crit, a2, 2026-12-15T14:30, 5m
  section pc-user
  Exécution / persistance :a3, 2026-12-15T15:02, 30m
  section srv-ad
  Mouvement latéral     :a4, 2026-12-15T15:40, 20m
  section Réseau
  Exfiltration          :crit, a5, 2026-12-15T16:20, 15m
```

> [!example] 📸 CAPTURE `PC4-2-01` — Timeline triée
> **Quoi :** le tableur filtré sur la plage de l'incident, colonnes visibles.
> **Fichier :** `captures/PC4/PC4-2-01_hote-louki_AAAAMMJJ_louki.png`
> **Rapport :** §7 Chronologie.

---

## PC4-3 — Tableau des IoC (C5, livrable L5)

Modèle `ioc.csv`, colonnes du sujet (**Type, Valeur, Source de la preuve, Contexte**) + identifiant, preuve, première/dernière vue, MITRE, confiance, action SIEM. Types minimum attendus : IP, hash SHA-256, nom de fichier/chemin, compte utilisateur, clé de registre/tâche.

Conversion STIX 2.1 (format accepté pour L5) :

```bash
# [PC de Louki]
pip install stix2
python3 ioc_to_stix.py ioc.csv livrables/L5/ioc_INC-2026-001_stix.json
sha256sum livrables/L5/* > livrables/L5/SHA256SUMS
```

---

## PC4-4 — Gel de l'investigation, puis révélation

Quand timeline, IoC, constats mémoire et disque sont commités :

```bash
git tag -a investigation-gelee -m "Conclusions de Louki avant révélation du scénario" && git push --tags
```

Soufiane procède alors à la révélation ([[PS-Scenario-attaque#5. Révélation (après le tag investigation-gelee)]]). Toute correction de la timeline **après** ce tag est faite dans une colonne ou un fichier séparé (`timeline_apres_revelation.csv`) : on garde la trace de ce que l'investigation avait trouvé seule.

---

## PC4-5 — Réinjecter les IoC dans Wazuh et vérifier qu'ils se déclenchent

**Responsables :** Louki et Soufiane · Après le confinement et la restauration ([[PB-Triage-investigation#PB-3 — Réponse initiale : confinement proposé (B3)]]).

### Listes CDB

```bash
# [siem]
echo "10.20.99.66:attaquant INC-2026-001" | sudo tee /var/ossec/etc/lists/secucorp-ioc-ip
echo "<sha256 du webshell>:webshell INC-2026-001" | sudo tee /var/ossec/etc/lists/secucorp-ioc-hash
sudo chown wazuh:wazuh /var/ossec/etc/lists/secucorp-ioc-*
```

Dans `/var/ossec/etc/ossec.conf`, section `<ruleset>` :

```xml
<list>etc/lists/secucorp-ioc-ip</list>
<list>etc/lists/secucorp-ioc-hash</list>
```

### Règles

Copier `secucorp_ioc_rules.xml`, remplacer chaque `EXEMPLE` par l'IoC réel, puis :

```bash
sudo cp secucorp_ioc_rules.xml /var/ossec/etc/rules/ && sudo chown wazuh:wazuh /var/ossec/etc/rules/secucorp_ioc_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```

### Vérification (exigée par le sujet)

| IoC | Test de déclenchement contrôlé | Règle attendue |
|---|---|---|
| IP | depuis `attacker`, `curl http://10.20.0.20/` (lever temporairement C-01 ou tester **avant** de l'appliquer) | 100201, 100209 |
| Hash | sur `srv-web` restauré, recréer **une copie inerte** du webshell (même contenu, droits 000) dans la racine web, puis la supprimer | 100202, 100111 |
| Nom de fichier | `touch /var/www/html/<nom>.php` puis suppression | 100203 |
| Compte | une ouverture de session ratée avec le compte (désactivé) | 100204 |
| Tâche / registre | recréer une tâche ou une clé **vide** du même nom sur `pc-user`, puis la supprimer | 100206 / 100205 |

> [!example] 📸 CAPTURE `PC4-5-01` à `PC4-5-05` — Les IoC se déclenchent
> **Quoi :** chaque alerte 1002xx dépliée, heure visible.
> **Fichier :** `captures/PC4/PC4-5-0n_siem_AAAAMMJJ_louki.png`
> **Rapport :** §9 Indicateurs de compromission.

> [!tip] 💾 COMMIT
> **Branche :** `louki/pc4-timeline-ioc` · **Fichiers :** `livrables/L4/timeline_INC-2026-001.csv` (+ `.xlsx`), `livrables/L5/ioc.csv`, `livrables/L5/ioc_INC-2026-001_stix.json`, `siem/wazuh/rules/secucorp_ioc_rules.xml`, `siem/wazuh/lists/*`
> **Message :** `feat(ioc): timeline unifiée, IoC STIX et règles 1002xx vérifiées`
