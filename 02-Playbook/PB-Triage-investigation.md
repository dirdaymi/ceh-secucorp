---
titre: PB — Triage, investigation depuis le SIEM, réponse initiale (B1-B3)
tags: [siem, playbook, PB, investigation, triage]
---

# PB — Détection et investigation de l'incident (partie B, jalon J5)

> [!warning] Document hérité — audit du 2026-12-25
> Ce document décrit le scénario historique (réseau `10.10.10.0/24`, VM `srv-web`/`srv-ad`/`pc-user`, Server Windows) et non le lab réel. Source unique : `01-Architecture/Valeurs-de-reference.md` (VMnet10 `10.10.0.0/24`, 5 clones `-ceh-blue`, Server AlmaLinux, Kali hors réseau à corriger). Voir `AUDIT-REMEDIATION-2026-12-25.md`. Ne pas présenter ce document comme une preuve d'exécution.


**Responsable :** Louki (à l'aveugle) · **Relecteur :** Soufiane, **seulement après** le tag `investigation-gelee`
**Prérequis :** Soufiane a dit « terminé » (tag `attaque-terminee`).

Tout est noté dans `investigation/` du dépôt, chaque ligne commençant par l'heure UTC (voir [[Conventions-captures-commits#4. Horodatage dans les notes]]).

---

## PB-0 — Ouvrir l'incident

Créer `investigation/incident.md` :

```markdown
# INC-2026-001 — SecuCorp
- Ouverture : 2026-12-15T16:40:00Z (louki)
- Déclencheur : alertes Wazuh de niveau ≥ 12 + signalements de la direction (lenteurs, comptes verrouillés, fichiers modifiés)
- Première alerte liée (à confirmer) :
- Statut : TRIAGE
```

L'écart entre la **première alerte liée** et l'**heure d'ouverture** est le délai de détection (MTTD) : à indiquer au §5 du rapport.

---

## PB-1 — Triage des alertes (B1)

### PB-1a — Extraire toutes les alertes de la période

Dans *Threat Hunting* (ou *Discover* sur `wazuh-alerts-*`) : plage = depuis le tag `j3-siem-pret` jusqu'à maintenant, filtre `rule.level >= 5`. Exporter en CSV (**Reporting → Generate CSV** ou bouton *Export*) ⚠ À VÉRIFIER, puis :

```bash
sha256sum alertes_brutes_20261215.csv >> investigation/SHA256SUMS
```

### PB-1b — Classer chaque alerte

| Classement | Critère | Exemple |
|---|---|---|
| **VP** — vrai positif | activité malveillante confirmée par une 2ᵉ source (autre journal, Zeek, machine) | 100111 + requête Apache vers le même fichier `.php` |
| **FP** — faux positif | activité légitime, explicable, avec une justification écrite | création de compte par `adm.soufiane` sur `srv-ad` en journée, sans autre signal autour |
| **TEST** | alerte produite pendant la campagne PA3-5 (plage notée dans le [[Journal-de-bord]]) | toutes les alertes `test-pa3` |
| **À INVESTIGUER** | ni confirmé ni écarté | 100107 isolé sur `pc-user` |

Un FP doit être **justifié**, pas supposé. Les actions `BRUIT` de Soufiane sont précisément là pour tester ce point (voir [[PS-Scenario-attaque#2. Règles du jeu (connues des deux)]]).

### PB-1c — Prioriser

Score = **Criticité de la règle** (1 à 4) × **Actif** (1 à 3) × **Périmètre** (1 à 3).

| Facteur | 1 | 2 | 3 | 4 |
|---|---|---|---|---|
| Criticité (niveau Wazuh) | 5-7 | 8-10 | 11-13 | 14+ |
| Actif touché | poste | serveur applicatif (`srv-web`) | contrôleur de domaine (`srv-ad`) | |
| Périmètre | 1 machine | 2 machines | 3 machines ou plus / compte à privilèges | |

Tableau `investigation/triage.md` :

```markdown
| # | Heure (UTC) | Règle | Machine | Résumé | Classement | Justification / 2ᵉ source | Score | Priorité |
|---|---|---|---|---|---|---|---|---|
| T-01 | 2026-12-15T14:31:02Z | 100111 | srv-web | /var/www/html/.../x.php ajouté | VP | Apache : POST upload 14:30:58Z même IP | 4×2×1=8 | P1 |
```

> [!example] 📸 CAPTURE `PB-1-01` — Tableau de bord sur la plage de l'attaque
> **Quoi :** « SOC SecuCorp » avec la plage de l'incident, heure visible.
> **Fichier :** `captures/PB/PB-1-01_siem_AAAAMMJJ_louki.png`
> **Rapport :** §5 Détection de l'incident.

---

## PB-2 — Investigation depuis le SIEM (B2)

### PB-2a — Règle de documentation

Chaque recherche reçoit un identifiant `Q-nn` et une entrée dans `investigation/requetes.md` :

```markdown
## Q-07 — Tout ce qu'a fait l'IP 10.20.99.66
- Index : wazuh-archives-*      - Plage : 2026-12-15T13:00:00Z → 2026-12-15T18:00:00Z
- Requête (DQL) : data.srcip:"10.20.99.66" or data.id.orig_h:"10.20.99.66" or data.id.resp_h:"10.20.99.66"
- Résultat : 1 284 événements ; premier 13:58:41Z (Zeek, balayage), dernier 17:02:10Z
- Conclusion : …    - Capture : PB-2-07    - Pivot suivant : Q-08
```

> [!example] 📸 CAPTURE `PB-2-nn` — Une par requête
> **Quoi :** barre de requête + sélecteur de plage + résultats.
> **Fichier :** `captures/PB/PB-2-nn_siem_AAAAMMJJ_louki.png`
> **Rapport :** §6 Analyse détaillée (et annexes).

### PB-2b — Bibliothèque de requêtes de pivot

⚠ À VÉRIFIER : noms de champs selon votre index (déplier un événement). Utiliser `wazuh-archives-*` pour voir aussi ce qui n'a pas déclenché d'alerte.

| Pivot | Requête DQL |
|---|---|
| **IP** (toutes sources) | `data.srcip:"<ip>" or data.win.eventdata.ipAddress:*<ip>* or data.id.orig_h:"<ip>" or data.id.resp_h:"<ip>"` |
| **Utilisateur** | `data.win.eventdata.targetUserName:"<compte>" or data.win.eventdata.subjectUserName:"<compte>" or data.dstuser:"<compte>" or data.win.eventdata.user:*<compte>*` |
| **Machine** | `agent.name:"<machine>"` (puis trier par `timestamp`) |
| **Processus** (Sysmon) | `data.win.eventdata.processGuid:"{<guid>}" or data.win.eventdata.parentProcessGuid:"{<guid>}"` → remonter et descendre l'arbre |
| Ouvertures de session réseau / RDP | `data.win.system.eventID:4624 and data.win.eventdata.logonType:(3 or 10)` |
| Ouvertures avec privilèges | `data.win.system.eventID:4672 and not data.win.eventdata.subjectUserName:*$` |
| Connexions sortantes d'un processus | `data.win.system.eventID:3 and data.win.eventdata.image:*<nom>*` |
| Fichiers créés | `data.win.system.eventID:11 and agent.name:"<machine>"` |
| Clés de registre de démarrage | `data.win.system.eventID:13 and data.win.eventdata.targetObject:*CurrentVersion\\Run*` |
| Accès à LSASS | `data.win.system.eventID:10 and data.win.eventdata.targetImage:*lsass.exe` |
| Web : requêtes d'une IP | `agent.name:srv-web and location:*access.log and data.srcip:"<ip>"` |
| Web : uploads et fichiers PHP | `data.url:*uploads* or data.url:*.php?*` |
| Commandes du serveur web | `data.audit.key:www_exec` |
| Commandes root / utilisateurs | `data.audit.key:(root_cmd or user_cmd)` |
| SSH | `agent.name:srv-web and location:"/var/log/auth.log" and full_log:*sshd*` |
| Réseau vers EXT | `agent.name:lab-gw and data.id.resp_h:10.20.99.*` (trier par `data.orig_bytes`) |

### PB-2c — Les trois questions du sujet

| Question | Démarche | Où le noter |
|---|---|---|
| **Vecteur d'accès initial** | partir de l'alerte la plus ancienne confirmée VP, remonter le temps sur la même IP / le même compte jusqu'au premier contact | `incident.md` § Accès initial |
| **Comptes compromis** | tout compte : connecté depuis une IP malveillante, créé ou modifié pendant l'incident, utilisé hors de ses machines habituelles, ou dont le mot de passe apparaît dans un artefact | tableau `comptes.md` |
| **Machines touchées** | toute machine où un compte compromis s'est connecté, où un processus suspect a tourné, ou qui a parlé à l'IP malveillante | tableau `machines.md` |

```markdown
| Compte | Type | Preuve de compromission (Q-nn / alerte) | Première utilisation malveillante (UTC) | Machines |
|---|---|---|---|---|
```

### PB-2d — Schéma d'investigation

Dessiner au fil de l'eau un graphe « IP → compte → machine → processus » (Obsidian *Canvas* ou draw.io). Il deviendra le schéma d'investigation du §6.1 du rapport.

> [!tip] 💾 COMMIT (plusieurs fois par séance)
> **Branche :** `louki/pb-investigation` · **Fichiers :** `investigation/*.md`, `captures/PB/*`
> **Message :** `docs(investigation): Q-01 à Q-12, accès initial identifié`

---

## PB-3 — Réponse initiale : confinement proposé (B3)

> [!danger] Proposer, ne pas appliquer
> Le sujet l'impose : **aucune action de confinement avant l'acquisition des preuves**. Éteindre, isoler ou nettoyer une machine détruit la mémoire vive et modifie le disque.

Rédiger `investigation/confinement.md` :

| # | Action proposée | Cible | Commande préparée | Effet sur les preuves | Ordre |
|---|---|---|---|---|---|
| C-01 | Bloquer l'IP de l'attaquant | `lab-gw` | `nft insert rule inet labgw forward ip saddr 10.20.99.66 drop` | aucun sur les machines ; à appliquer juste après l'acquisition mémoire | 2 |
| C-02 | Isoler `pc-user` du réseau | VMware | déconnecter la carte réseau **après** l'acquisition mémoire | perte des connexions actives (déjà capturées) | 3 |
| C-03 | Désactiver les comptes compromis | AD | `Disable-ADAccount <compte>` | crée 4725, à noter dans la timeline | 4 |
| C-04 | Réinitialiser les mots de passe (deux fois pour `krbtgt` si le domaine est compromis) | AD | `Set-ADAccountPassword …` | | 5 |
| C-05 | Retirer le webshell de la racine web | `srv-web` | **après** l'image disque | | 6 |
| C-06 | Supprimer la persistance trouvée (tâche, service, cron, clé SSH, compte) | selon constats | | | 7 |

Ordre global : **1. acquisition** ([[PC1-Acquisition-preuves]]) → 2. blocage réseau → 3. isolement → 4. comptes → 5. éradication → 6. restauration depuis `J0-reference` ou reconstruction.

Ce tableau alimente directement la section 11 du rapport (*Actions de confinement, d'éradication et de récupération*).

**Jalon J5 (partie B) atteint quand :** `triage.md`, `requetes.md`, `comptes.md`, `machines.md` et `confinement.md` sont commités, et l'accès initial est identifié avec au moins deux preuves.
