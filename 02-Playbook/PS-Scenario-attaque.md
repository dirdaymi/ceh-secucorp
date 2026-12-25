---
titre: PS — Scénario d'attaque (règles du jeu de l'équipe rouge)
tags: [siem, playbook, scenario, redteam]
---

# PS — Scénario d'attaque (jalon J4)

> [!warning] Document hérité — audit du 2026-12-25
> Ce document décrit le scénario historique (réseau `10.10.10.0/24`, VM `srv-web`/`srv-ad`/`pc-user`, Server Windows) et non le lab réel. Source unique : `01-Architecture/Valeurs-de-reference.md` (VMnet10 `10.10.0.0/24`, 5 clones `-ceh-blue`, Server AlmaLinux, Kali hors réseau à corriger). Voir `AUDIT-REMEDIATION-2026-12-25.md`. Ne pas présenter ce document comme une preuve d'exécution.


**Responsable :** Soufiane **seul** · **Témoin du scellement :** Louki (il vérifie le hash, pas le contenu)
**Prérequis :** tag Git `j3-siem-pret` posé par Louki ([[PA4-Tableau-de-bord-SOC#PA4-3 — Export (livrable L3)]]).

> [!danger] Louki : lire seulement les sections 1, 2 et 5
> Les sections 3 et 4 donnent un **catalogue** de techniques possibles, pas le scénario. Le vrai scénario (lesquelles, dans quel ordre, avec quels comptes, fichiers et horaires) n'existe que dans le fichier privé de Soufiane. Plus Louki en devine, moins l'investigation vaut.

---

## 1. Pourquoi ce dispositif

Le sujet prévoit un scénario « exécuté par l'enseignant » et inconnu des étudiants. Ici un membre de l'équipe le joue : il faut **prouver** que l'analyste ne le connaissait pas et que le scénario n'a pas été réécrit après coup pour coller aux résultats. C'est l'écart **E-02** de [[Registre-ecarts]].

| Garantie | Moyen |
|---|---|
| Le scénario est fixé **avant** l'attaque | son SHA-256 est commité et tagué (`scenario-scelle`) avant le premier paquet |
| Le déroulé réel est fixé **juste après** l'attaque | le journal horodaté de Soufiane est haché et commité dès la fin de l'attaque |
| L'analyste ne le connaît pas | les deux fichiers restent hors du dépôt jusqu'au tag `investigation-gelee` posé par Louki |
| Le contenu n'a pas changé | à la révélation, n'importe qui recalcule les deux SHA-256 et les compare aux commits |

## 2. Règles du jeu (connues des deux)

1. **Tout reste dans le labo.** Cibles autorisées : `srv-web`, `srv-ad`, `pc-user`. **Hors périmètre :** `siem`, `lab-gw`, `forensic`, les PC hôtes, la box, tout ce qui est hors `10.20.0.0/24`.
2. **Aucun vrai logiciel malveillant.** Seulement les outils de Kali et des scripts écrits par Soufiane. Pas de binaire téléchargé sur Internet pendant l'attaque (de toute façon impossible : fenêtre fermée).
3. **Couverture des phases** demandées par le sujet (C4) : reconnaissance, accès initial, exécution, persistance, élévation de privilèges, mouvement latéral, exfiltration, impact. Au moins **5 des 8**, dont obligatoirement accès initial, persistance et exfiltration.
4. **Au moins une machine Windows compromise** (pour l'image mémoire et disque de [[PC1-Acquisition-preuves]]) **et** `srv-web` compromis.
5. **Impact réversible** sur des données **fictives** uniquement (le partage `C:\Partage`, la page DVWA, des comptes de test). Instantanés `J0-reference` disponibles pour tout restaurer.
6. **Bruit légitime** : glisser 2 ou 3 actions d'administration normales pendant la fenêtre d'attaque (création d'un compte avec un vrai motif, tâche de sauvegarde…), notées `BRUIT` dans le journal. Elles doivent produire des alertes : c'est ce qui rend le **tri des faux positifs** (B1) réel.
7. **Durée** : entre 1 h et 4 h, d'une traite ou en plusieurs sessions sur 1 à 3 jours (plus réaliste : le sujet parle de « quelques jours » de comportements anormaux).
8. **Silence** : Soufiane n'annonce ni le début ni les techniques. Il dit seulement « terminé » à la fin. Louki ne regarde pas l'écran de Soufiane.

## 3. Catalogue de techniques possibles (menu, pas scénario)

| Phase | Exemples de techniques | Outils (Kali / Windows natifs) | Ce qui devrait détecter |
|---|---|---|---|
| Reconnaissance | balayage de ports et services, énumération web | `nmap`, `nikto`, `gobuster`, `whatweb` | Zeek, `access.log` (100110 partiellement) |
| Accès initial | injection SQL DVWA, upload de webshell, injection de commande, brute force SSH, mot de passe réutilisé | navigateur, `sqlmap`, `hydra`, `curl` | 100110, 100111, 100135, 100101, 100103 |
| Exécution | commandes via webshell, PowerShell encodé, WMI | webshell PHP maison, `powershell -enc` | 100135, 100106, 100132 |
| Persistance | cron, clé SSH, compte local/AD, tâche planifiée, service, clé Run | `crontab`, `useradd`, `schtasks`, `sc`, `reg` | 100134, 100131, 100104, 100133, 100136, 100109 |
| Élévation de privilèges | sudo mal configuré, ajout à un groupe privilégié, identifiants trouvés en clair | `sudo -l`, `net group /add` | 100105 |
| Accès aux identifiants | mot de passe dans la base DVWA, dans un fichier, vidage de LSASS | `sqlmap`, `rundll32 comsvcs.dll MiniDump` | Sysmon 10 collecté mais **aucune règle dédiée** : un trou de détection que l'analyse mémoire peut révéler |
| Reconnaissance interne | énumération AD, utilisateurs, groupes | `whoami`, `net`, `nltest`, `impacket` | 100107, 100108 |
| Mouvement latéral | SMB/PsExec, WinRM, RDP avec un compte volé, SSH vers une autre machine | `impacket-psexec`, `impacket-wmiexec`, `evil-winrm`, `xfreerdp` | 100109 (service PsExec), 4624 type 3/10 |
| Exfiltration | copie du partage fictif vers `attacker` | `scp`, `nc`, `curl -T`, `Invoke-WebRequest -Method Post` | 100113, Zeek |
| Évasion | effacement de journaux | `wevtutil cl`, `Clear-EventLog` | 100112, 100137 |
| Impact | modification ou « chiffrement » des fichiers fictifs, verrouillage de comptes, défiguration DVWA | script PowerShell/bash maison | FIM, 4740 (pas de règle dédiée) |

> [!note] Microsoft Defender
> Defender bloquera certains outils (vidage de LSASS, certains modules impacket). Soufiane choisit : le laisser actif (plus réaliste, il produit ses propres événements) ou le désactiver sur une machine. Dans le second cas, l'écrire dans le scénario scellé : l'analyste le découvrira (événement 5001) et ce sera un constat du rapport.

## 4. Procédure de Soufiane

### 4.1 Écrire le scénario (privé)

Fichier `scenario.md`, **hors du dépôt** (dossier privé de Soufiane), avec pour chaque étape : phase, technique MITRE, commande exacte, machine, compte, IoC attendus, règle qui devrait sonner. Les mots de passe faibles choisis pour les comptes AD sont dans le groupe « Rouge » de KeePassXC.

### 4.2 Sceller avant l'attaque

```bash
# [PC de Soufiane]
sha256sum scenario.md
```
```bash
# dans le dépôt
echo "<hash>  scenario.md" > redteam/scenario.sha256
git add redteam/scenario.sha256 && git commit -m "chore(redteam): scellement du scénario" && git tag scenario-scelle && git push --tags
```

Louki vérifie que le commit et le tag existent et que l'heure du commit précède la première alerte de l'attaque. C'est **tout** ce qu'il voit.

### 4.3 Pendant l'attaque : journal de vérité terrain

Fichier `journal-rouge.md` (privé), une ligne par action, **heure UTC lue sur `attacker`** (`date -u`) :

```text
2026-12-15T14:02:10Z | attacker → srv-web | Reconnaissance | nmap -sV 10.20.0.20 | T1046
2026-12-15T14:20:33Z | BRUIT | srv-ad | création légitime du compte stagiaire.x (ticket fictif #42)
```

Garder aussi l'historique du terminal Kali (`script -t 2>timing.log session.log`, ou l'historique de zsh) : il sera joint à la révélation.

### 4.4 Sceller juste après

```bash
sha256sum journal-rouge.md session.log
# → redteam/journal-rouge.sha256, commit « chore(redteam): scellement du journal d'attaque », tag attaque-terminee
```

Puis dire à Louki : **« terminé »**. Ne **rien** éteindre ni nettoyer : les machines restent dans l'état compromis pour l'acquisition.

## 5. Révélation (après le tag investigation-gelee)

1. Louki pose le tag `investigation-gelee` sur un commit qui contient sa timeline, ses IoC et ses conclusions ([[PC4-Timeline-IoC]]).
2. Soufiane commite `scenario.md`, `journal-rouge.md`, `session.log` dans `redteam/`.
3. Les deux recalculent les SHA-256 et comparent aux fichiers `.sha256` scellés. Capture 📸 `PS-5-01`.
4. Ensemble, remplir le tableau **« Joué / Détecté / Retrouvé en forensique »** (une ligne par action du journal rouge). Il nourrit les sections 6.6 (vérification), 8 (MITRE), 12 (recommandations) et 13 (leçons apprises) du rapport : chaque action non détectée devient une règle à créer.

| Heure (UTC) | Action jouée | MITRE | Alerte SIEM ? | Trouvée par Louki ? | Par quelle preuve | Écart et règle à créer |
|---|---|---|---|---|---|---|
| | | | | | | |

> [!tip] 💾 COMMIT (après révélation seulement)
> **Branche :** `soufiane/revelation` · **Fichiers :** `redteam/*`, `investigation/joue-vs-detecte.md`
> **Message :** `docs(redteam): révélation du scénario et comparaison joué / détecté`
