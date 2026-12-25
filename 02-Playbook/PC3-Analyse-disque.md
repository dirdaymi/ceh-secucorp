---
titre: PC3 — Analyse du disque et des artefacts système (C3)
tags: [forensique, playbook, PC3, disque, artefacts]
---

# PC3 — Analyse du disque et des artefacts (partie C3, jalon J6)

> [!warning] Document hérité — audit du 2026-12-25
> Ce document décrit le scénario historique (réseau `10.10.10.0/24`, VM `srv-web`/`srv-ad`/`pc-user`, Server Windows) et non le lab réel. Source unique : `01-Architecture/Valeurs-de-reference.md` (VMnet10 `10.10.0.0/24`, 5 clones `-ceh-blue`, Server AlmaLinux, Kali hors réseau à corriger). Voir `AUDIT-REMEDIATION-2026-12-25.md`. Ne pas présenter ce document comme une preuve d'exécution.


**Responsable :** Louki (à l'aveugle) · **Relecteur :** Soufiane après révélation
**Prérequis :** copies de travail `EV-005` (pc-user) et `EV-006` (srv-web) en `/evidence/work/`.

Règle : on **monte en lecture seule** et on n'exécute **jamais** un fichier trouvé.

---

## PC3-1 — Monter les images en lecture seule

### Windows (`EV-005`)

```bash
# [forensic]
IMG=/evidence/work/EV-005_pc-user_disk_20261215_WORK.raw
mmls $IMG                         # repérer la partition NTFS principale (la plus grande) et son secteur de début
OFF=<secteur_de_debut>
fsstat -o $OFF $IMG | head -20     # vérifier NTFS, numéro de série du volume
sudo mkdir -p /mnt/pcuser
sudo mount -t ntfs-3g -o ro,loop,noexec,show_sys_files,streams_interface=windows,offset=$((OFF*512)) $IMG /mnt/pcuser
```

### Linux (`EV-006`, Ubuntu Server utilise LVM par défaut)

```bash
IMG=/evidence/work/EV-006_srv-web_disk_20261215_WORK.raw
LOOP=$(sudo losetup -f -P -r --show $IMG) && lsblk $LOOP
sudo vgscan && sudo vgchange -ay ubuntu-vg            # ⚠ nom du groupe affiché par vgscan
sudo mkdir -p /mnt/srvweb && sudo mount -o ro,noload,noexec /dev/ubuntu-vg/ubuntu-lv /mnt/srvweb
```
`noload` empêche ext4 de rejouer son journal, ce qui **écrirait** sur l'image.

> [!example] 📸 CAPTURE `PC3-1-01` — Montage en lecture seule
> **Quoi :** `mount | grep -E 'pcuser|srvweb'` montrant `ro`.
> **Fichier :** `captures/PC3/PC3-1-01_forensic_AAAAMMJJ_louki.png`
> **Rapport :** §4 Méthodologie.

---

## PC3-2 — Artefacts Windows

Sorties dans `/evidence/reports/disk/EV-005/`. `R=/mnt/pcuser`, `RR=~/tools/RegRipper3.0/rip.pl`.

| Artefact | Ce qu'il prouve | Emplacement | Commande |
|---|---|---|---|
| **Prefetch** | un programme a été **exécuté** (nom, nombre, 8 dernières dates) | `$R/Windows/Prefetch/*.pf` | `for f in $R/Windows/Prefetch/*.pf; do sccainfo "$f"; done > prefetch.txt` ⚠ (libscca-tools) — ou via Plaso en PC4 |
| **Amcache** | présence/exécution d'un binaire, avec son **SHA-1** | `$R/Windows/AppCompat/Programs/Amcache.hve` | `perl $RR -r Amcache.hve -p amcache > amcache.txt` |
| **ShimCache** | binaire vu par le système (chemin, date de modification) | ruche `SYSTEM` | `perl $RR -r $R/Windows/System32/config/SYSTEM -p shimcache > shimcache.txt` ⚠ nom du plugin |
| **Persistance (Run)** | lancement au démarrage | `SOFTWARE`, `NTUSER.DAT` | `perl $RR -r …/SOFTWARE -p run` ; `perl $RR -r $R/Users/<u>/NTUSER.DAT -p run` |
| **Services** | services créés (PsExec, porte dérobée) | `SYSTEM` | `perl $RR -r …/SYSTEM -p services > services.txt` |
| **UserAssist** | programmes lancés depuis l'interface par l'utilisateur | `NTUSER.DAT` | `perl $RR -r …/NTUSER.DAT -p userassist` |
| **Tâches planifiées** | persistance | `$R/Windows/System32/Tasks/` (XML) | `grep -rl -iE 'powershell\|cmd\|\.ps1\|temp' $R/Windows/System32/Tasks/` puis lire le XML (auteur, date, action) |
| **Journaux d'événements** | activité, y compris ce que le SIEM n'a peut-être pas reçu | `$R/Windows/System32/winevt/Logs/*.evtx` | `~/tools/hayabusa csv-timeline -d <copie des evtx> -o hayabusa.csv` ; `~/tools/chainsaw hunt <copie> -s sigma/ --mapping mappings/sigma-event-logs-all.yml` |
| **MFT** | création/modification de **tous** les fichiers | `$MFT` | `fls -r -m C: -o $OFF $IMG > mft.body && mactime -b mft.body -d -z UTC > mft_timeline.csv` |
| **Fichiers récents** | documents ouverts | `$R/Users/<u>/AppData/Roaming/Microsoft/Windows/Recent/*.lnk` | `exiftool -csv *.lnk > lnk.csv` |
| **Historique PowerShell** | commandes tapées | `…/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt` | `cat` |

> [!tip] Copier les `.evtx` avant les outils
> `cp -r $R/Windows/System32/winevt/Logs /evidence/work/EV-005_evtx/` : Hayabusa et Chainsaw lisent la copie. **Comparer avec le SIEM** : si un journal a été effacé sur la machine (1102), le SIEM en a gardé une copie. C'est une démonstration forte de l'intérêt de la centralisation (§13 Leçons apprises).

### Fichiers apparus depuis l'état de référence

```bash
# heure de l'instantané J0-reference (Journal de bord) → fichiers créés ou modifiés depuis
awk -F, '$1 >= "2026-12-14"' mft_timeline.csv | grep -viE 'windows\\(winsxs|servicing|softwaredistribution)|\\prefetch\\' > nouveaux_fichiers.csv
```

---

## PC3-3 — Artefacts Linux (`srv-web`)

`S=/mnt/srvweb`. Sorties dans `/evidence/reports/disk/EV-006/`.

| Artefact | Commande | Ce qu'on cherche |
|---|---|---|
| Historique des commandes | `sudo cat $S/root/.bash_history $S/home/*/.bash_history` | commandes de l'attaquant (s'il ne l'a pas effacé : un fichier vide ou un lien vers `/dev/null` est lui-même un indice) |
| Crontab | `cat $S/etc/crontab; ls -la $S/etc/cron.*; sudo cat $S/var/spool/cron/crontabs/*` | ligne ajoutée (reverse shell, script) |
| Comptes | `awk -F: '$3==0 \|\| $3>=1000' $S/etc/passwd` ; `sudo awk -F: '$2!~/^[!*]/' $S/etc/shadow \| cut -d: -f1,3` | compte ajouté, second UID 0, date de changement de mot de passe |
| Sudo | `sudo cat $S/etc/sudoers $S/etc/sudoers.d/*` | `NOPASSWD` ajouté |
| Clés SSH | `sudo find $S/root $S/home -name authorized_keys -exec ls -l {} \; -exec cat {} \;` | clé inconnue |
| Fichiers récents | `sudo find $S -xdev -newermt "2026-12-14 00:00" -type f ! -path "*/proc/*" ! -path "*/var/lib/*" -printf '%TY-%Tm-%TdT%TH:%TM:%TSZ %u %p\n' \| sort` | dépôts de l'attaquant |
| Racine web | `sudo find $S/var/www/html -type f \( -name '*.php*' -o -name '*.phtml' \) -newermt "2026-12-14" -ls` | webshell (souvent dans `dvwa/hackable/uploads/`) |
| Journaux | `sudo zcat -f $S/var/log/auth.log* \| grep -E 'Accepted\|Failed\|useradd\|sudo'` ; `sudo zcat -f $S/var/log/apache2/access.log* \| grep -E 'POST\|uploads\|\.php\?'` | même chose que le SIEM : **confronter** les deux |
| Dossiers temporaires | `sudo ls -la $S/tmp $S/var/tmp $S/dev/shm` | outils déposés |
| Services systemd | `sudo find $S/etc/systemd/system -newermt "2026-12-14" -ls` | persistance par service |

---

## PC3-4 — Fichiers malveillants

Pour chaque fichier suspect (webshell, script, exécutable, dump de processus de PC2) :

```bash
# [forensic] — on copie, on ne lance jamais
mkdir -p /evidence/work/suspects && sudo cp --preserve=timestamps "<chemin>" /evidence/work/suspects/
cd /evidence/work/suspects
sha256sum * | tee ../suspects_SHA256.txt
file *; exiftool * | grep -E 'File Name|Modify|Create'
strings -n 6 <fichier> | head -100
yara -s ~/tools/secucorp-webshell.yar .
```

Règle YARA minimale (`~/tools/secucorp-webshell.yar`) :

```text
rule SecuCorp_Webshell_PHP_generique
{
  meta:
    description = "Fonctions PHP d'exécution alimentées par une requête HTTP"
  strings:
    $f1 = "system(" nocase
    $f2 = "shell_exec(" nocase
    $f3 = "passthru(" nocase
    $f4 = "exec(" nocase
    $f5 = "eval(" nocase
    $f6 = "base64_decode(" nocase
    $r1 = "$_GET" nocase
    $r2 = "$_POST" nocase
    $r3 = "$_REQUEST" nocase
  condition:
    filesize < 50KB and 1 of ($f*) and 1 of ($r*)
}
```

**VirusTotal** : depuis le **navigateur du PC hôte**, rechercher le **hash** uniquement (jamais d'envoi de fichier). Un webshell écrit par Soufiane sera inconnu : « 0 résultat » est un constat à écrire tel quel, avec la conclusion qu'une détection par réputation n'aurait rien vu (argument pour la détection comportementale : 100111, 100135).

Analyse statique de base dans `forensique/fichiers-suspects.md` :

```markdown
| Fichier | Machine, chemin | SHA-256 | Taille | Dates (MAC, UTC) | Type | Fonctions / chaînes clés | YARA | VirusTotal (date de recherche) | Conclusion |
|---|---|---|---|---|---|---|---|---|---|
```

Dans le rapport, citer le code **neutralisé** (lignes commentées, en image ou en `.txt`), jamais un fichier exécutable.

---

## PC3-5 — Fiche de constats disque

`forensique/disque-EV-005.md` et `forensique/disque-EV-006.md`, même format que la fiche mémoire (`D-01`, `D-02`…), chaque ligne avec **preuve, heure UTC, lien SIEM et MITRE**.

> [!example] 📸 CAPTURE `PC3-5-01` à `PC3-5-nn`
> **Quoi :** pour chaque constat majeur, la commande et sa sortie (ou l'écran d'Autopsy).
> **Fichier :** `captures/PC3/PC3-5-nn_forensic_AAAAMMJJ_louki.png`
> **Rapport :** §6 Analyse détaillée.

> [!tip] 💾 COMMIT
> **Branche :** `louki/pc3-disque` · **Fichiers :** `forensique/disque-*.md`, `forensique/fichiers-suspects.md`, `forensique/reports/disk/**/*.txt|csv`, `tools/secucorp-webshell.yar`
> **Message :** `docs(forensique): artefacts Windows et Linux, fichiers suspects`

Démonter à la fin : `sudo umount /mnt/pcuser /mnt/srvweb && sudo vgchange -an ubuntu-vg && sudo losetup -D`.
