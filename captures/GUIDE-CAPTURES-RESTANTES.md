# Guide des captures restantes — SecuCorp INC-2026-001

> Objectif : produire les dernières captures attendues pour clore le projet, avec un
> emplacement, une méthode et un nom **définis à l'avance** pour chacune. Les captures
> déjà produites (SOC-001..003, ATT-001..008, FOR-001, ACQ-001/002) sont répertoriées
> dans `captures/INDEX.md` — ce guide ne couvre que ce qui manque.

---

## 1. Conventions de nommage (obligatoires)

```
<PREFIX>-<NNN>_<description-courte>_<AAAAMMJJ>[-<NN>].<ext>
```

| Élément | Règle | Exemple |
|---------|-------|---------|
| PREFIX | `SOC` (détection) · `FOR` (forensique) · `VM` (consoles/états) · `DASH` si vous préférez séparer le dashboard | `SOC-004` |
| NNN | Suite de la numérotation existante dans le dossier cible | `SOC-004`, `SOC-005` |
| description | minuscules, tirets bas, sans accents, sans espaces | `dashboard_agents` |
| date | AAAAMMJJ **UTC** du jour de la capture | `20261227` |
| multiple fichiers | même description, suffixe `-01`, `-02` avant l'extension | `SOC-005_dashboard_alertes-01_20261227.png` |

- Extensions en minuscules : `.png` pour les écrans, `.txt` pour les sorties de commandes.
- Une capture = une preuve : ne jamais retoucher une image (pas de recadrage).
- Date/heure visible : la barre de titre du dashboard ou un `date -u` en tête de sortie texte.

## 2. Où déposer (et committer)

| Type | Dossier du dépôt | Numérotation en cours |
|------|------------------|------------------------|
| Dashboard, agents, alertes | `captures/SOC/` | SOC-001..003 → commencer à **SOC-004** |
| Volatility, Plaso, TSK sur copies | `captures/FORENSIC/` | FOR-001 → commencer à **FOR-002** |
| Consoles VMware / états des VM | `captures/VM/` (à créer) | VM-001 |
| Acquisitions brutes | **hors Git** : `C:\Evidence\SecuCorp\` | déjà fait (ACQ-001/002) |

Après chaque ajout : une ligne dans `captures/INDEX.md` (tableau de la section 1 ou 2),
puis `git add captures/ && git commit && git push`.

---

## 3. SOC — Dashboard Wazuh (captures d'écran)

### Où
Depuis **l'hôte Windows** (il joignait déjà `10.10.0.10` en SSH) : navigateur →
`https://10.10.0.10` (certificat auto-signé : accepter l'exception).
Le SIEM doit être allumée (elle l'est). Server/Kali peuvent rester suspendues.

### Compte
Le mot de passe `admin` du dashboard n'est pas connu de la session d'audit.
Deux options :
- **Option A (recommandée)** : vous connaissez ce mot de passe → connectez-vous.
- **Option B (réinitialiser)** : SSH sur le SIEM puis (nouveau mot de passe à ranger
  dans votre coffre, ne pas le commiter) :
  ```bash
  sudo /usr/share/wazuh-dashboard/bin/wazuh-passwords-tool.sh -u admin
  ```
  L'outil met à jour l'indexer et le dashboard automatiquement.

### Captures à prendre (Win+Shift+S ou Outil Capture d'écran → enregistrer sous)

| # | Vue du dashboard | Nom du fichier |
|---|------------------|----------------|
| 1 | Menu **Agents** : tableau montrant `005 server` et `006 sift` en **Active** | `captures/SOC/SOC-004_dashboard_agents_20261227.png` |
| 2 | **Threat Hunting / Security events**, filtre `rule.id: 100101` (brute force) | `captures/SOC/SOC-005_dashboard_alertes-01_20261227.png` |
| 3 | idem, filtre `rule.id: 100103` (succès après brute force) | `captures/SOC/SOC-005_dashboard_alertes-02_20261227.png` |
| 4 | idem, filtre `rule.id: 100111 or rule.id: 100203` (webshell) | `captures/SOC/SOC-005_dashboard_alertes-03_20261227.png` |
| 5 | idem, filtre `rule.id: 100140` (YARA/AR) | `captures/SOC/SOC-005_dashboard_alertes-04_20261227.png` |
| 6 | idem, filtre `rule.id: 100137` (effacement de journal) | `captures/SOC/SOC-005_dashboard_alertes-05_20261227.png` |
| 7 | Module **MITRE ATT&CK** du dashboard | `captures/SOC/SOC-006_dashboard_mitre_20261227.png` |

Dans chaque vue : régler la fenêtre temporelle sur **2026-12-26 00:00 → 27/12** (UTC) pour
que les alertes de la simulation apparaissent.

---

## 4. VM — Consoles et états (captures d'écran)

Méthode automatique depuis l'hôte (capture l'écran de la VM, sans intervention dans la VM) :

```powershell
$vmrun = "C:\Program Files\VMware\VMware Workstation\vmrun.exe"
$base  = "C:\Users\amlou\Documents\Virtual Machines\SecuCorp-Clones"
$dest  = "C:\Users\amlou\Documents\ceh-secucorp-remediation\captures\VM"
mkdir $dest -Force | Out-Null

# VM allumées seulement :
& $vmrun -T ws captureScreen "$base\sift-secucorp-ceh-blue\sift-secucorp-ceh-blue.vmx" "$dest\VM-001_sift_console_20261227.png"
& $vmrun -T ws captureScreen "$base\siem-secucorp-ceh-blue\siem-secucorp-ceh-blue.vmx"  "$dest\VM-002_siem_console_20261227.png"
& $vmrun -T ws captureScreen "$base\Metasploitable2-Linux-ceh-blue\Metasploitable2-Linux-ceh-blue.vmx" "$dest\VM-003_metasploitable_console_20261227.png"
```

| # | Quoi | Condition | Fichier |
|---|------|-----------|---------|
| VM-001 | Console SIFT (bureau) | SIFT allumée | `captures/VM/VM-001_sift_console_20261227.png` |
| VM-002 | Console SIEM | SIEM allumée | `captures/VM/VM-002_siem_console_20261227.png` |
| VM-003 | Console Metasploitable2 | allumée | `captures/VM/VM-003_metasploitable_console_20261227.png` |
| VM-004 | Console Server (écran de login) | **reprendre d'abord la suspension** (`vmrun start ... `) puis capturer, puis re-suspendre | `captures/VM/VM-004_server_console_20261227.png` |
| VM-005 | Console Kali (bureau) | idem | `captures/VM/VM-005_kali_console_20261227.png` |
| VM-006 | Sortie texte `vmrun list` + `listSnapshots` des 5 VM (états + J0-reference) | - | `captures/VM/VM-006_etats_snapshots_20261227.txt` |

Pour VM-006 (sortie texte, depuis l'hôte) :
```powershell
$vmrun = "C:\Program Files\VMware\VMware Workstation\vmrun.exe"
$base  = "C:\Users\amlou\Documents\Virtual Machines\SecuCorp-Clones"
"$(Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')" | Out-File captures\VM\VM-006_etats_snapshots_20261227.txt
& $vmrun -T ws list | Out-File -Append captures\VM\VM-006_etats_snapshots_20261227.txt
foreach ($v in "Server-ceh-blue","kali-ceh-blue","Metasploitable2-Linux-ceh-blue","siem-secucorp-ceh-blue","sift-secucorp-ceh-blue") {
  "--- $v ---" | Out-File -Append captures\VM\VM-006_etats_snapshots_20261227.txt
  & $vmrun -T ws listSnapshots "$base\$v\$v.vmx" | Out-File -Append captures\VM\VM-006_etats_snapshots_20261227.txt
}
```

---

## 5. FORENSIC — Analyse sur copies (SIFT)

Les acquisitions sont dans `C:\Evidence\SecuCorp\{Server,kali}-ceh-blue\original\`.
Transférer vers SIFT (SSH `sansforensics@10.10.0.11`, mot de passe roté) :

```powershell
scp "C:\Evidence\SecuCorp\Server-ceh-blue\original\Server-ceh-blue-fe3591f9.vmem" sansforensics@10.10.0.11:/home/sansforensics/evidence/work/
```
(2 Go — quelques minutes ; refaire la même chose pour le `.vmem` de Kali.)

Sur SIFT, sauvegarder **chaque sortie** dans un fichier portant le nom final, puis les
rapatrier dans le dépôt :

| # | Analyse | Commandes (SIFT) | Fichier de sortie |
|---|---------|------------------|-------------------|
| FOR-002 | Volatility 3 — Server | `vol -f ~/evidence/work/Server-ceh-blue-fe3591f9.vmem windows.info > FOR-002.txt` puis `windows.pslist`, `windows.netstat`, `windows.cmdline >> FOR-002.txt` | `captures/FORENSIC/FOR-002_volatility_server_20261227.txt` |
| FOR-003 | Volatility 3 — Kali | idem avec le vmem de Kali | `captures/FORENSIC/FOR-003_volatility_kali_20261227.txt` |
| FOR-004 | Plaso (timeline disque) | `log2timeline.py timeline.plaso <image vmdk ou montage>` puis `psort.py -w FOR-004.csv timeline.plaso` | `captures/FORENSIC/FOR-004_plaso_timeline_20261227.txt` (+ `.csv`) |
| FOR-005 | TSK (listing du webroot et de /root) | `fls -r -p <image> | grep -E "nginx/html|authorized_keys|backdoor"` | `captures/FORENSIC/FOR-005_tsk_webroot_20261227.txt` |
| FOR-006 | ClamAV sur les quarantaines | `clamscan ~/evidence/original/INC-2026-001/forensics-bundle/quarantine/` | `captures/FORENSIC/FOR-006_clamscan_20261227.txt` |

> Montage d'un disque acquis : les VMDK acquis sont des **clones liés** (deltas) ; pour
> un montage propre, copier aussi la chaîne parente ou utiliser
> `qemu-img convert` vers un disque brut avant `losetup`/`mount -o ro`.

---

## 6. Après les captures — clôture

1. Vérifier chaque fichier (nom conforme, contenu lisible, date visible).
2. Ajouter une ligne par capture dans `captures/INDEX.md` (sections 1 et 2).
3. Commit + push :
   ```powershell
   git add captures/
   git commit -m "captures: dashboard, consoles VM et analyses forensiques closes"
   git push origin main
   ```
4. Mettre à jour la ligne TR-07 de `EXIGENCES_ET_TACHES.md` (🔴 → ✅) une fois les
   captures dashboard SOC-004..006 en place.

> Rappel : aucune capture ne doit être « arrangée ». Si une vue est vide, capturer
> quand même l'écran et le noter dans l'index (statut ⚠️).
