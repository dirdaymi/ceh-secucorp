---
titre: PC1 — Préservation et acquisition des preuves (C1)
tags: [forensique, playbook, PC1, acquisition, chain-of-custody]
---

# PC1 — Préservation et acquisition des preuves (partie C1, jalon J5)

> [!warning] Document hérité — audit du 2026-12-25
> Ce document décrit le scénario historique (réseau `10.10.10.0/24`, VM `srv-web`/`srv-ad`/`pc-user`, Server Windows) et non le lab réel. Source unique : `01-Architecture/Valeurs-de-reference.md` (VMnet10 `10.10.0.0/24`, 5 clones `-ceh-blue`, Server AlmaLinux, Kali hors réseau à corriger). Voir `AUDIT-REMEDIATION-2026-12-25.md`. Ne pas présenter ce document comme une preuve d'exécution.


**Responsables :** Soufiane (acquisition sur son PC, gardien des originaux), Louki (station forensique, réception, copies de travail)
**Prérequis :** [[PB-Triage-investigation]] a identifié les machines compromises. **Aucune** action de confinement appliquée.

Exigences du sujet couvertes : au moins **une image disque** et **une image mémoire** d'une machine compromise, **SHA-256 avant et après** analyse, **une fiche de traçabilité par preuve**, travail **uniquement sur copies**.

---

## PC1-1 — Préparer la station forensique

**Responsable :** Louki · À faire **avant J3** (la station a sa propre carte NAT, elle ne passe pas par `lab-gw`).

```bash
# [forensic] en tant que louki — installation des outils
sudo add-apt-repository -y ppa:gift/stable          # Plaso et outils libyal ⚠ À VÉRIFIER pour 22.04
sudo apt update
sudo apt install -y sleuthkit autopsy plaso-tools ewf-tools qemu-utils yara wireshark tshark \
  libparse-win32registry-perl python3-pip pipx git jq exiftool
pipx install volatility3 && pipx ensurepath
pip3 install --user python-evtx
git clone https://github.com/keydet89/RegRipper3.0.git ~/tools/RegRipper3.0
# Chainsaw et Hayabusa : binaires Linux des pages « Releases » GitHub → ~/tools/
```

**Symboles Windows pour Volatility 3 hors ligne** (sans eux, Volatility a besoin d'Internet pour analyser une image Windows) : télécharger le paquet `windows.zip` depuis la page des symboles de la Volatility Foundation et le copier dans le dossier `symbols/` de l'installation de volatility3 ⚠ À VÉRIFIER (chemin : `python3 -c "import volatility3,os;print(os.path.dirname(volatility3.__file__))"`).

```bash
# [forensic] disque des preuves
sudo mkfs.ext4 -L evidence /dev/sdb && sudo mkdir /evidence && echo 'LABEL=evidence /evidence ext4 defaults 0 2' | sudo tee -a /etc/fstab
sudo mount -a && sudo mkdir -p /evidence/{original,work,reports,custody} && sudo chown -R louki: /evidence
sudo timedatectl set-timezone UTC
```

Puis **retirer la carte réseau** de la VM (VMware → Settings → Network Adapter → Remove).

> [!example] 📸 CAPTURE `PC1-1-01` — Station isolée
> **Quoi :** paramètres VMware de `forensic` sans carte réseau + `ip -br a` (seulement `lo`) + `vol --help | head -3`.
> **Fichier :** `captures/PC1/PC1-1-01_forensic_AAAAMMJJ_louki.png`
> **Rapport :** §4 Méthodologie.

---

## PC1-2 — Plan d'acquisition (ordre de volatilité)

| Ordre | Preuve | ID | Machine | Méthode | Qui |
|---|---|---|---|---|---|
| 1 | Mémoire vive | `EV-001` | `pc-user` (ou la machine Windows la plus touchée) | suspension VMware → `.vmem` + `.vmss` | Soufiane |
| 2 | Mémoire vive | `EV-002` | `srv-web` | suspension VMware (analyse facultative) | Soufiane |
| 3 | Capture réseau | `EV-003` | `lab-gw` | arrêt de `pcap-labo`, copie des `.pcap` | Louki |
| 4 | Journaux du SIEM | `EV-004` | `siem` | export des alertes et archives de la période | Louki |
| 5 | Disque | `EV-005` | `pc-user` | copie du `.vmdk` (VM suspendue), conversion en image brute | Soufiane → Louki |
| 6 | Disque | `EV-006` | `srv-web` | idem | Soufiane → Louki |
| (7) | Disque / mémoire | `EV-007…` | `srv-ad` si compromis | idem | Soufiane |

Remplir le **registre des preuves** `forensique/registre-preuves.md` au fur et à mesure :

```markdown
| ID | Description | Machine | Méthode | Acquis par | Début (UTC) | Fin (UTC) | SHA-256 à l'acquisition | Stockage | Fiche |
|---|---|---|---|---|---|---|---|---|---|
```

---

## PC1-3 — Mémoire : suspension de la VM

**Responsable :** Soufiane · **Où :** PC de Soufiane

Pourquoi la suspension : VMware écrit toute la RAM de la VM dans `<vm>.vmem` (et l'état dans `<vm>.vmss`) **sans exécuter le moindre programme dans la machine analysée**. Le disque n'est plus modifié tant que la VM reste suspendue. C'est moins intrusif que WinPmem ou DumpIt, qui tournent dans la machine et y laissent des traces.

1. Noter l'heure UTC, puis VMware → `pc-user` → **Suspend**.
2. Dans le dossier de la VM, vérifier la présence de `pc-user.vmem` et `pc-user.vmss` ⚠ À VÉRIFIER (option `mainMem.useNamedFile` ; sur Windows hôte, le `.vmem` est créé par défaut).
3. Hacher **immédiatement**, sur place :

```powershell
# [PC de Soufiane] PowerShell — dossier de la VM pc-user
Get-ChildItem pc-user.vmem, pc-user.vmss, *.vmdk | Get-FileHash -Algorithm SHA256 |
  Format-Table Hash, Path -AutoSize | Tee-Object -FilePath E:\EV-001_005_hash_hote.txt
```

4. **Ne pas reprendre** la VM. Faire de même pour `srv-web` (`EV-002`).

> [!example] 📸 CAPTURE `PC1-3-01` — Acquisition mémoire
> **Quoi :** VM `pc-user` à l'état « Suspended », dossier avec `.vmem`/`.vmss`, hashes, horloge visible.
> **Fichier :** `captures/PC1/PC1-3-01_hote-soufiane_AAAAMMJJ_soufiane.png`
> **Rapport :** §4 Méthodologie et annexe L6.

> [!note] Contre-vérification facultative avec WinPmem
> Si l'enseignant veut voir un outil d'acquisition « dans la machine » : sur `srv-ad` (si compromis), lancer `winpmem_mini_x64.exe E:\EV-00x_srv-ad_mem.raw` depuis une **ISO montée en lecture seule**, en écrivant sur un **disque virtuel ajouté pour l'occasion** (`E:`). Documenter l'impact : un processus et un pilote ajoutés à la machine.

---

## PC1-4 — Disque : copie du `.vmdk`

**Responsable :** Soufiane · **Où :** PC de Soufiane, VM toujours suspendue

1. Vérifier que la VM n'a **pas d'instantané** postérieur à `J0-reference` (sinon le disque courant est un fichier delta `-00000n.vmdk`).

> [!warning] Si la VM a des instantanés
> Le disque « actuel » = disque de base + fichiers delta. Consolider dans une **copie** sans toucher à l'original :
> `"C:\Program Files (x86)\VMware\VMware Workstation\vmware-vdiskmanager.exe" -r "pc-user-000002.vmdk" -t 0 "E:\EV-005_pc-user_disk_AAAAMMJJ.vmdk"`
> (pointer sur le **dernier** delta : l'outil suit toute la chaîne). ⚠ À VÉRIFIER chemin et options.

2. Sinon copier le `.vmdk` tel quel vers le disque externe de preuves (`E:`), puis re-hacher **la copie** et comparer au hash de PC1-3 :

```powershell
Copy-Item .\pc-user.vmdk E:\EV-005_pc-user_disk_20261215.vmdk
Get-FileHash E:\EV-005_pc-user_disk_20261215.vmdk -Algorithm SHA256
```

3. Copier aussi `.vmem`/`.vmss` (`EV-001`) sur `E:` et re-hacher.

---

## PC1-5 — Réseau et SIEM

**Responsable :** Louki

```bash
# [lab-gw] EV-003
systemctl stop pcap-labo
tar cf /root/EV-003_lab-gw_pcap_20261215.tar -C /var/pcap . && sha256sum /root/EV-003_lab-gw_pcap_20261215.tar
```

```bash
# [siem] EV-004 — archives brutes du manager pour les jours de l'incident (⚠ À VÉRIFIER chemin année/mois)
sudo tar cf ~/EV-004_siem_logs_20261215.tar /var/ossec/logs/archives/2026/Dec/ /var/ossec/logs/alerts/2026/Dec/
sha256sum ~/EV-004_siem_logs_20261215.tar
```

Les récupérer sur le PC de Louki avec `scp` (via le peer `louki-host`), re-hacher, copier sur la clé de preuves.

---

## PC1-6 — Transfert vers la station forensique

1. **Remise** : Soufiane remet le disque externe à Louki (en main propre ou au moment convenu). Les deux remplissent la ligne « transfert » de chaque fiche ([[Fiche-chaine-tracabilite]]) avec heure, hash vérifié à la réception, signatures.
2. Connecter le disque externe à `forensic` en **USB passthrough** (VMware → VM → Removable Devices), monté **en lecture seule** :

```bash
# [forensic]
sudo mount -o ro /dev/sdc1 /mnt/usb
cp /mnt/usb/EV-* /evidence/original/
cd /evidence/original && sha256sum EV-* | tee /evidence/custody/SHA256_reception.txt
diff <(awk '{print $1}' /evidence/custody/SHA256_reception.txt | sort) <(awk '{print tolower($1)}' /mnt/usb/EV-001_005_hash_hote.txt | sort)   # adapter au format
sudo chattr +i /evidence/original/EV-*     # originaux immuables (même pour root, jusqu'à chattr -i)
```

---

## PC1-7 — Copies de travail

```bash
# [forensic] — les analyses ne lisent QUE /evidence/work
cd /evidence/work
qemu-img convert -p -f vmdk -O raw /evidence/original/EV-005_pc-user_disk_20261215.vmdk EV-005_pc-user_disk_20261215_WORK.raw
qemu-img convert -p -f vmdk -O raw /evidence/original/EV-006_srv-web_disk_20261215.vmdk EV-006_srv-web_disk_20261215_WORK.raw
cp /evidence/original/EV-001_* /evidence/work/        # garder le même nom de base pour .vmem et .vmss
sha256sum /evidence/work/* | tee /evidence/custody/SHA256_work_avant.txt
```

> [!note] Hash de l'image brute
> La conversion `.vmdk` → `.raw` change le format, donc le hash. On consigne les **deux** : celui du `.vmdk` (preuve originale) et celui du `.raw` (copie de travail dérivée, avec la commande exacte). C'est la traçabilité de la dérivation.

> [!example] 📸 CAPTURE `PC1-7-01` — Intégrité à la réception
> **Quoi :** `sha256sum` des originaux, comparaison avec les hashes de l'hôte, `lsattr` montrant l'attribut `i`.
> **Fichier :** `captures/PC1/PC1-7-01_forensic_AAAAMMJJ_louki.png`
> **Rapport :** §4 Méthodologie, annexe L6.

---

## PC1-8 — Fiches de chaîne de traçabilité

Une fiche par preuve (`EV-001` à `EV-006` au minimum), selon le modèle [[Fiche-chaine-tracabilite]], dans `forensique/custody/EV-00n.md`. Export PDF pour le livrable **L6**.

---

## PC1-9 — Hash après analyse (fin de J6)

```bash
# [forensic] à la fin des analyses
sha256sum /evidence/original/EV-* > /evidence/custody/SHA256_original_apres.txt
sha256sum /evidence/work/*        > /evidence/custody/SHA256_work_apres.txt
diff /evidence/custody/SHA256_reception.txt /evidence/custody/SHA256_original_apres.txt && echo "ORIGINAUX INCHANGÉS"
```

Reporter le résultat (identique / différent) dans chaque fiche, case « Vérification finale ».

> [!tip] 💾 COMMIT
> **Branche :** `louki/pc1-acquisition` · **Fichiers :** `forensique/registre-preuves.md`, `forensique/custody/*.md`, `forensique/custody/SHA256_*.txt` (jamais les images)
> **Message :** `evidence: acquisition EV-001 à EV-006, hashes et fiches de traçabilité`

**Fin de PC1 :** le confinement proposé en [[PB-Triage-investigation#PB-3 — Réponse initiale : confinement proposé (B3)]] peut maintenant être appliqué (et chaque action notée dans la timeline).
