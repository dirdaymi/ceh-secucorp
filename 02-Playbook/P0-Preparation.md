titre: P0 — Préparation du labo (jalon J0)
tags: [siem, playbook, P0, infra]
---

# P0 — Préparation du labo (jalon J0)

> [!warning] Document hérité — audit du 2026-12-25
> Ce document décrit le scénario historique (réseau `10.10.10.0/24`, VM `srv-web`/`srv-ad`/`pc-user`, Server Windows) et non le lab réel. Source unique : `01-Architecture/Valeurs-de-reference.md` (VMnet10 `10.10.0.0/24`, 5 clones `-ceh-blue`, Server AlmaLinux, Kali hors réseau à corriger). Voir `AUDIT-REMEDIATION-2026-12-25.md`. Ne pas présenter ce document comme une preuve d'exécution.


Objectif de la page : VM créées, **réseau vmnet host-only isolé** (`10.10.10.0/24`, pas de sortie Internet, pas de WireGuard, pas de DDNS, pas de `gw-secucorp`), Active Directory et DVWA en place, toutes les horloges en UTC, dépôt Git prêt.

> [!warning] Interdiction ARTEX  
> Aucune opération sur une VM nommée ou liée à `ARTEX`. Vérifier le nom de la VM avant toute commande `vmrun`/VMware.

Valeurs : [[Valeurs-de-reference]].

---

## P0-1 — Inventaire et prérequis

**Responsable :** les deux · **Où :** PC hôte unique (16 Go RAM)

1. VMware Workstation Pro installé sur le PC hôte.
2. Télécharger les ISO depuis `C:\Users\amlou\Documents\LOUKI\MUNDIAPOLIS\04_RESSOURCES\02_Appliances\OS` :

| ISO | Usage | Source |
|-----|-------|--------|
| ubuntu-24.04.5-live-server-amd64.iso | `siem`, `srv-web` | déjà disponible |
| Win-SRV-2025-fr.iso | `srv-ad`, `pc-user` (clone) | déjà disponible |
| kali-linux-2026.2-installer-netinst-amd64.iso | `attacker` | déjà disponible |
| sift-2026-04-22.ova | `forensic` | déjà disponible |

3. Noter l'empreinte SHA-256 de chaque ISO et la comparer à celle publiée par l'éditeur (première ligne de la méthodologie d'intégrité).

```powershell
# [PC hôte Windows]
Get-FileHash .\ubuntu-24.04.5-live-server-amd64.iso -Algorithm SHA256
```

```bash
# [PC hôte Linux/macOS]
shasum -a 256 ubuntu-24.04.5-live-server-amd64.iso
```

4. Créer le coffre **KeePassXC** `secucorp.kdbx` (mot de passe maître connu des deux), partagé hors Git (clé USB ou drive privé).

> [!example] 📸 CAPTURE `P0-1-01` — Hash des ISO  
> **Quoi :** les SHA-256 calculés à côté de ceux publiés.  
> **Fichier :** `captures/P0/P0-1-01_hote_AAAAMMJJ_louki.png`  
> **Rapport :** §4 Méthodologie (intégrité dès la construction).

---

## P0-2 — Création des VM (réseau vmnet host-only)

**Responsable :** chacun crée les VM de son périmètre · **Relecteur :** l'autre

Créer les VM avec les tailles de [[Valeurs-de-reference#2. Machines virtuelles]]. Pour toutes :

- disque **non découpé** (« Store virtual disk as a single file ») : acquisition plus simple ;
- **pas de chiffrement VMware**, pas de TPM ;
- nom VMware = hostname (`siem-secucorp`, `srv-ad`, …) ;
- carte réseau : **vmnet host-only** (`10.10.10.0/24`), isolé, **sans pont et sans NAT vers Internet** ;
- `forensic` : un second disque de 150 Go pour les preuves ; sa carte réseau est **retirée après installation des outils**.

Pendant l'installation de chaque système : hostname exact, compte `louki` ou `soufiane`, mises à jour appliquées.

> [!tip] 💾 COMMIT  
> **Branche :** `<prenom>/p0-vms` · **Fichiers :** `infra/vms.md` (tableau : VM, OS, version, vCPU, RAM, disque, date de création, hash de l'ISO)  
> **Message :** `feat(infra): inventaire des VM de <prenom>`

---

## P0-3 — Horloge UTC et NTP partout

```bash
# [toutes les VM Linux]
timedatectl set-timezone UTC && timedatectl
```
```powershell
# [srv-ad, pc-user]
tzutil /s "UTC"
# sur srv-ad uniquement, après la promotion : le PDC est la référence du domaine
w32tm /config /manualpeerlist:"10.10.10.10" /syncfromflags:manual /reliable:yes /update
```

`siem` sert l'heure au labo (chrony, `allow 10.10.10.0/24`). Les Linux pointent vers `10.10.10.10`.

> [!example] 📸 CAPTURE `P0-6-01` — Horloges alignées  
> **Quoi :** `date -u` / `Get-Date -AsUTC` sur toutes les VM, à moins d'une minute d'écart (mosaïque).  
> **Fichier :** `captures/P0/P0-6-01_toutes_AAAAMMJJ_soufiane.png`  
> **Rapport :** §4 Méthodologie (fiabilité des horodatages).

---

## P0-4 — Active Directory et serveur de fichiers

**Responsable :** Soufiane · **Relecteur :** Louki · **Où :** `srv-ad`, `pc-user`

```powershell
# [srv-ad] PowerShell administrateur — IP fixe 10.10.10.30
Rename-Computer -NewName srv-ad -Restart
Install-WindowsFeature AD-Domain-Services, DNS, FS-FileServer -IncludeManagementTools
Install-ADDSForest -DomainName secucorp.local -DomainNetbiosName SECUCORP `
  -SafeModeAdministratorPassword (Read-Host -AsSecureString "DSRM")  # → <VAULT:ad-dsrm>
```

Après redémarrage :

```powershell
# [srv-ad] structure et comptes fictifs
New-ADOrganizationalUnit -Name "SecuCorp" -Path "DC=secucorp,DC=local"
"Utilisateurs","Ordinateurs","Groupes","Services" | % {
  New-ADOrganizationalUnit -Name $_ -Path "OU=SecuCorp,DC=secucorp,DC=local"
}
$ou = "OU=Utilisateurs,OU=SecuCorp,DC=secucorp,DC=local"
New-ADUser a.benali  -Name "Amina Benali"  -Path $ou -AccountPassword (Read-Host -AsSecureString) -Enabled $true
New-ADUser k.idrissi -Name "Karim Idrissi" -Path $ou -AccountPassword (Read-Host -AsSecureString) -Enabled $true
New-ADUser adm.soufiane -Name "Soufiane (admin)" -Path $ou -AccountPassword (Read-Host -AsSecureString) -Enabled $true
New-ADUser svc-backup -Name "svc-backup" -Path "OU=Services,OU=SecuCorp,DC=secucorp,DC=local" -AccountPassword (Read-Host -AsSecureString) -Enabled $true
Add-ADGroupMember "Domain Admins" adm.soufiane
New-ADGroup GG-IT-Support -GroupScope Global -Path "OU=Groupes,OU=SecuCorp,DC=secucorp,DC=local"
Add-ADGroupMember GG-IT-Support k.idrissi

# Partage de fichiers avec des données FICTIVES (cible d'une éventuelle exfiltration)
New-Item C:\Partage\RH, C:\Partage\Finance -ItemType Directory
1..200 | % { "Employe$_;Fictif;$(Get-Random -Max 30000) MAD" } | Set-Content C:\Partage\RH\salaires_fictifs.csv
New-SmbShare -Name Partage -Path C:\Partage -FullAccess "SECUCORP\Domain Admins" -ChangeAccess "SECUCORP\Domain Users"
```

Mots de passe → coffre KeePassXC (`<VAULT:ad-*>`), jamais écrits dans le dépôt.

```powershell
# [pc-user] — DNS = 10.10.10.30, rejoindre le domaine
Rename-Computer -NewName pc-user -Restart
Add-Computer -DomainName secucorp.local -OUPath "OU=Ordinateurs,OU=SecuCorp,DC=secucorp,DC=local" `
  -Credential SECUCORP\adm.soufiane -Restart
```

Ouvrir une session `SECUCORP\a.benali` sur `pc-user` et y laisser quelques fichiers de travail fictifs (poste « vivant »).

> [!example] 📸 CAPTURE `P0-7-01` — Domaine opérationnel  
> **Quoi :** AD avec les OU, comptes, `pc-user` dans Ordinateurs ; `Get-SmbShare` sur `srv-ad`.  
> **Fichier :** `captures/P0/P0-7-01_srv-ad_AAAAMMJJ_soufiane.png`

> [!tip] 💾 COMMIT  
> **Branche :** `soufiane/p0-ad` · **Fichiers :** `infra/ad/creation-domaine.ps1` (mots de passe lus au clavier, jamais écrits)  
> **Message :** `feat(infra): domaine secucorp.local, OU, comptes fictifs, partage`

---

## P0-5 — DVWA sur `srv-web`

**Responsable :** Soufiane · **Où :** `srv-web` (fenêtre d'installation tracée ouverte)

```bash
# [srv-web] en tant que root
apt install -y apache2 mariadb-server php php-mysqli php-gd libapache2-mod-php git auditd
git clone https://github.com/digininja/DVWA.git /var/www/html/dvwa
cp /var/www/html/dvwa/config/config.inc.php.dist /var/www/html/dvwa/config/config.inc.php
mysql -e "CREATE DATABASE dvwa; CREATE USER 'dvwa'@'localhost' IDENTIFIED BY '<VAULT:dvwa-db>'; GRANT ALL ON dvwa.* TO 'dvwa'@'localhost';"
sed -i "s/'p@ssw0rd'/'<mot de passe dvwa-db>'/; s/'impossible'/'low'/" /var/www/html/dvwa/config/config.inc.php
chown -R www-data:www-data /var/www/html/dvwa/hackable/uploads
systemctl restart apache2
```

Puis depuis le navigateur du PC hôte (via vmnet) : `http://10.10.10.20/dvwa/setup.php` → **Create / Reset Database**.

Activer SSH par mot de passe (cible possible de brute force) : `PasswordAuthentication yes` dans `/etc/ssh/sshd_config.d/50-lab.conf`, puis `systemctl restart ssh`. C'est une **faiblesse volontaire**, notée dans le registre (E-05).

> [!example] 📸 CAPTURE `P0-8-01` — DVWA prêt  
> **Quoi :** page d'accueil DVWA, niveau de sécurité « low », URL visible.  
> **Fichier :** `captures/P0/P0-8-01_srv-web_AAAAMMJJ_soufiane.png`

---

## P0-6 — Fenêtre d'installation et fermeture (isolation)

Les VM n'ont pas Internet sur le vmnet host-only. Pour installer Wazuh, Sysmon, DVWA, auditd, on ouvre **une fenêtre tracée** :

1. Autoriser temporairement la sortie (uniquement pour les téléchargements de paquets), écrire dans [[Journal-de-bord]] : `AAAA-MM-JJTHH:MMZ — fenêtre d'installation OUVERTE`.
2. Installer ce qui est nécessaire (P0-7, PA1, PA2).
3. Refermer la sortie, écrire `… FERMÉE`. **La fenêtre doit être fermée avant J3** et le reste jusqu'à la fin du projet.

> [!example] 📸 CAPTURE `P0-4-01` — Fenêtre fermée  
> **Quoi :** `curl -m 5 https://example.com` qui échoue depuis `srv-web`.  
> **Fichier :** `captures/P0/P0-4-01_srv-web_AAAAMMJJ_louki.png`

---

## P0-7 — Dépôt Git

**Responsable :** Louki · **Relecteur :** Soufiane

Créer le dépôt **public** `siem-forensique-secucorp` selon [[Depot-GitHub]] : arborescence, `.gitignore`, protection de `main`. Aucun secret n'est commité.

---

## P0-8 — Test d'isolation et instantanés de référence

```bash
# [srv-web], [siem], [attacker]
curl -m 5 https://example.com; echo "code=$?"     # attendu : échec
ping -c 2 10.10.10.30                              # attendu : OK (via vmnet)
```

Prendre un **instantané VMware** de chaque VM : `J0-reference`. Il servira de point de comparaison en forensique (fichiers ajoutés depuis l'état propre).

> [!example] 📸 CAPTURE `P0-10-01` — Labo isolé  
> **Quoi :** échec `curl` sur une VM, heure visible.  
> **Fichier :** `captures/P0/P0-10-01_srv-web_AAAAMMJJ_louki.png`

**Jalon J0 atteint quand :** les VM tournent, les pings passent sur le vmnet, aucune VM n'atteint Internet, le domaine et DVWA répondent, et [[Registre-ecarts]] est envoyé à l'enseignant.
