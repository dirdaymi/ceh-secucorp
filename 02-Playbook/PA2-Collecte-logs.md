---
titre: PA2 — Collecte et centralisation des logs (A2)
tags: [siem, playbook, PA2, collecte, sysmon]
---

# PA2 — Collecte et centralisation des logs (partie A2, jalon J2)

> [!warning] Document hérité — audit du 2026-12-25
> Ce document décrit le scénario historique (réseau `10.10.10.0/24`, VM `srv-web`/`srv-ad`/`pc-user`, Server Windows) et non le lab réel. Source unique : `01-Architecture/Valeurs-de-reference.md` (VMnet10 `10.10.0.0/24`, 5 clones `-ceh-blue`, Server AlmaLinux, Kali hors réseau à corriger). Voir `AUDIT-REMEDIATION-2026-12-25.md`. Ne pas présenter ce document comme une preuve d'exécution.


**Responsables :** Soufiane (Windows, AD, `srv-web`), Louki (configuration centralisée, `lab-gw`, validation) · **Relecteur :** l'autre
**Prérequis :** [[PA1-Deploiement-SIEM]] terminé, fenêtre d'installation ouverte.

Matrice cible : [[Dossier-architecture#7. Matrice des sources de logs (A2)]].

---

## PA2-1 — Sysmon sur `srv-ad` et `pc-user`

**Responsable :** Soufiane

1. Télécharger Sysmon (Sysinternals) et `sysmonconfig.xml` du projet **sysmon-modular** (Olaf Hartong, GitHub, fichier à la racine).
2. Noter le SHA-256 des deux fichiers dans `siem/sysmon/README.md`.

```powershell
# [srv-ad] puis [pc-user], PowerShell administrateur
.\Sysmon64.exe -accepteula -i .\sysmonconfig.xml
Get-Service Sysmon64
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5 | Format-Table TimeCreated, Id, Message -Wrap
```

> [!tip] 💾 COMMIT
> **Branche :** `soufiane/pa2-sysmon` · **Fichiers :** `siem/sysmon/sysmonconfig.xml`, `siem/sysmon/README.md` (source, version, hash)
> **Message :** `feat(collecte): Sysmon avec la configuration sysmon-modular`

---

## PA2-2 — Stratégie d'audit du domaine (GPO)

**Responsable :** Soufiane · **Où :** `srv-ad`, console *Gestion des stratégies de groupe*

Créer la GPO **`SecuCorp-Audit`**, liée à la racine du domaine `secucorp.local` (elle s'applique donc au DC et à `pc-user`).

### Audit avancé

`Configuration ordinateur → Stratégies → Paramètres Windows → Paramètres de sécurité → Configuration avancée de la stratégie d'audit`

| Catégorie | Sous-catégorie | Valeur | Événements obtenus |
|---|---|---|---|
| Connexion de compte | Validation des informations d'identification | Succès, Échec | 4776 |
| Connexion de compte | Service d'authentification Kerberos | Succès, Échec | 4768, 4771 |
| Connexion de compte | Opérations de ticket du service Kerberos | Succès, Échec | 4769 |
| Gestion des comptes | Gestion des comptes d'utilisateur | Succès, Échec | 4720, 4722, 4724, 4738 |
| Gestion des comptes | Gestion des groupes de sécurité | Succès | 4728, 4732, 4756 |
| Suivi détaillé | Création du processus | Succès | 4688 |
| Ouverture/fermeture de session | Ouvrir la session | Succès, Échec | 4624, 4625 |
| Ouverture/fermeture de session | Ouverture de session spéciale | Succès | 4672 |
| Accès aux objets | Autres événements d'accès à l'objet | Succès, Échec | 4698 (tâche planifiée créée) |
| Accès aux objets | Partage de fichiers | Succès, Échec | 5140 |
| Changement de stratégie | Modification de la stratégie d'audit | Succès | 4719 |
| Système | Extension système de sécurité | Succès | 4697 (service installé) |
| Accès DS | Modifications du service d'annuaire | Succès | 5136 |

Et : `Options de sécurité → Audit : force les paramètres de sous-catégorie…` = **Activé**.

### Ligne de commande dans 4688 et journalisation PowerShell

| Chemin (Modèles d'administration) | Paramètre | Valeur |
|---|---|---|
| Système → Audit de création de processus | Inclure la ligne de commande dans les événements de création de processus | Activé |
| Composants Windows → Windows PowerShell | Activer la journalisation des blocs de scripts PowerShell | Activé |
| Composants Windows → Windows PowerShell | Activer la journalisation des modules | Activé, modules `*` |

### Taille des journaux

`Paramètres Windows → Paramètres de sécurité → Journal des événements` : journal Sécurité **512 Mo**, Système 128 Mo, rétention « remplacer si nécessaire ». Les canaux Sysmon et PowerShell/Operational se règlent avec `wevtutil sl "Microsoft-Windows-Sysmon/Operational" /ms:268435456` (256 Mo) sur chaque machine.

### Vérification

```powershell
# [pc-user] puis [srv-ad]
gpupdate /force
auditpol /get /category:* | findstr /i "Process Kerberos Credential Logon Group Other"
```

> [!example] 📸 CAPTURE `PA2-2-01` — Audit appliqué
> **Quoi :** sortie `auditpol` sur `pc-user` + GPO `SecuCorp-Audit` dans la console.
> **Fichier :** `captures/PA2/PA2-2-01_pc-user_AAAAMMJJ_soufiane.png`
> **Rapport :** §3 (configuration des sources).

> [!tip] 💾 COMMIT
> **Branche :** `soufiane/pa2-gpo` · **Fichiers :** `siem/windows/gpo-secucorp-audit.html` (export : clic droit sur la GPO → *Enregistrer le rapport*), `siem/windows/auditpol-pc-user.txt`
> **Message :** `feat(collecte): GPO d'audit avancé et journalisation PowerShell`

---

## PA2-3 — Configuration centralisée des agents Windows

**Responsable :** Louki · **Où :** `siem`

Les canaux `Security`, `System` et `Application` sont déjà collectés par la configuration par défaut de l'agent Windows. On ajoute les autres par groupe :

```xml
<!-- [siem] /var/ossec/etc/shared/windows/agent.conf -->
<agent_config>
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-PowerShell/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Windows PowerShell</location>
    <log_format>eventchannel</log_format>
  </localfile>
</agent_config>
```

```xml
<!-- [siem] /var/ossec/etc/shared/dc/agent.conf -->
<agent_config>
  <localfile>
    <location>Directory Service</location>
    <log_format>eventchannel</log_format>
  </localfile>
</agent_config>
```

```bash
sudo /var/ossec/bin/verify-agent-conf && sudo systemctl restart wazuh-manager
```

> [!warning] Filtre par défaut du canal Security
> L'`ossec.conf` de l'agent Windows exclut quelques ID bruyants du canal Security (4656, 4658, 4663…). Aucun des ID utiles au projet n'en fait partie, mais **vérifier** la balise `<query>` sur `pc-user` (`C:\Program Files (x86)\ossec-agent\ossec.conf`).

---

## PA2-4 — `srv-web` : auditd, Apache, intégrité des fichiers

**Responsables :** Soufiane (auditd), Louki (`agent.conf`)

### Règles auditd

```bash
# [srv-web] /etc/audit/rules.d/secucorp.rules
-a always,exit -F arch=b64 -S execve -F euid=0 -k root_cmd
-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=4294967295 -k user_cmd
-a always,exit -F arch=b64 -S execve -F uid=33 -k www_exec
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers
-w /etc/crontab -p wa -k cron
-w /etc/cron.d/ -p wa -k cron
-w /var/spool/cron/ -p wa -k cron
-w /root/.ssh/ -p wa -k ssh_keys
-w /etc/ssh/sshd_config -p wa -k sshd_config
```

```bash
augenrules --load && auditctl -l
```

> [!note] La clé `www_exec`
> `uid=33` est `www-data`, l'utilisateur d'Apache. Apache ne lance normalement **aucun** programme : un `execve` par `www-data` (`id`, `whoami`, `bash`…) est la signature typique d'un webshell ou d'une injection de commande. Cette clé alimente la règle 100111.

### Collecte

```xml
<!-- [siem] /var/ossec/etc/shared/linux-web/agent.conf -->
<agent_config>
  <localfile>
    <log_format>audit</log_format>
    <location>/var/log/audit/audit.log</location>
  </localfile>
  <localfile>
    <log_format>apache</log_format>
    <location>/var/log/apache2/access.log</location>
  </localfile>
  <localfile>
    <log_format>apache</log_format>
    <location>/var/log/apache2/error.log</location>
  </localfile>
  <syscheck>
    <directories realtime="yes" check_all="yes">/var/www/html</directories>
  </syscheck>
</agent_config>
```

`/var/log/auth.log` et `/var/log/syslog` sont collectés par la configuration par défaut de l'agent Linux : **vérifier** dans `/var/ossec/etc/ossec.conf` de `srv-web` et ne pas les ajouter deux fois (sinon chaque événement compte double, ce qui fausse les seuils de brute force).

---

## PA2-5 — `lab-gw` : Zeek et journaux du pare-feu

**Responsable :** Louki · **Où :** `lab-gw`, fenêtre ouverte

```bash
# [lab-gw] en tant que root — ⚠ À VÉRIFIER : dépôt officiel Zeek (paquets OBS) pour Debian 12
echo 'deb http://download.opensuse.org/repositories/security:/zeek/Debian_12/ /' > /etc/apt/sources.list.d/zeek.list
curl -fsSL https://download.opensuse.org/repositories/security:zeek/Debian_12/Release.key | gpg --dearmor > /etc/apt/trusted.gpg.d/security_zeek.gpg
apt update && apt install -y zeek-lts rsyslog
sed -i 's/^interface=.*/interface=wg0/' /opt/zeek/etc/node.cfg
echo '@load policy/tuning/json-logs.zeek' >> /opt/zeek/share/zeek/site/local.zeek
/opt/zeek/bin/zeekctl deploy
ls /opt/zeek/logs/current/     # attendu : conn.log, dns.log, http.log…
```

> [!warning] Interface WireGuard
> `wg0` est une interface IP sans en-tête Ethernet. Si Zeek ne voit rien, vérifier avec `tcpdump -ni wg0` que le trafic passe, puis consulter la documentation Zeek sur les captures de type « raw IP ».

`rsyslog` écrit les journaux du noyau (lignes `LABGW-…` de nftables) dans `/var/log/kern.log`.

```xml
<!-- [siem] /var/ossec/etc/shared/network/agent.conf -->
<agent_config>
  <localfile>
    <log_format>json</log_format>
    <location>/opt/zeek/logs/current/conn.log</location>
  </localfile>
  <localfile>
    <log_format>json</log_format>
    <location>/opt/zeek/logs/current/http.log</location>
  </localfile>
  <localfile>
    <log_format>json</log_format>
    <location>/opt/zeek/logs/current/dns.log</location>
  </localfile>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/kern.log</location>
  </localfile>
</agent_config>
```

---

## PA2-6 — Capture réseau continue (preuve réseau)

**Responsable :** Louki · À démarrer **avant** le jalon J4 et à laisser tourner jusqu'à l'acquisition.

```bash
# [lab-gw] en tant que root
mkdir -p /var/pcap && chmod 700 /var/pcap
cat > /etc/systemd/system/pcap-labo.service <<'EOF'
[Unit]
Description=Capture continue du labo (rotation 500 Mo x 20)
After=wg-quick@wg0.service
[Service]
ExecStart=/usr/bin/tcpdump -ni wg0 -s 0 -C 500 -W 20 -w /var/pcap/labo.pcap
Restart=always
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload && systemctl enable --now pcap-labo
```

Ces fichiers deviendront une preuve (`EV-0xx_lab-gw_pcap`) en [[PC1-Acquisition-preuves]].

---

## PA2-7 — Validation : un événement test par source

**Responsable :** Louki (requêtes) + Soufiane (actions sur ses VM) · Fermer la fenêtre d'installation **après** cette étape.

| Source | Action test | Requête de vérification dans *Discover* (`wazuh-archives-*`) |
|---|---|---|
| Security (échec) | 1 mauvais mot de passe sur `pc-user` | `agent.name:pc-user and data.win.system.eventID:4625` |
| Sysmon 1 | lancer `notepad.exe` | `data.win.system.channel:"Microsoft-Windows-Sysmon/Operational" and data.win.system.eventID:1` |
| PowerShell 4104 | `Get-Date` dans PowerShell | `data.win.system.eventID:4104` |
| AD (groupe) | ajouter puis retirer un compte test d'un groupe | `agent.name:srv-ad and data.win.system.eventID:(4728 or 4729)` |
| auth.log | `ssh` raté vers `srv-web` | `agent.name:srv-web and location:"/var/log/auth.log"` |
| auditd | `sudo id` sur `srv-web` | `data.audit.key:root_cmd` |
| Apache | ouvrir `http://10.20.0.20/dvwa/` | `agent.name:srv-web and location:*access.log` |
| FIM | `touch /var/www/html/test.txt` puis le supprimer | `rule.groups:syscheck and agent.name:srv-web` |
| Zeek | `curl http://10.20.0.20/` depuis `attacker` | `agent.name:lab-gw and data.id.orig_h:"10.20.99.66"` |
| nftables | `curl -m 3 https://example.com` | `agent.name:lab-gw and full_log:*LABGW-FWD-DROP*` |

⚠ À VÉRIFIER : noms exacts des champs (préfixe `data.`) en dépliant un événement dans *Discover*. Corriger ce tableau si besoin : il resservira en partie B.

> [!example] 📸 CAPTURE `PA2-7-01` à `PA2-7-10` — Une capture par source
> **Quoi :** la requête, la plage de temps et au moins un événement déplié.
> **Fichier :** `captures/PA2/PA2-7-0n_siem_AAAAMMJJ_louki.png`
> **Rapport :** §3 et annexe L2 (preuve que chaque source exigée remonte).

> [!tip] 💾 COMMIT
> **Branche :** `louki/pa2-collecte` · **Fichiers :** `siem/wazuh/shared/*/agent.conf`, `siem/linux/secucorp.rules`, `siem/network/zeek-local.zeek`, `siem/network/pcap-labo.service`, `siem/validation-sources.md` (le tableau rempli avec date et résultat)
> **Message :** `feat(collecte): configuration centralisée et validation des 10 sources`

**Jalon J2 atteint quand :** les 10 lignes du tableau sont validées et la fenêtre d'installation est **fermée**.
