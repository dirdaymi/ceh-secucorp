---
titre: PA1 — Déploiement du SIEM Wazuh (A1)
tags: [siem, playbook, PA1, wazuh]
---

# PA1 — Déploiement du SIEM (partie A1, jalon J1)

> [!warning] Document hérité — audit du 2026-12-25
> Ce document décrit le scénario historique (réseau `10.10.10.0/24`, VM `srv-web`/`srv-ad`/`pc-user`, Server Windows) et non le lab réel. Source unique : `01-Architecture/Valeurs-de-reference.md` (VMnet10 `10.10.0.0/24`, 5 clones `-ceh-blue`, Server AlmaLinux, Kali hors réseau à corriger). Voir `AUDIT-REMEDIATION-2026-12-25.md`. Ne pas présenter ce document comme une preuve d'exécution.


**Responsable :** Louki · **Relecteur :** Soufiane (agents Windows et `srv-web` installés par Soufiane)
**Prérequis :** [[P0-Preparation]] terminé, fenêtre d'installation **ouverte** ([[P0-Preparation#P0-4 — Fenêtre d'installation et fermeture]]).

---

## PA1-1 — Installation tout-en-un

```bash
# [siem] en tant que louki (sudo)
sudo hostnamectl set-hostname siem && sudo timedatectl set-timezone UTC
curl -sO https://packages.wazuh.com/4.x/wazuh-install.sh     # ⚠ À VÉRIFIER : remplacer 4.x par la version de la page Quickstart
sudo bash ./wazuh-install.sh -a 2>&1 | tee ~/wazuh-install.log
```

L'installeur affiche à la fin l'utilisateur `admin` et son mot de passe : le copier immédiatement dans `<VAULT:wazuh-admin>`. Tous les mots de passe générés sont aussi dans `wazuh-install-files.tar` :

```bash
sudo tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt
# → copier dans KeePassXC, puis supprimer le fichier tar de la VM
```

> [!warning] 6 Go de RAM
> Si l'indexer ne démarre pas (`systemctl status wazuh-indexer`), réduire sa mémoire Java : `-Xms2g -Xmx2g` dans `/etc/wazuh-indexer/jvm.options`, puis `systemctl restart wazuh-indexer`.

**Vérification :**

```bash
sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat
```
Attendu : quatre fois `active`. Puis ouvrir `https://10.20.0.10` depuis le PC de Louki (peer `louki-host`) et se connecter.

> [!example] 📸 CAPTURE `PA1-1-01` — Services Wazuh actifs
> **Quoi :** commande ci-dessus + `date -u`, invite `louki@siem`.
> **Fichier :** `captures/PA1/PA1-1-01_siem_AAAAMMJJ_louki.png`
> **Rapport :** §3 Architecture du SIEM.

---

## PA1-2 — Sécuriser le SIEM

### Mot de passe de l'interface

```bash
sudo /usr/share/wazuh-indexer/plugins/opensearch-security/tools/wazuh-passwords-tool.sh -u admin -p '<VAULT:wazuh-admin>'
```

### Enrôlement des agents protégé

```bash
echo '<VAULT:wazuh-authd>' | sudo tee /var/ossec/etc/authd.pass >/dev/null
sudo chmod 640 /var/ossec/etc/authd.pass && sudo chown root:wazuh /var/ossec/etc/authd.pass
```

Dans `/var/ossec/etc/ossec.conf`, section `<auth>` :

```xml
<auth>
  <use_password>yes</use_password>
  ...
</auth>
```

```bash
sudo systemctl restart wazuh-manager
```

---

## PA1-3 — Archivage de tous les événements

Sans archivage, seules les **alertes** sont cherchables. Pour pivoter en partie B, il faut aussi les événements « normaux ».

```xml
<!-- [siem] /var/ossec/etc/ossec.conf, section <global> -->
<logall_json>yes</logall_json>
```

```yaml
# [siem] /etc/filebeat/filebeat.yml, module wazuh
filebeat.modules:
  - module: wazuh
    alerts:
      enabled: true
    archives:
      enabled: true      # était false
```

```bash
sudo systemctl restart wazuh-manager filebeat
```

Dans l'interface : **Dashboards Management → Index patterns → Create** → `wazuh-archives-*`, champ de temps `timestamp` ⚠ À VÉRIFIER (menu selon la version).

> [!example] 📸 CAPTURE `PA1-3-01` — Index des archives
> **Quoi :** l'index pattern `wazuh-archives-*` et quelques événements dans *Discover*.
> **Fichier :** `captures/PA1/PA1-3-01_siem_AAAAMMJJ_louki.png`
> **Rapport :** §3 et §4 (pourquoi l'archivage est indispensable à l'investigation).

---

## PA1-4 — Groupes d'agents

```bash
# [siem]
for g in windows dc linux-web network; do sudo /var/ossec/bin/agent_groups -a -g $g -q; done
sudo /var/ossec/bin/agent_groups -l
```

Les fichiers `agent.conf` de chaque groupe (dans `/var/ossec/etc/shared/<groupe>/`) sont remplis en [[PA2-Collecte-logs]].

---

## PA1-5 — Installer les agents

### Linux : `srv-web` (Soufiane) et `lab-gw` (Louki)

```bash
# [srv-web] en tant que root — sur lab-gw, remplacer le groupe par "network" et le nom par lab-gw
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
apt update
WAZUH_MANAGER="10.20.0.10" WAZUH_AGENT_NAME="srv-web" WAZUH_AGENT_GROUP="linux-web" \
WAZUH_REGISTRATION_PASSWORD='<VAULT:wazuh-authd>' apt install -y wazuh-agent
systemctl daemon-reload && systemctl enable --now wazuh-agent
```

> [!warning] Versions
> La version de l'agent doit être **inférieure ou égale** à celle du manager. Si `apt` installe une version plus récente : `apt install wazuh-agent=<version>-1`.

### Windows : `srv-ad` et `pc-user` (Soufiane)

Télécharger l'installeur MSI (pendant la fenêtre) depuis la page de l'agent Windows de la documentation Wazuh, puis :

```powershell
# [srv-ad] PowerShell administrateur — sur pc-user : nom pc-user, groupe "windows"
msiexec.exe /i wazuh-agent-4.x.x-1.msi /q WAZUH_MANAGER="10.20.0.10" WAZUH_AGENT_NAME="srv-ad" `
  WAZUH_AGENT_GROUP="windows,dc" WAZUH_REGISTRATION_PASSWORD="<VAULT:wazuh-authd>"
NET START WazuhSvc
```

> [!tip] Plus simple
> Dans l'interface Wazuh, **Agents → Deploy new agent** génère la commande exacte pour chaque système. Vérifier qu'elle contient bien le groupe et le mot de passe d'enrôlement.

---

## PA1-6 — Vérification

```bash
# [siem]
sudo /var/ossec/bin/agent_control -l
```
Attendu : `srv-web`, `srv-ad`, `pc-user`, `lab-gw` en `Active`.

> [!example] 📸 CAPTURE `PA1-6-01` — Agents actifs
> **Quoi :** page **Agents** de l'interface : 4 agents actifs, groupes, versions, IP `10.20.0.x`.
> **Fichier :** `captures/PA1/PA1-6-01_siem_AAAAMMJJ_louki.png`
> **Rapport :** §3 Architecture du SIEM (et annexe L2).

> [!tip] 💾 COMMIT
> **Branche :** `louki/pa1-wazuh` · **Fichiers :** `siem/wazuh/manager/ossec.conf` (sans secret), `siem/wazuh/manager/filebeat-extrait.yml`, `siem/install/installation.md` (version installée, date, durée, problèmes rencontrés)
> **Message :** `feat(siem): Wazuh tout-en-un, archivage, groupes d'agents`

**Jalon J1 atteint quand :** les 4 agents sont actifs et les événements de chacun apparaissent dans `wazuh-archives-*`.
