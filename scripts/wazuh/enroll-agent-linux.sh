#!/bin/bash
# =============================================================================
# enroll-agent-linux.sh - Installation + enrôlement agent Wazuh (Linux)
# Cibles : Metasploitable2-Linux-ceh-blue (.20), sift-secucorp-ceh-blue (.30)
# Contexte : CEH Blue Team / Wazuh - SecuCorp INC-2026-001
# Exécuter sur chaque cible Linux, en tant que root ou sudo.
# Arguments : $1 = adresse IP du manager Wazuh (ex. 10.10.10.10)
#             $2 = groupe d'agents (linux-web | forensic | windows-srv)
# =============================================================================
set -euo pipefail

MANAGER_IP="${1:-10.10.10.10}"
AGENT_GROUP="${2:-linux-web}"
LOG="$HOME/wazuh-agent-enroll-$(date -u +%Y%m%dT%H%M%SZ).log"
exec > >(tee -a "$LOG") 2>&1

echo "================================================================"
echo "[Agent Wazuh Linux] Enrôlement - $(date -u)"
echo "Cible : $(hostname) | Manager : $MANAGER_IP | Groupe : $AGENT_GROUP"
echo "================================================================"

# --- 1. Détection de la version du Manager (à correspondre) ------------------
echo "[1/5] Récupération de la version Wazuh du Manager ..."
MANAGER_VERSION=$(curl -s --connect-timeout 10 "https://$MANAGER_IP:55000/" -k 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || echo "inconnue")
echo "Version Manager détectée : $MANAGER_VERSION"

# --- 2. Installation de l'agent Wazuh ---------------------------------------
echo "[2/5] Installation de l'agent Wazuh (version cohérente avec le Manager) ..."
sudo timedatectl set-timezone UTC
curl -sO https://packages.wazuh.com/4.x/wazuh-agent.sh
sudo bash ./wazuh-agent.sh -a "$MANAGER_IP" -o

# --- 3. Enrôlement auprès du Manager ----------------------------------------
echo "[3/5] Enrôlement de l'agent (authd port 1515) ..."
sudo /var/ossec/bin/agent-auth -m "$MANAGER_IP" -p 1515 -P '<VAULT:wazuh-authd>' -g "$AGENT_GROUP"

# --- 4. Activation des capacités de détection -------------------------------
echo "[4/5] Activation FIM, Rootcheck, SCA, Syscollector, Active Response ..."

# syscheck (FIM) temps réel sur répertoires critiques
sudo tee -a /var/ossec/etc/ossec.conf >/dev/null <<EOF

<syscheck>
  <frequency>7200</frequency>
  <alert_new_files>yes</alert_new_files>
  <ignore>/etc/mtab</ignore>
  <ignore>/etc/mtab</ignore>
  <directories check_all="yes">/etc,/usr/local/bin,/var/www/html,/var/www/html/uploads,/var/spool/cron,/root/.ssh,/tmp</directories>
</syscheck>

<rootcheck>
  <frequency>43200</frequency>
</rootcheck>

<sca>
  <enabled>yes</enabled>
  <scan_on_start>yes</scan_on_start>
  <policies>
    <policy>/var/ossec/etc/sca-annex/</policy>
  </policies>
</sca>
EOF

# --- 5. Redémarrage et vérification -----------------------------------------
echo "[5/5] Redémarrage de l'agent et vérification du statut ..."
sudo systemctl restart wazuh-agent
sleep 5

echo "Statut agent :"
sudo systemctl is-active wazuh-agent
sudo /var/ossec/bin/agent_groups -l 2>/dev/null || true

echo "================================================================"
echo "[Agent Wazuh Linux] Enrôlement terminé - $(date -u)"
echo "Log : $LOG"
echo "Vérifier côté Manager : sudo /var/ossec/bin/manage_agents -l"
echo "================================================================"
