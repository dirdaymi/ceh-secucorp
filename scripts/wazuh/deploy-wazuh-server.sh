#!/bin/bash
# =============================================================================
# deploy-wazuh-server.sh - Déploiement Wazuh Manager/Indexer/Dashboard (all-in-one)
# Cible : clone siem-secucorp-ceh-blue (10.10.10.10)
# Contexte : CEH Blue Team / Wazuh - SecuCorp INC-2026-001
# Exécuter sur le clone SIEM, en tant que louki (sudo).
# =============================================================================
set -euo pipefail

LOG="$HOME/wazuh-deploy-$(date -u +%Y%m%dT%H%M%SZ).log"
exec > >(tee -a "$LOG") 2>&1

echo "================================================================"
echo "[Wazuh] Début du déploiement serveur - $(date -u)"
echo "Hôte : $(hostname) | IP : $(hostname -I | awk '{print $1}')"
echo "================================================================"

# --- 1. Prérequis système ----------------------------------------------------
echo "[1/6] Mise à jour système et fuseau UTC ..."
sudo timedatectl set-timezone UTC
sudo apt-get update -y
sudo apt-get install -y curl gnupg apt-transport-https lsb-release ca-certificates

# --- 2. Détection de la version Wazuh ----------------------------------------
echo "[2/6] Détection de la version Wazuh disponible ..."
# La version doit correspondre à celle déjà installée sur le clone source si présent.
WAZUH_MAJOR="4"
if command -v wazuh-version &>/dev/null; then
    INSTALLED=$(wazuh-version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+' | head -1 || echo "inconnu")
    echo "Wazuh déjà installé : version $INSTALLED"
else
    echo "Wazuh non encore installé. Installation fraîche (version 4.x par défaut)."
fi

# --- 3. Installation tout-en-un ----------------------------------------------
echo "[3/6] Installation Wazuh tout-en-un (manager + indexer + dashboard) ..."
curl -sO https://packages.wazuh.com/4.x/wazuh-install.sh
sudo bash ./wazuh-install.sh -a 2>&1 | tee ~/wazuh-install.log

# Mot de passe admin affiché à la fin : le copier dans le coffre (KeePassXC)
echo "[INFO] Motocasse admin Wazuh affichée ci-dessus -> copier dans <VAULT:wazuh-admin>"
echo "[INFO] Fichier wazuh-install-files.tar généré -> extraire wazuh-passwords.txt, puis supprimer le tar."

# --- 4. Sécurisation du SIEM -------------------------------------------------
echo "[4/6] Sécurisation du SIEM (authd, mot de passe admin, archives) ..."

# Mot de passe d'enrôlement des agents
echo '<VAULT:wazuh-authd>' | sudo tee /var/ossec/etc/authd.pass >/dev/null
sudo chmod 640 /var/ossec/etc/authd.pass
sudo chown root:wazuh /var/ossec/etc/authd.pass

# Activer l'authentification par mot de passe sur authd
sudo sed -i 's|<use_password>no</use_password>|<use_password>yes</use_password>|g' /var/ossec/etc/ossec.conf 2>/dev/null || true

# Archivage de tous les événements (indispensable pour le pivot d'investigation)
if ! grep -q '<logall_json>yes</logall_json>' /var/ossec/etc/ossec.conf; then
    sudo sed -i '/<global>/a\    <logall_json>yes</logall_json>' /var/ossec/etc/ossec.conf
fi

sudo systemctl restart wazuh-manager filebeat

echo "[VÉRIFICATION] Services Wazuh :"
sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat

# --- 5. Groupes d'agents -----------------------------------------------------
echo "[5/6] Création des groupes d'agents CEH ..."
for g in linux-web windows-srv forensic; do
    sudo /var/ossec/bin/agent_groups -a -g "$g" -q || true
done
echo "Groupes créés :"
sudo /var/ossec/bin/agent_groups -l

# --- 6. Déploiement des règles CEH ↔ MITRE -----------------------------------
echo "[6/6] Déploiement des règles et décodeurs CEH ..."
sudo cp /vagrant/siem/rules/secucorp_rules.xml /var/ossec/etc/rules/ 2>/dev/null || \
    sudo cp ~/ceh-secucorp/siem/rules/secucorp_rules.xml /var/ossec/etc/rules/ 2>/dev/null || true
sudo cp /vagrant/siem/rules/secucorp_ioc_rules.xml /var/ossec/etc/rules/ 2>/dev/null || \
    sudo cp ~/ceh-secucorp/siem/rules/secucorp_ioc_rules.xml /var/ossec/etc/rules/ 2>/dev/null || true
sudo cp /vagrant/siem/decoders/secucorp_decoders.xml /var/ossec/etc/decoders/ 2>/dev/null || true
sudo cp /vagrant/siem/lists/* /var/ossec/etc/lists/ 2>/dev/null || true

# Intégrer les règles dans ossec.conf
if ! grep -q 'secucorp_rules.xml' /var/ossec/etc/ossec.conf; then
    sudo sed -i '/<rule_config>include.*local_rules.xml/a\    <rule_config>include="secucorp_rules.xml"</rule_config>' /var/ossec/etc/ossec.conf
fi
if ! grep -q 'secucorp_ioc_rules.xml' /var/ossec/etc/ossec.conf; then
    sudo sed -i '/secucorp_rules.xml/a\    <rule_config>include="secucorp_ioc_rules.xml"</rule_config>' /var/ossec/etc/ossec.conf
fi

sudo systemctl restart wazuh-manager

echo "================================================================"
echo "[Wazuh] Déploiement terminé - $(date -u)"
echo "Log : $LOG"
echo "Dashboard : https://10.10.10.10 (port 443) - admin / <VAULT:wazuh-admin>"
echo "================================================================"
