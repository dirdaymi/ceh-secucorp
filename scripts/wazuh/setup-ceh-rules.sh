#!/bin/bash
# =============================================================================
# setup-ceh-rules.sh - Déploiement des règles CEH <-> MITRE ATT&CK sur le Manager
# Cible : clone siem-secucorp-ceh-blue (10.10.10.10)
# Contexte : CEH Blue Team / Wazuh - SecuCorp INC-2026-001
# Installe : règles détection (1001xx), règles IoC (1002xx), décodeurs,
#            listes CDB, règles YARA, script Active Response YARA.
# Exécuter sur le Manager, en tant que louki (sudo).
# =============================================================================
set -euo pipefail

LOG="$HOME/wazuh-ceh-rules-$(date -u +%Y%m%dT%H%M%SZ).log"
exec > >(tee -a "$LOG") 2>&1

RULES_SRC="${1:-$HOME/ceh-secucorp/siem/rules}"
LISTS_SRC="${2:-$HOME/ceh-secucorp/siem/lists}"
DECODERS_SRC="${3:-$HOME/ceh-secucorp/siem/decoders}"
DASHBOARD_SRC="${4:-$HOME/ceh-secucorp/siem/dashboards}"

echo "================================================================"
echo "[CEH Rules] Déploiement règles Wazuh - $(date -u)"
echo "Source règles : $RULES_SRC"
echo "================================================================"

# --- 1. Copie des règles ------------------------------------------------------
echo "[1/6] Installation des règles de détection CEH <-> MITRE ..."
sudo cp "$RULES_SRC/secucorp_rules.xml" /var/ossec/etc/rules/
sudo cp "$RULES_SRC/secucorp_ioc_rules.xml" /var/ossec/etc/rules/

# --- 2. Copie des décodeurs ---------------------------------------------------
echo "[2/6] Installation des décodeurs ..."
sudo mkdir -p /var/ossec/etc/decoders
sudo cp "$DECODERS_SRC/secucorp_decoders.xml" /var/ossec/etc/decoders/ 2>/dev/null || true

# --- 3. Copie des listes CDB (IoC IP + Hash) ----------------------------------
echo "[3/6] Installation des listes CDB IoC ..."
sudo mkdir -p /var/ossec/etc/lists
sudo cp "$LISTS_SRC/secucorp-ioc-ip" /var/ossec/etc/lists/ 2>/dev/null || true
sudo cp "$LISTS_SRC/secucorp-ioc-hash" /var/ossec/etc/lists/ 2>/dev/null || true

# --- 4. Intégration dans ossec.conf ------------------------------------------
echo "[4/6] Intégration dans ossec.conf ..."
OSSEC_CONF="/var/ossec/etc/ossec.conf"

# Règles
for rf in secucorp_rules.xml secucorp_ioc_rules.xml; do
    if ! grep -q "$rf" "$OSSEC_CONF"; then
        sudo sed -i '/<rule_config>include="local_rules.xml"/a\    <rule_config>include="'"$rf"'"</rule_config>' "$OSSEC_CONF"
    fi
done

# Listes CDB
for lf in secucorp-ioc-ip secucorp-ioc-hash; do
    if ! grep -q "$lf" "$OSSEC_CONF"; then
        sudo sed -i '/<localfile>.*\/var\/ossec\/etc\/lists.*<\/localfile>/a\    <localfile>'"$OSSEC_CONF"'</localfile>' 2>/dev/null || true
        # Ajout simple si absent
        if ! grep -q "$lf" "$OSSEC_CONF"; then
            sudo sed -i '/<lists>/a\      <list>'"$lf"'</list>' "$OSSEC_CONF" 2>/dev/null || true
        fi
    fi
done

# Décoders
if ! grep -q 'secucorp_decoders.xml' "$OSSEC_CONF"; then
    sudo sed -i '/<decoder_config>include="local_decoder.xml"/a\    <decoder_config>include="secucorp_decoders.xml"</decoder_config>' "$OSSEC_CONF"
fi

# --- 5. Règles YARA + Active Response ----------------------------------------
echo "[5/6] Installation des règles YARA et Active Response ..."
sudo mkdir -p /var/ossec/etc/yara-rules
sudo cp "$HOME/ceh-secucorp/forensics/rules/secucorp_malware.yar" /var/ossec/etc/yara-rules/ 2>/dev/null || true
sudo mkdir -p /var/ossec/active-response/bin
sudo cp "$HOME/ceh-secucorp/scripts/wazuh/active-response-yara.sh" /var/ossec/active-response/bin/ 2>/dev/null || true
sudo chmod +x /var/ossec/active-response/bin/active-response-yara.sh 2>/dev/null || true

# --- 6. Redémarrage du Manager + vérification --------------------------------
echo "[6/6] Redémarrage du Manager Wazuh ..."
sudo systemctl restart wazuh-manager
sleep 5

echo "Statut du Manager :"
sudo systemctl is-active wazuh-manager

echo "Règles chargées (compte) :"
sudo /var/ossec/bin/wazuh-logtest -r /var/ossec/etc/rules/secucorp_rules.xml 2>&1 | tail -5 || true

echo "================================================================"
echo "[CEH Rules] Déploiement terminé - $(date -u)"
echo "Log : $LOG"
echo "================================================================"
