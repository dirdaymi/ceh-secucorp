#!/bin/bash
# =============================================================================
# setup-ceh-rules.sh - Deploiement des regles, decodeurs, listes, agent.conf
#                      et de l'Active Response YARA sur le Manager Wazuh 4.11.2
# Cible : clone siem-secucorp-ceh-blue (10.10.0.10)
# Usage : sudo ./setup-ceh-rules.sh [REPO_DIR]
#         REPO_DIR = racine du depot (par defaut : deduit de l'emplacement script)
#
# Ce que fait le script :
#   1. copie les regles (1001xx et 1002xx separees, aucun ID duplique)
#   2. copie le decodeur yara-ar et les listes CDB (format cle:valeur)
#   3. declare les listes dans <ruleset> de ossec.conf
#   4. declare la commande et l'Active Response "secucorp-yara-scan"
#   5. copie agent.conf.example dans etc/shared/linux-web/agent.conf
#   6. valide la configuration (wazuh-analysisd -t) puis redemarre le Manager
#   7. en cas d'echec de validation : restaure ossec.conf et s'arrete
#
# L'Active Response s'execute sur l'AGENT : le script active-response-yara.sh,
# les regles YARA et le paquet yara doivent etre installes sur chaque agent
# (voir enroll-agent-linux.sh avec le 3e argument REPO_DIR).
# =============================================================================
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "ERREUR : executer en root (sudo)." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="${1:-$(cd "$SCRIPT_DIR/../.." && pwd)}"
RULES_SRC="$REPO_DIR/siem/rules"
LISTS_SRC="$REPO_DIR/siem/lists"
DECODERS_SRC="$REPO_DIR/siem/decoders"
AGENT_CONF_SRC="$REPO_DIR/siem/agents/agent.conf.example"

OSSEC_DIR="/var/ossec"
OSSEC_CONF="$OSSEC_DIR/etc/ossec.conf"
LOG="$HOME/wazuh-ceh-rules-$(date -u +%Y%m%dT%H%M%SZ).log"
exec > >(tee -a "$LOG") 2>&1

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP="$OSSEC_CONF.bak-$STAMP"

restore_conf() {
    if [[ -f "$BACKUP" ]]; then
        cp -a "$BACKUP" "$OSSEC_CONF"
        echo "[ROLLBACK] ossec.conf restaure depuis $BACKUP" >&2
    fi
}

for f in "$RULES_SRC/secucorp_rules.xml" "$RULES_SRC/secucorp_ioc_rules.xml" \
         "$DECODERS_SRC/secucorp_decoders.xml" "$LISTS_SRC/secucorp-ioc-ip" \
         "$LISTS_SRC/secucorp-ioc-hash" "$AGENT_CONF_SRC"; do
    if [[ ! -f "$f" ]]; then
        echo "ERREUR : fichier source introuvable : $f" >&2
        exit 1
    fi
done

echo "================================================================"
echo "[CEH Rules] Deploiement Wazuh - $(date -u)"
echo "Depot source : $REPO_DIR"
echo "Sauvegarde   : $BACKUP"
echo "================================================================"

# --- 0. Sauvegarde de ossec.conf ---------------------------------------------
cp -a "$OSSEC_CONF" "$BACKUP"

# --- 1. Regles (fichiers charges automatiquement depuis etc/rules) ----------
echo "[1/6] Installation des regles (1001xx detection, 1002xx IoC, autres) ..."
for f in "$RULES_SRC"/*.xml; do
    install -o root -g wazuh -m 640 "$f" "$OSSEC_DIR/etc/rules/$(basename "$f")"
done

# --- 2. Decodeur et listes CDB ----------------------------------------------
echo "[2/6] Installation du decodeur et des listes CDB ..."
install -d -o root -g wazuh -m 750 "$OSSEC_DIR/etc/decoders"
install -d -o root -g wazuh -m 770 "$OSSEC_DIR/etc/lists"
install -o root -g wazuh -m 640 "$DECODERS_SRC/secucorp_decoders.xml" "$OSSEC_DIR/etc/decoders/secucorp_decoders.xml"
install -o root -g wazuh -m 640 "$LISTS_SRC/secucorp-ioc-ip"   "$OSSEC_DIR/etc/lists/secucorp-ioc-ip"
install -o root -g wazuh -m 640 "$LISTS_SRC/secucorp-ioc-hash" "$OSSEC_DIR/etc/lists/secucorp-ioc-hash"

# --- 3/4. ossec.conf : listes dans <ruleset> + Active Response --------------
echo "[3/6] Mise a jour de ossec.conf (listes + Active Response) ..."
python3 - "$OSSEC_CONF" <<'PY'
import sys, re, xml.etree.ElementTree as ET

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as fh:
    text = fh.read()

# Verification XML prealable
try:
    ET.fromstring(text)
except ET.ParseError as exc:
    sys.exit(f"ossec.conf deja invalide avant modification : {exc}")

changed = False
if "<ruleset>" not in text:
    sys.exit("Bloc <ruleset> absent de ossec.conf : ajoutez-le manuellement, abandon.")

# 3. Listes CDB dans <ruleset>
for name in ("secucorp-ioc-ip", "secucorp-ioc-hash"):
    entry = f"etc/lists/{name}"
    if f"<list>{entry}</list>" not in text:
        text = text.replace("</ruleset>", f"    <list>{entry}</list>\n  </ruleset>", 1)
        changed = True

# 4. Commande + Active Response (bloc absent = ajout avant </ossec_config>)
if "secucorp-yara-scan" not in text:
    block = """
  <command>
    <name>secucorp-yara-scan</name>
    <executable>active-response-yara.sh</executable>
    <timeout_allowed>no</timeout_allowed>
  </command>
  <active-response>
    <disabled>no</disabled>
    <command>secucorp-yara-scan</command>
    <location>local</location>
    <rules_id>100111,100202,100203</rules_id>
  </active-response>
"""
    if "</ossec_config>" not in text:
        sys.exit("Balise </ossec_config> absente de ossec.conf, abandon.")
    text = text.replace("</ossec_config>", block + "\n</ossec_config>", 1)
    changed = True

if changed:
    try:
        ET.fromstring(text)
    except ET.ParseError as exc:
        sys.exit(f"XML invalide apres modification : {exc}")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("ossec.conf mis a jour.")
else:
    print("ossec.conf deja a jour.")
PY

# --- 5. Configuration centrale de l'agent (groupe linux-web) ---------------
echo "[4/6] Installation de agent.conf pour le groupe linux-web ..."
install -d -o root -g wazuh -m 770 "$OSSEC_DIR/etc/shared/linux-web"
install -o root -g wazuh -m 640 "$AGENT_CONF_SRC" "$OSSEC_DIR/etc/shared/linux-web/agent.conf"

# Definition de la commande AR cote AGENTS (ar.conf partage par le Manager)
echo "[4bis/6] Declaration de la commande AR dans etc/shared/ar.conf ..."
if ! grep -q "secucorp-yara-scan" "$OSSEC_DIR/etc/shared/ar.conf" 2>/dev/null; then
    cat >> "$OSSEC_DIR/etc/shared/ar.conf" <<'ARCONF'
<command>
  <name>secucorp-yara-scan</name>
  <executable>active-response-yara.sh</executable>
  <timeout_allowed>no</timeout_allowed>
</command>
ARCONF
    chown root:wazuh "$OSSEC_DIR/etc/shared/ar.conf"
    chmod 640 "$OSSEC_DIR/etc/shared/ar.conf"
    echo "Commande AR ajoutee a ar.conf."
else
    echo "Commande AR deja presente dans ar.conf."
fi

# --- 6. Validation puis redemarrage ------------------------------------------
echo "[5/6] Validation de la configuration (wazuh-analysisd -t) ..."
if ! "$OSSEC_DIR/bin/wazuh-analysisd" -t; then
    restore_conf
    echo "ERREUR : configuration refusee par wazuh-analysisd. Aucun redemarrage effectue." >&2
    exit 1
fi

echo "[6/6] Redemarrage du Manager Wazuh ..."
systemctl restart wazuh-manager
sleep 3
systemctl is-active wazuh-manager

echo "================================================================"
echo "[CEH Rules] Deploiement termine - $(date -u)"
echo "Controle :"
echo "  sudo /var/ossec/bin/wazuh-control status"
echo "  sudo tail -n 50 /var/ossec/logs/ossec.log"
echo "  Lancer un test de regle : sudo /var/ossec/bin/wazuh-logtest"
echo "Log : $LOG"
echo "================================================================"
