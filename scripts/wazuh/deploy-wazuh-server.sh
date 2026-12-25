#!/bin/bash
# =============================================================================
# deploy-wazuh-server.sh - Installation / configuration du Manager Wazuh 4.x
#                          all-in-one sur le clone SIEM (10.10.0.10)
# Usage : sudo ./deploy-wazuh-server.sh [REPO_DIR]
#
# Remarques :
#  - l'installation initiale (wazuh-install.sh -a) necessite un acces temporaire
#    aux depot Wazuh (fenetre d'installation tracee), ensuite le lab est isole ;
#  - si Wazuh est deja installe (cas actuel : v4.11.2), l'installation est sautee
#    et seules la configuration + le deploiement des regles sont rejoues ;
#  - aucun secret n'est ecrit dans le depot : le mot de passe authd est lu dans
#    la variable d'environnement WAZUH_AUTHD_PASSWORD (coffre KeePassXC).
# =============================================================================
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "ERREUR : executer en root (sudo)." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="${1:-$(cd "$SCRIPT_DIR/../.." && pwd)}"
OSSEC_DIR="/var/ossec"
OSSEC_CONF="$OSSEC_DIR/etc/ossec.conf"
MANAGER_IP="10.10.0.10"
LOG="$HOME/wazuh-deploy-$(date -u +%Y%m%dT%H%M%SZ).log"
exec > >(tee -a "$LOG") 2>&1

echo "================================================================"
echo "[Wazuh] Configuration du Manager - $(date -u)"
echo "Hote : $(hostname) | IP : $(hostname -I | awk '{print $1}')"
echo "================================================================"

# --- 1. Prerequis + horloge UTC ----------------------------------------------
echo "[1/5] Fuseau UTC et prerequis ..."
timedatectl set-timezone UTC
if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -y
    DEBIAN_FRONTEND=noninteractive apt-get install -y curl gnupg ca-certificates lsb-release
fi

# --- 2. Installation si absente ----------------------------------------------
echo "[2/5] Verification de l'installation Wazuh ..."
if [[ ! -x "$OSSEC_DIR/bin/wazuh-control" ]]; then
    echo "Wazuh absent : installation all-in-one (necessite un acces temporaire aux depots) ..."
    TMPDIR="$(mktemp -d)"
    trap 'rm -rf "$TMPDIR"' EXIT
    curl -fsSL "https://packages.wazuh.com/4.x/wazuh-install.sh" -o "$TMPDIR/wazuh-install.sh"
    bash "$TMPDIR/wazuh-install.sh" -a
    echo "NOTE : le mot de passe admin genere s'affiche ci-dessus une seule fois."
    echo "       Le ranger immediatement dans le coffre KeePassXC, ne pas le committer."
else
    echo "Wazuh deja installe :"
    "$OSSEC_DIR/bin/wazuh-control" info 2>/dev/null | sed -n '1,6p' || true
fi

# --- 3. authd (mot de passe d'enrolement des agents) -------------------------
echo "[3/5] Configuration de authd ..."
if [[ -n "${WAZUH_AUTHD_PASSWORD:-}" ]]; then
    install -d -m 770 "$OSSEC_DIR/etc"
    umask 027
    printf '%s\n' "$WAZUH_AUTHD_PASSWORD" > "$OSSEC_DIR/etc/authd.pass"
    chown root:wazuh "$OSSEC_DIR/etc/authd.pass"
    chmod 640 "$OSSEC_DIR/etc/authd.pass"
    sed -i 's|<use_password>no</use_password>|<use_password>yes</use_password>|' "$OSSEC_CONF"
    echo "authd : mot de passe installe (chmod 640 root:wazuh), use_password=yes."
else
    echo "AVERTISSEMENT : WAZUH_AUTHD_PASSWORD non defini -> authd.pass non modifie."
fi

# --- 4. Journalisation complete + groupe(s) d'agents -------------------------
echo "[4/5] Journalisation JSON complete et groupes d'agents ..."
if ! grep -q '<logall_json>yes</logall_json>' "$OSSEC_CONF"; then
    sed -i '/<global>/a\    <logall_json>yes</logall_json>' "$OSSEC_CONF"
fi
for g in linux-web forensic; do
    "$OSSEC_DIR/bin/agent_groups" -a -g "$g" -q || true
done
"$OSSEC_DIR/bin/agent_groups" -l || true

# --- 5. Regles, decodeurs, listes, Active Response, agent.conf ---------------
echo "[5/5] Deploiement des regles CEH, listes, Active Response et agent.conf ..."
bash "$REPO_DIR/scripts/wazuh/setup-ceh-rules.sh" "$REPO_DIR"

echo "================================================================"
echo "[Wazuh] Configuration terminee - $(date -u)"
echo "Dashboard : https://${MANAGER_IP} (compte admin, mot de passe dans le coffre)"
echo "Log : $LOG"
echo "================================================================"
