#!/bin/bash
# =============================================================================
# enroll-agent-linux.sh - Installation / enrolement d'un agent Wazuh 4.11.x
# Cibles : Server-ceh-blue (AlmaLinux, groupe linux-web), SIFT (groupe forensic),
#          Metasploitable2 (groupe linux-web)
# Usage : sudo WAZUH_AUTHD_PASSWORD='***' ./enroll-agent-linux.sh [MANAGER_IP] [GROUPE] [REPO_DIR]
#   MANAGER_IP : defaut 10.10.0.10
#   GROUPE     : linux-web | forensic (defaut linux-web)
#   REPO_DIR   : racine du depot (optionnel, pour installer YARA + Active Response
#                sur l'agent ; requis pour le groupe linux-web si Active Response active)
#
# Le mot de passe d'enrolement n'est JAMAIS ecrit dans le depot : il est lu dans
# la variable d'environnement WAZUH_AUTHD_PASSWORD (ou demande par prompt masque).
#
# La configuration de l'agent (FIM, localfiles, Active Response) est poussee par
# le Manager via etc/shared/<groupe>/agent.conf : ce script ne modifie pas les
# blocs <syscheck>/<localfile> de ossec.conf local (evite les XML invalides).
# =============================================================================
set -euo pipefail

MANAGER_IP="${1:-10.10.0.10}"
AGENT_GROUP="${2:-linux-web}"
REPO_DIR="${3:-}"

if [[ $EUID -ne 0 ]]; then
    echo "ERREUR : executer en root (sudo)." >&2
    exit 1
fi

case "$AGENT_GROUP" in
    linux-web|forensic) ;;
    *) echo "ERREUR : groupe invalide '$AGENT_GROUP' (attendu : linux-web ou forensic)." >&2; exit 2 ;;
esac

if [[ -z "${WAZUH_AUTHD_PASSWORD:-}" ]]; then
    read -r -s -p "Mot de passe authd Wazuh (coffre) : " WAZUH_AUTHD_PASSWORD
    echo
fi
if [[ -z "${WAZUH_AUTHD_PASSWORD:-}" ]]; then
    echo "ERREUR : mot de passe authd vide." >&2
    exit 1
fi

LOG="$HOME/wazuh-agent-enroll-$(date -u +%Y%m%dT%H%M%SZ).log"
exec > >(tee -a "$LOG") 2>&1

echo "================================================================"
echo "[Agent Wazuh Linux] Enrolement - $(date -u)"
echo "Cible : $(hostname) | Manager : $MANAGER_IP | Groupe : $AGENT_GROUP"
echo "================================================================"

# --- 1. Horloge UTC + paquet agent ------------------------------------------
echo "[1/5] Fuseau UTC et verification du paquet agent ..."
timedatectl set-timezone UTC
if [[ ! -x /var/ossec/bin/agent-auth ]]; then
    echo "Agent non installe : telechargement du programme d'installation officiel ..."
    TMPDIR="$(mktemp -d)"
    trap 'rm -rf "$TMPDIR"' EXIT
    curl -fsSL "https://packages.wazuh.com/4.x/wazuh-agent.sh" -o "$TMPDIR/wazuh-agent.sh"
    # Le programme d'installation peut tenter un premier enrolement : on l'ignore,
    # l'enrolement controle (groupe, mot de passe) est fait a l'etape 3.
    WAZUH_MANAGER="$MANAGER_IP" WAZUH_AGENT_GROUP="$AGENT_GROUP" \
        bash "$TMPDIR/wazuh-agent.sh" -a "$MANAGER_IP" || true
fi
if [[ ! -x /var/ossec/bin/agent-auth ]]; then
    echo "ERREUR : installation de l'agent impossible (voir log)." >&2
    exit 1
fi

# --- 2. Adresse du Manager dans ossec.conf ----------------------------------
echo "[2/5] Verification de l'adresse du Manager dans ossec.conf ..."
if ! grep -q "<address>${MANAGER_IP}</address>" /var/ossec/etc/ossec.conf; then
    sed -i -E "0,/<address>[^<]+<\/address>/s//<address>${MANAGER_IP}<\/address>/" /var/ossec/etc/ossec.conf
fi
grep -m1 "<address>" /var/ossec/etc/ossec.conf || true

# --- 3. Enrolement ------------------------------------------------------------
echo "[3/5] Enrolement de l'agent (authd port 1515, groupe $AGENT_GROUP) ..."
systemctl stop wazuh-agent 2>/dev/null || true
if [[ -s /var/ossec/etc/client.keys ]]; then
    echo "Un client.keys existe deja : etape agent-auth ignoree."
    echo "Pour re-enroller : supprimer l'agent cote Manager puis vider /var/ossec/etc/client.keys."
else
    # -G = groupe(s) d'agents (le -g minuscule est le groupe systeme du processus)
    /var/ossec/bin/agent-auth -m "$MANAGER_IP" -p 1515 -P "$WAZUH_AUTHD_PASSWORD" -G "$AGENT_GROUP"
fi

# --- 4. Ressources Active Response YARA (optionnel, recommande pour linux-web)
if [[ -n "$REPO_DIR" ]]; then
    echo "[4/5] Installation YARA + Active Response depuis $REPO_DIR ..."
    if ! command -v yara >/dev/null 2>&1; then
        if command -v apt-get >/dev/null 2>&1; then
            DEBIAN_FRONTEND=noninteractive apt-get update -y && DEBIAN_FRONTEND=noninteractive apt-get install -y yara
        elif command -v dnf >/dev/null 2>&1; then
            dnf install -y yara
        else
            echo "AVERTISSEMENT : gestionnaire de paquets inconnu, installer yara manuellement." >&2
        fi
    fi
    install -d -o root -g wazuh -m 750 /var/ossec/etc/yara-rules
    install -o root -g wazuh -m 640 "$REPO_DIR/forensics/rules/secucorp_malware.yar" /var/ossec/etc/yara-rules/secucorp_malware.yar
    install -o root -g root -m 750 "$REPO_DIR/scripts/wazuh/active-response-yara.sh" /var/ossec/active-response/bin/active-response-yara.sh
    command -v python3 >/dev/null 2>&1 || echo "AVERTISSEMENT : python3 requis par active-response-yara.sh." >&2
else
    echo "[4/5] REPO_DIR non fourni : YARA et Active Response non installes sur cet agent."
fi

# --- 5. Demarrage et verification ---------------------------------------------
echo "[5/5] Demarrage de l'agent Wazuh ..."
systemctl enable wazuh-agent >/dev/null 2>&1 || true
systemctl restart wazuh-agent
sleep 5
systemctl is-active wazuh-agent

echo "================================================================"
echo "[Agent Wazuh Linux] Enrolement termine - $(date -u)"
echo "Verifier cote Manager : sudo /var/ossec/bin/agent_control -l"
echo "Log : $LOG"
echo "================================================================"
