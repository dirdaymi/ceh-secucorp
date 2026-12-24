#!/bin/bash
# =============================================================================
# active-response-yara.sh - Active Response Wazuh : scan YARA sur création/modif
# Cible : agent Wazuh Linux (dossiers /var/www/html/uploads, /tmp, /root/Downloads)
# Contexte : CEH Blue Team / Wazuh - SecuCorp INC-2026-001
# Déclenché par Wazuh sur une alerte syscheck (FIM) niveau >= 7.
# Le fichier suspect est copié (non déplacé) vers un dossier de quarantaine isolé
# pour préserver les artefacts forensiques, puis un scan YARA est lancé.
# =============================================================================
set -euo pipefail

# Wazuh passe en argument : $1 = alert level, $2 = rule id, $3 = agent name, $4 = file path (syscheck)
ALERT_LEVEL="${1:-0}"
RULE_ID="${2:-0}"
AGENT_NAME="${3:-unknown}"
FILE_PATH="${4:-}"

QUARANTINE_DIR="/var/ossec/quarantine"
YARA_RULES="/var/ossec/etc/yara-rules/secucorp_malware.yar"
LOG_FILE="/var/ossec/logs/active-responses.log"
TIMESTAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ)

mkdir -p "$QUARANTINE_DIR"
mkdir -p "$(dirname "$LOG_FILE")"

log() {
    echo "[$TIMESTAMP] [yara-ar] $*" | tee -a "$LOG_FILE"
}

log "Déclenchement Active Response YARA - agent=$AGENT_NAME rule=$RULE_ID level=$ALERT_LEVEL file=$FILE_PATH"

# Ne traiter que les événements FIM (syscheck) sur les dossiers cibles
if [[ -z "$FILE_PATH" ]]; then
    log "Aucun fichier spécifié, sortie."
    exit 0
fi

case "$FILE_PATH" in
    /var/www/html/uploads/*|/tmp/*|/root/Downloads/*)
        log "Dossier cible détecté : $FILE_PATH"
        ;;
    *)
        log "Hors périmètre YARA : $FILE_PATH (ignoré)"
        exit 0
        ;;
esac

# Si le fichier n'existe plus, on ne peut pas le scanner
if [[ ! -f "$FILE_PATH" ]]; then
    log "Fichier introuvable (déjà supprimé ou verrouillé) : $FILE_PATH"
    exit 0
fi

# Empreinte SHA-256 avant quarantaine (traçabilité)
SHA256=$(sha256sum "$FILE_PATH" | awk '{print $1}')
log "Empreinte SHA-256 du fichier : $SHA256"

# Copie en quarantaine (préservation de l'artefact - pas de destruction)
BASENAME=$(basename "$FILE_PATH")
QUARANTINE_FILE="$QUARANTINE_DIR/${BASENAME}.${SHA256:0:16}.quarantined"
if cp -a "$FILE_PATH" "$QUARANTINE_FILE" 2>/dev/null; then
    log "Fichier mis en quarantaine : $QUARANTINE_FILE"
else
    log "ÉCHEC de la mise en quarantaine : $FILE_PATH"
    exit 1
fi

# Scan YARA sur le fichier mis en quarantaine
if [[ -f "$YARA_RULES" ]] && command -v yara &>/dev/null; then
    log "Lancement du scan YARA (règles : $YARA_RULES) ..."
    YARA_OUT=$(yara -r "$YARA_RULES" "$QUARANTINE_FILE" 2>&1 || true)
    if [[ -n "$YARA_OUT" ]]; then
        log "YARA DÉTECTION : $YARA_OUT"
        # Alerte critique dans le journal Wazuh
        echo "[$TIMESTAMP] YARA_MATCH file=$QUARANTINE_FILE sha256=$SHA256 rules=$YARA_OUT" | sudo tee -a /var/ossec/logs/alerts/yaradetections.log
    else
        log "YARA : aucune correspondance."
    fi
else
    log "YARA non installé ou règles absentes - scan ignoré."
fi

log "Active Response YARA terminée."
