#!/bin/bash
# =============================================================================
# active-response-yara.sh - Active Response Wazuh 4.11.x : scan YARA apres FIM
# Cible : AGENT Wazuh Linux (installe dans /var/ossec/active-response/bin/)
#
# Entree : Wazuh 4.x transmet un JSON sur l'entree standard (stdin) :
#   {"command":"add","parameters":{"alert":{
#       "rule":{"id":"100111",...},"agent":{"name":"server",...},
#       "syscheck":{"path":"/var/www/html/x.php","sha256_after":"..."}}}}
# (les anciens arguments positionnels $1..$4 ne sont PLUS utilises par Wazuh 4.x)
#
# Traitement : controle du chemin -> SHA-256 -> copie en quarantaine (sans
# supprimer l'original) -> scan YARA -> journalisation syslog (tag yara-ar)
# decodee par le decodeur secucorp-yara-ar et la regle 100140 du Manager.
# =============================================================================
set -euo pipefail

INPUT="$(cat)"

if [[ -z "$INPUT" ]]; then
    echo "[yara-ar] Entree vide : rien a faire." >&2
    exit 0
fi

# Extraction des champs du JSON Wazuh (python3 requis sur l'agent)
if ! command -v python3 >/dev/null 2>&1; then
    echo "[yara-ar] python3 introuvable : impossible de lire le JSON Wazuh." >&2
    exit 1
fi

eval "$(printf '%s' "$INPUT" | python3 -c '
import json, shlex, sys
try:
    data = json.load(sys.stdin)
except Exception as exc:
    sys.stderr.write("[yara-ar] JSON invalide: %s\n" % exc)
    sys.exit(1)
alert = data.get("parameters", {}).get("alert", {}) or {}
syscheck = alert.get("syscheck") or {}
rule = alert.get("rule") or {}
agent = alert.get("agent") or {}
path = syscheck.get("path") or syscheck.get("file") or ""
print("FILE_PATH=" + shlex.quote(str(path)))
print("RULE_ID=" + shlex.quote(str(rule.get("id", "0"))))
print("AGENT_NAME=" + shlex.quote(str(agent.get("name", "unknown"))))
')"

QUARANTINE_DIR="/var/ossec/quarantine"
YARA_RULES="/var/ossec/etc/yara-rules/secucorp_malware.yar"
LOG_FILE="/var/ossec/logs/active-responses.log"
TIMESTAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

log() {
    echo "[$TIMESTAMP] [yara-ar] $*" | tee -a "$LOG_FILE" >&2
}

log "Declenchement - agent=$AGENT_NAME rule=$RULE_ID fichier=$FILE_PATH"

if [[ -z "$FILE_PATH" ]]; then
    log "Aucun chemin de fichier dans l'alerte, sortie."
    exit 0
fi

case "$FILE_PATH" in
    /var/ossec/quarantine/*)
        log "Fichier deja en quarantaine, sortie."
        exit 0
        ;;
    /var/www/html/*|/usr/share/nginx/html/*|/tmp/*|/root/Downloads/*)
        ;;
    *)
        log "Chemin hors perimetre YARA, ignore : $FILE_PATH"
        exit 0
        ;;
esac

if [[ ! -f "$FILE_PATH" || -L "$FILE_PATH" ]]; then
    log "Fichier absent ou lien symbolique, ignore : $FILE_PATH"
    exit 0
fi

# Empreinte SHA-256 avant quarantaine (tracabilite)
SHA256="$(sha256sum -- "$FILE_PATH" | awk '{print $1}')"
log "SHA-256 de l'original : $SHA256"

# Copie en quarantaine (preservation de l'artefact, l'original n'est pas supprime)
install -d -m 700 "$QUARANTINE_DIR"
BASENAME="$(basename -- "$FILE_PATH" | tr -c 'A-Za-z0-9._-' '_')"
QUARANTINE_FILE="$QUARANTINE_DIR/${BASENAME}.${SHA256:0:16}.quarantined"
if cp -a -- "$FILE_PATH" "$QUARANTINE_FILE"; then
    chmod 600 "$QUARANTINE_FILE"
    log "Copie en quarantaine : $QUARANTINE_FILE"
else
    log "ECHEC de la copie en quarantaine : $FILE_PATH"
    exit 1
fi

# Scan YARA sur la copie en quarantaine
if [[ -f "$YARA_RULES" ]] && command -v yara >/dev/null 2>&1; then
    log "Scan YARA (regles : $YARA_RULES) ..."
    YARA_OUT="$(yara -r "$YARA_RULES" "$QUARANTINE_FILE" 2>&1 || true)"
    if [[ -n "$YARA_OUT" ]]; then
        RULES_HIT="$(printf '%s' "$YARA_OUT" | awk '{print $1}' | paste -sd, -)"
        log "YARA DETECTION : $RULES_HIT"
        # Ligne syslog commencee par "YARA_MATCH " : decodeur secucorp-yara-ar -> regle 100140
        logger -t yara-ar -- "YARA_MATCH file=${QUARANTINE_FILE} sha256=${SHA256} rules=${RULES_HIT} original=${FILE_PATH} rule_id=${RULE_ID}"
    else
        log "YARA : aucune correspondance."
    fi
else
    log "YARA non installe ou regles absentes : scan ignore."
fi

log "Active Response YARA terminee."
