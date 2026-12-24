# =============================================================================
# enroll-agent-windows.ps1 - Installation + enrôlement agent Wazuh (Windows)
# Cible : clone Server-ceh-blue (10.10.10.50) - Windows
# Contexte : CEH Blue Team / Wazuh - SecuCorp INC-2026-001
# Exécuter sur le clone Windows, en tant qu'Administrateur.
# Arguments : -ManagerIP <str> (ex. 10.10.10.10) -AgentGroup <str> (windows-srv)
# =============================================================================
param(
    [Parameter(Mandatory=$true)][string]$ManagerIP,
    [Parameter(Mandatory=$true)][string]$AgentGroup = "windows-srv"
)

$ErrorActionPreference = "Stop"
$LogFile = "$env:TEMP\wazuh-agent-enroll-$(Get-Date -AsUTC -Format 'yyyyMMddTHHmmssZ').log"
Start-Transcript -Path $LogFile

Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "[Agent Wazuh Windows] Enrôlement - $(Get-Date -AsUTC -Format 'o')" -ForegroundColor Cyan
Write-Host "Cible : $env:COMPUTERNAME | Manager : $ManagerIP | Groupe : $AgentGroup" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan

# --- 1. Fuseau horaire UTC ----------------------------------------------------
Write-Host "[1/6] Configuration fuseau UTC ..."
tzutil /s "UTC" | Out-Null
Get-Date -AsUTC

# --- 2. Installation de l'agent Wazuh ----------------------------------------
Write-Host "[2/6] Installation de l'agent Wazuh (version cohérente avec le Manager) ..."
# Le MSI agent Wazuh doit être présent localement (pas d'Internet en phase production).
# Exemple : msiexec.exe /i wazuh-agent-4.x.x.msi /qn WAZUH_MANAGER="$ManagerIP"
$AgentMSI = Join-Path $env:TEMP "wazuh-agent.msi"
if (Test-Path $AgentMSI) {
    Write-Host "MSI agent trouvé : $AgentMSI"
    Start-Process msiexec.exe -ArgumentList "/i `"$AgentMSI`" /qn WAZUH_MANAGER=`"$ManagerIP`"" -Wait
} else {
    Write-Warning "MSI agent introuvable : $AgentMSI. À copier manuellement depuis le Manager."
}

# --- 3. Enrôlement auprès du Manager (authd 1515) ----------------------------
Write-Host "[3/6] Enrôlement de l'agent (authd port 1515) ..."
$AgentAuth = "C:\Program Files (x86)\ossec-agent\agent-auth.exe"
if (Test-Path $AgentAuth) {
    & $AgentAuth -m $ManagerIP -p 1515 -P '<VAULT:wazuh-authd>' -g $AgentGroup
} else {
    Write-Warning "agent-auth.exe introuvable : $AgentAuth. Vérifier le chemin d'installation."
}

# --- 4. Activation Sysmon + collecte logs Windows ----------------------------
Write-Host "[4/6] Activation Sysmon et collecte des journaux Windows ..."
# Sysmon doit être installé séparément (sysinternals). Configuration modulaire.
$SysmonCfg = Join-Path $env:TEMP "sysmonconfig-export.xml"
if (Test-Path $SysmonCfg) {
    Write-Host "Application de la configuration Sysmon ..."
    # sysmon.exe -c sysmonconfig-export.xml (à exécuter en admin)
} else {
    Write-Warning "Configuration Sysmon introuvable : $SysmonCfg"
}

# Collecte des Event Logs via agent.conf (groupe windows-srv sur le Manager)
# Event Channel : Security, System, PowerShell/Operational, Sysmon
Write-Host "Event Logs à collecter : Security, System, Windows PowerShell, Sysmon"

# --- 5. Redémarrage du service agent -----------------------------------------
Write-Host "[5/6] Redémarrage du service Wazuh agent ..."
try {
    Restart-Service -Name "wazuh" -ErrorAction Stop
    Write-Host "Service wazuh redémarré." -ForegroundColor Green
} catch {
    Write-Warning "Impossible de redémarrer le service wazuh : $($_.Exception.Message)"
}

# --- 6. Vérification ---------------------------------------------------------
Write-Host "[6/6] Vérification ..."
Get-Service -Name "wazuh" -ErrorAction SilentlyContinue | Select-Object Name, Status
Write-Host "Vérifier côté Manager : sudo /var/ossec/bin/manage_agents -l" -ForegroundColor Yellow

Stop-Transcript
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "[Agent Wazuh Windows] Enrôlement terminé - $(Get-Date -AsUTC -Format 'o')" -ForegroundColor Cyan
Write-Host "Log : $LogFile" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan
