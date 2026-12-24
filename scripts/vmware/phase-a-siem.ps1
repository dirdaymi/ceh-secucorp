# ==============================================================================
# scripts/vmware/phase-a-siem.ps1
# Demarrage / arret du SIEM Wazuh et des agents par vagues (contrainte 16 Go RAM)
#
# Vagues (ne jamais depasser ~15 Go alloues au total sur l'hote 16 Go) :
#   Vague 1 : siem-secucorp        (4 Go)  -> SIEM Wazuh
#   Vague 2 : srv-web-secucorp     (2 Go)  -> Serveur web + DVWA
#   Vague 3 : srv-ad-secucorp      (4 Go)  -> Active Directory
#   Vague 4 : pc-user-secucorp     (3 Go)  -> Poste Windows cible forensique
#
# Total max vague 1-4 : 13 Go (marge ~3 Go pour l'hote)
# attacker-secucorp (2 Go) et forensic-secucorp (4 Go) ne sont PAS demarres ici.
# ==============================================================================

param(
    [string]$VmrunPath = "C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe",
    [string]$Action    = "start",   # start | stop | status
    [string]$VmBaseDir = "C:\VMs\SecuCorp"   # adapter a votre environnement
)

$ForbiddenPattern = "ARTEX"

# --- VERIFICATION ANTI-ARTEX (obligatoire avant toute commande vmrun) ---
function Test-NoArtex {
    param([string]$VmPath)
    $vmName = [System.IO.Path]::GetFileNameWithoutExtension($VmPath)
    if ($vmName -like "*$ForbiddenPattern*") {
        Write-Error "BLOQUE : VM '$vmName' contient le pattern interdit '$ForbiddenPattern'."
        return $false
    }
    return $true
}

# --- Verification RAM hôte minimale avant demarrage ---
function Test-FreeRam {
    param([int]$MinGo = 2)
    $freeMB = (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory
    $freeGB = [math]::Round($freeMB / 1MB, 2)
    if ($freeGB -lt $MinGo) {
        Write-Warning "RAM libre insuffisante ($freeGB Go < $MinGo Go). Abandon."
        return $false
    }
    Write-Host "RAM libre : $freeGB Go (seuil $MinGo Go) - OK" -ForegroundColor Green
    return $true
}

# --- Definition des vagues ---
$waves = @(
    @{ Name = "Vague 1 - SIEM"; VM = "siem-secucorp.vmx";      RAM_Go = 4; Order = 1 },
    @{ Name = "Vague 2 - Web";  VM = "srv-web-secucorp.vmx";   RAM_Go = 2; Order = 2 },
    @{ Name = "Vague 3 - AD";   VM = "srv-ad-secucorp.vmx";    RAM_Go = 4; Order = 3 },
    @{ Name = "Vague 4 - PC";   VM = "pc-user-secucorp.vmx";   RAM_Go = 3; Order = 4 }
)

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  SECU CORP - Phase A : Gestion SIEM (vagues RAM < 16 Go)" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

if (-not (Test-Path $VmrunPath)) {
    Write-Error "vmrun.exe introuvable : $VmrunPath"
    exit 1
}

foreach ($wave in $waves | Sort-Object Order) {
    $vmPath = Join-Path $VmBaseDir $wave.VM
    $vmName = [System.IO.Path]::GetFileNameWithoutExtension($vmPath)

    # Anti-ARTEX
    if (-not (Test-NoArtex $vmPath)) { continue }

    Write-Host "--- $($wave.Name) : $vmName ($($wave.RAM_Go) Go) ---" -ForegroundColor Yellow

    switch ($Action) {
        "start" {
            if (-not (Test-FreeRam -MinGo $wave.RAM_Go)) { continue }
            Write-Host "Demarrage de $vmName ..." -ForegroundColor Gray
            & $VmrunPath -T ws start "$vmPath" nogui
            if ($LASTEXITCODE -eq 0) { Write-Host "  Demarre." -ForegroundColor Green } else { Write-Warning "  Echec demarrage." }
        }
        "stop" {
            Write-Host "Arret propre de $vmName ..." -ForegroundColor Gray
            & $VmrunPath -T ws stop "$vmPath" soft
            if ($LASTEXITCODE -eq 0) { Write-Host "  Arrete." -ForegroundColor Green } else { Write-Warning "  Echec arret." }
        }
        "status" {
            & $VmrunPath -T ws list | Select-String $vmName > $null
            if ($LASTEXITCODE -eq 0) { Write-Host "  En cours d'execution." -ForegroundColor Green } else { Write-Host "  Arrete." -ForegroundColor Gray }
        }
        default { Write-Error "Action inconnue : $Action"; exit 1 }
    }
    Write-Host ""
}

Write-Host "Phase A terminee." -ForegroundColor Cyan
