# ==============================================================================
# scripts/vmware/02-phase-a-siem.ps1
# Démarrage / arrêt du SIEM et des agents par vagues.
# Contrainte RAM : max 8-10 Go cumulés simultanés sur hôte 16 Go.
# Anti-ARTEX strict. Travaille sur les CLONES de SecuCorp-Clones/.
# ==============================================================================

param(
    [string]$VmrunPath   = "C:\Program Files\VMware\VMware Workstation\vmrun.exe",
    [string]$CloneBase   = "C:\Users\amlou\Documents\Virtual Machines\SecuCorp-Clones",
    [string]$Action      = "start",   # start | stop | status
    [int]$MaxCumulRamGo  = 10         # RAM max cumulée autorisée
)

$Forbidden = "ARTEX"

# Vagues avec RAM allouée estimée (à calibrer selon les .vmx réels)
$waves = @(
    @{ Name = "Vague 1 - SIEM"; Vmx = "siem-secucorp-clone-secucorp\siem-secucorp-clone-secucorp.vmx"; RamGo = 4; Order = 1 },
    @{ Name = "Vague 2 - Forensic"; Vmx = "sift-secucorp-clone-secucorp\sift-secucorp-clone-secucorp.vmx"; RamGo = 4; Order = 2 }
)

function Test-NoArtex {
    param([string]$Path)
    return $path -notlike "*$Forbidden*"
}

function Get-FreeRamGo {
    $freeMB = (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory
    return [math]::Round($freeMB / 1MB, 2)
}

function Get-RunningVms {
    & $VmrunPath -T ws list 2>$null | Select-Object -Skip 1 | Where-Object { $_ -match "\.vmx$" }
}

Write-Host "=== PHASE A : SIEM (vagues RAM, max ${MaxCumulRamGo} Go cumulés) ===" -ForegroundColor Cyan
Write-Host "RAM libre hôte : $(Get-FreeRamGo) Go" -ForegroundColor Gray
Write-Host ""

if (-not (Test-NoArtex $VmrunPath)) { Write-Error "vmrun chemin interdit (ARTEX)"; exit 1 }

$cumulRam = 0
foreach ($wave in $waves | Sort-Object Order) {
    $vmPath = Join-Path $CloneBase $wave.Vmx
    $vmName = [System.IO.Path]::GetFileNameWithoutExtension($vmPath)

    if (-not (Test-NoArtex $vmPath)) {
        Write-Error "BLOQUÉ : $vmPath contient ARTEX."
        continue
    }

    # Vérifier état courant avant action
    $running = Get-RunningVms
    $isRunning = $running -match [regex]::Escape($vmPath)

    switch ($Action) {
        "start" {
            if ($isRunning) {
                Write-Host "  [DÉJÀ ALLUMÉ] $vmName" -ForegroundColor Gray
                $cumulRam += $wave.RamGo
                continue
            }
            if (($cumulRam + $wave.RamGo) -gt $MaxCumulRamGo) {
                Write-Warning "  [SAUTÉ] $vmName ($wave.RamGo Go) dépasserait $MaxCumulRamGo Go cumulés."
                continue
            }
            Write-Host "  Démarrage $vmName ($wave.RamGo Go) ..." -ForegroundColor Yellow
            & $VmrunPath -T ws start "$vmPath" nogui
            if ($LASTEXITCODE -eq 0) {
                Write-Host "    [OK] Démarré." -ForegroundColor Green
                $cumulRam += $wave.RamGo
            } else {
                Write-Error "    [ÉCHEC] Démarrage de $vmName"
            }
        }
        "stop" {
            if (-not $isRunning) {
                Write-Host "  [DÉJÀ ARRÊTÉ] $vmName" -ForegroundColor Gray
                continue
            }
            Write-Host "  Arrêt propre $vmName ..." -ForegroundColor Yellow
            & $VmrunPath -T ws stop "$vmPath" soft
            if ($LASTEXITCODE -eq 0) { Write-Host "    [OK] Arrêté." -ForegroundColor Green }
            else { Write-Error "    [ÉCHEC] Arrêt de $vmName" }
        }
        "status" {
            if ($isRunning) { Write-Host "  [RUNNING] $vmName ($wave.RamGo Go)" -ForegroundColor Green }
            else { Write-Host "  [STOPPED] $vmName" -ForegroundColor Gray }
        }
    }
}

Write-Host "RAM cumulée estimée : $cumulRam Go / $MaxCumulRamGo Go" -ForegroundColor Gray
Write-Host "=== PHASE A TERMINÉE ===" -ForegroundColor Cyan
