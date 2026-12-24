# =============================================================================
# check-vms.ps1 - Vérification VMs, RAM hôte, blocage ARTEX
# Exécuter sur l'hôte Windows (PowerShell), AVANT toute opération VMware.
# =============================================================================
$ErrorActionPreference = "Stop"
$vmrun = "C:\Program Files\VMware\VMware Workstation\vmrun.exe"
$clonesDir = "C:\Users\amlou\Documents\Virtual Machines\SecuCorp-Clones"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "check-vms.ps1 - $(Get-Date -AsUTC -Format 'o')" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

# --- 1. RAM hôte --------------------------------------------------------------
$mem = Get-ComputerInfo -Property CsTotalPhysicalMemory
$totalGB = [math]::Round($mem.CsTotalPhysicalMemory / 1GB, 1)
Write-Host "RAM hôte totale : $totalGB Go"

# --- 2. VMs en cours ----------------------------------------------------------
Write-Host "`nVMs en cours d'exécution :" -ForegroundColor Yellow
& $vmrun list 2>&1

# --- 3. Blocage ARTEX ---------------------------------------------------------
Write-Host "`nVérification ARTEX (interdiction absolue) :" -ForegroundColor Yellow
$artex = Get-ChildItem "C:\Users\amlou\Documents\Virtual Machines" -Filter "*ARTEX*" -ErrorAction SilentlyContinue
if ($artex) {
    Write-Host "ATTENTION : VM ARTEX détectée - $($artex.Name) - NE PAS TOUCHER" -ForegroundColor Red
} else {
    Write-Host "Aucune VM ARTEX dans le répertoire principal." -ForegroundColor Green
}

# --- 4. Clones CEH ------------------------------------------------------------
Write-Host "`nClones CEH (-ceh-blue) :" -ForegroundColor Yellow
if (Test-Path $clonesDir) {
    Get-ChildItem $clonesDir | Where-Object { $_.Name -like "*-ceh-blue" } | Select-Object Name | Format-Table -AutoSize
} else {
    Write-Host "Répertoire SecuCorp-Clones introuvable." -ForegroundColor Red
}

# --- 5. Espace disque Evidence ------------------------------------------------
$ev = "C:\Evidence\SecuCorp"
Write-Host "`nPreuves forensiques ($ev) :" -ForegroundColor Yellow
if (Test-Path $ev) {
    $vol = Get-Volume -FileSystemLabel "PREUVES*" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($vol) { Write-Host "Espace libre : $($vol.FreeSpace / 1GB) Go" -ForegroundColor Green }
    else { Write-Host "Répertoire présent (label de volume à vérifier)." -ForegroundColor Yellow }
} else {
    Write-Host "Répertoire C:\Evidence\SecuCorp introuvable - à créer." -ForegroundColor Red
}

Write-Host "`n============================================================" -ForegroundColor Cyan
Write-Host "Vérification terminée." -ForegroundColor Cyan
