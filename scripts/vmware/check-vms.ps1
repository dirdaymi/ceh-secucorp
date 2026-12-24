# ==============================================================================
# scripts/vmware/check-vms.ps1
# Vérification sécurisée de l'état des VMs avant toute opération vmrun
# - Bloque toute opération si une VM cible contient "ARTEX" dans son nom
# - Affiche la RAM hôte libre (Windows)
# - Liste toutes les VMs enregistrées sur VMware Workstation
# NE JAMAIS exécuter de commande vmrun sur une VM nommée ARTEX.
# ==============================================================================

param(
    [string]$VmrunPath = "C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe",
    [string]$ForbiddenPattern = "ARTEX"
)

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  SECU CORP - Verification VMware pre-opérationnelle" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

# --- 1. Vérifier que vmrun existe ---
if (-not (Test-Path $VmrunPath)) {
    Write-Error "vmrun.exe introuvable : $VmrunPath"
    exit 1
}

# --- 2. RAM hôte libre ---
$totalGB = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 2)
$freeGB  = [math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB, 2)
Write-Host "RAM hôte totale : $totalGB Go" -ForegroundColor Gray
Write-Host "RAM hôte libre  : $freeGB Go" -ForegroundColor Gray
if ($freeGB -lt 4) {
    Write-Warning "ATTENTION : moins de 4 Go de RAM libre. Risque de saturation de l'hôte (16 Go max)."
} else {
    Write-Host "OK : RAM suffisante pour démarrer une VM." -ForegroundColor Green
}
Write-Host ""

# --- 3. Lister les VMs ---
Write-Host "VMs enregistrées sur VMware Workstation :" -ForegroundColor Yellow
$vmList = & $VmrunPath list
if ($LASTEXITCODE -ne 0) {
    Write-Error "Echec de la liste des VMs."
    exit 1
}

# Ignorer la première ligne ("Total registered VMs: N")
$vms = $vmList | Select-Object -Skip 1 | Where-Object { $_ -ne "" -and $_ -notmatch "^\s*$" }

$foundArtex = $false
foreach ($vm in $vms) {
    $vmName = [System.IO.Path]::GetFileNameWithoutExtension($vm)
    $isArtex = $vmName -like "*$ForbiddenPattern*"
    if ($isArtex) {
        $foundArtex = $true
        Write-Host "  [BLOQUE] $vmName  <-- NOM INTERDIT (contient '$ForbiddenPattern')" -ForegroundColor Red
    } else {
        Write-Host "  [OK]     $vmName" -ForegroundColor Green
    }
}
Write-Host ""

if ($foundArtex) {
    Write-Error "ARTEX DETECTE : aucune operation ne sera autorisee tant qu'une VM ARTEX est presente dans la liste."
    exit 1
} else {
    Write-Host "Aucune VM ARTEX detecte. Operation autorisee." -ForegroundColor Green
}
Write-Host "============================================================" -ForegroundColor Cyan
