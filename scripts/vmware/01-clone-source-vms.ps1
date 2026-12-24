# ==============================================================================
# scripts/vmware/01-clone-source-vms.ps1
# CLONAGE des VMs sources autorisées vers SecuCorp-Clones/
# RÈGLE OBLIGATOIRE : la VM source doit être ARRÊTÉE avant clonage.
# Jamais de clone sur une VM en cours d'exécution. Jamais ARTEX.
# ==============================================================================

param(
    [string]$VmrunPath = "C:\Program Files\VMware\VMware Workstation\vmrun.exe",
    [string]$CloneBase = "C:\Users\amlou\Documents\Virtual Machines\SecuCorp-Clones"
)

$Forbidden = "ARTEX"
$AllowList = @(
    "C:\Users\amlou\Documents\Virtual Machines\siem-secucorp\siem-secucorp.vmx",
    "C:\Users\amlou\Documents\Virtual Machines\sift-secucorp\sift-secucorp.vmx",
    "C:\Users\amlou\Documents\Virtual Machines\Kali\Kali.vmx",
    "C:\Users\amlou\Documents\Virtual Machines\Server\Server.vmx",
    "C:\Users\amlou\Documents\Virtual Machines\Metasploitable2-Linux\Metasploitable.vmx"
)

function Test-Allowlist {
    param([string]$Path)
    if ($Path -like "*$Forbidden*") { return $false }
    return $AllowList -contains $Path
}

function Get-RunningVms {
    & $VmrunPath -T ws list 2>$null | Select-Object -Skip 1 | Where-Object { $_ -match "\.vmx$" }
}

New-Item -ItemType Directory -Force -Path $CloneBase | Out-Null

Write-Host "=== CLONAGE VMs SOURCES → SecuCorp-Clones ===" -ForegroundColor Cyan
Write-Host "État courant des VMs :" -ForegroundColor Gray
$running = Get-RunningVms
if ($running) { $running | ForEach-Object { Write-Host "  [RUNNING] $_" -ForegroundColor Yellow } }
else { Write-Host "  (aucune VM en cours)" -ForegroundColor Gray }
Write-Host ""

$clones = @(
    @{ Src = "C:\Users\amlou\Documents\Virtual Machines\siem-secucorp\siem-secucorp.vmx"; Name = "siem-secucorp-clone-secucorp" },
    @{ Src = "C:\Users\amlou\Documents\Virtual Machines\sift-secucorp\sift-secucorp.vmx";   Name = "sift-secucorp-clone-secucorp" }
)

foreach ($c in $clones) {
    $src = $c.Src
    $vmName = [System.IO.Path]::GetFileNameWithoutExtension($src)

    # Vérifications anti-ARTEX + allowlist
    if (-not (Test-Allowlist $src)) {
        Write-Error "BLOQUÉ : $src n'est pas dans l'allowlist ou contient ARTEX."
        continue
    }

    # Vérifier que la source n'est pas en cours d'exécution
    if ($running -match [regex]::Escape($src)) {
        Write-Warning "IGNORE : $vmName est en cours d'exécution. Arrêtez-la avant de cloner."
        continue
    }

    $dstDir = Join-Path $CloneBase $c.Name
    $dstVmx = Join-Path $dstDir "$($c.Name).vmx"

    if (Test-Path $dstVmx) {
        Write-Host "  [DÉJÀ PRÉSENT] $dstVmx" -ForegroundColor Gray
        continue
    }

    Write-Host "Clonage de $vmName vers $dstDir ..." -ForegroundColor Yellow
    New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
    & $VmrunPath -T ws clone "$src" "$dstVmx" linked -cloneName="$($c.Name)"
    if ($LASTEXITCODE -eq 0) {
        Write-Host "  [OK] Clone créé : $dstVmx" -ForegroundColor Green
    } else {
        Write-Error "  [ÉCHEC] Clonage de $vmName"
    }
    Write-Host ""
}

Write-Host "=== CLONAGE TERMINÉ ===" -ForegroundColor Cyan
