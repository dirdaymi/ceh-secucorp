# ==============================================================================
# scripts/vmware/01-clone-source-vms.ps1
# Clonage lie des 5 VMs sources vers SecuCorp-Clones/ (noms -ceh-blue)
#
# REGLES :
#  - la VM source doit etre ARRETEE avant clonage (verifie via vmrun list) ;
#  - aucune VM dont le chemin contient ARTEX (verifie sur source et destination) ;
#  - un clone deja present est ignore (idempotent) ;
#  - clone lie uniquement (pas de copie pleine des VMDK).
# ==============================================================================

param(
    [string]$VmrunPath = "C:\Program Files\VMware\VMware Workstation\vmrun.exe",
    [string]$VmBase    = "C:\Users\amlou\Documents\Virtual Machines",
    [string]$CloneBase = "C:\Users\amlou\Documents\Virtual Machines\SecuCorp-Clones"
)

$ErrorActionPreference = "Stop"
$Forbidden = "ARTEX"

# Correspondance source -> nom du clone (verifiee sur le depot local)
$Clones = @(
    @{ Src = "siem-secucorp\siem-secucorp.vmx";                 Name = "siem-secucorp-ceh-blue" },
    @{ Src = "sift-secucorp\sift-secucorp.vmx";                 Name = "sift-secucorp-ceh-blue" },
    @{ Src = "Server\Server.vmx";                               Name = "Server-ceh-blue" },
    @{ Src = "Kali\Kali.vmx";                                   Name = "kali-ceh-blue" },
    @{ Src = "Metasploitable2-Linux\Metasploitable.vmx";        Name = "Metasploitable2-Linux-ceh-blue" }
)

function Test-NoArtex {
    param([string]$Path)
    return ($Path -notlike "*$Forbidden*")
}

function Get-RunningVmx {
    $out = & $VmrunPath -T ws list 2>$null
    if ($LASTEXITCODE -ne 0) { throw "vmrun list a echoue (code $LASTEXITCODE)." }
    return @($out | Select-Object -Skip 1 | Where-Object { $_ -match "\.vmx$" } | ForEach-Object { $_.Trim() })
}

if (-not (Test-Path $VmrunPath)) { throw "vmrun introuvable : $VmrunPath" }
New-Item -ItemType Directory -Force -Path $CloneBase | Out-Null

Write-Host "=== CLONAGE LIE DES VMs SOURCES -> SecuCorp-Clones ===" -ForegroundColor Cyan
$running = Get-RunningVmx
if ($running.Count -gt 0) {
    Write-Host "VMs en cours d'execution (ne seront pas clonees) :" -ForegroundColor Yellow
    $running | ForEach-Object { Write-Host "  [RUNNING] $_" -ForegroundColor Yellow }
} else {
    Write-Host "Aucune VM en cours d'execution." -ForegroundColor Gray
}
Write-Host ""

foreach ($c in $Clones) {
    $src = Join-Path $VmBase $c.Src
    $dstDir = Join-Path $CloneBase $c.Name
    $dstVmx = Join-Path $dstDir "$($c.Name).vmx"

    if (-not (Test-NoArtex $src) -or -not (Test-NoArtex $dstVmx)) {
        Write-Error "BLOQUE : chemin interdit (ARTEX) pour $src ou $dstVmx"
        continue
    }
    if (-not (Test-Path $src)) {
        Write-Warning "SOURCE ABSENTE : $src - clone ignore."
        continue
    }
    if (Test-Path $dstVmx) {
        Write-Host "  [DEJA PRESENT] $dstVmx" -ForegroundColor Gray
        continue
    }
    $srcFull = (Resolve-Path $src).Path
    if ($running -contains $srcFull) {
        Write-Warning "  [IGNORE] $($c.Src) est en cours d'execution : arreter la VM source puis relancer."
        continue
    }

    Write-Host "  Clonage lie : $($c.Src) -> $dstVmx ..." -ForegroundColor Yellow
    New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
    & $VmrunPath -T ws clone "$srcFull" "$dstVmx" linked "-cloneName=$($c.Name)"
    if ($LASTEXITCODE -eq 0) {
        Write-Host "    [OK] Clone cree." -ForegroundColor Green
    } else {
        Write-Error "    [ECHEC] vmrun clone code $LASTEXITCODE pour $($c.Name)"
    }
}

Write-Host ""
Write-Host "=== CLONAGE TERMINE ===" -ForegroundColor Cyan
