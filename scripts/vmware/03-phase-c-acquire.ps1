# ==============================================================================
# scripts/vmware/03-phase-c-acquire.ps1
# Acquisition forensique sur CLONES uniquement.
# - Snapshot J0-reference (état propre avant attaque)
# - Copie disque (.vmdk) et mémoire (.vmem) vers /evidence/original/
# - Calcul SHA-256 à l'acquisition
# - Copie de travail (_WORK) vers /evidence/work/
# - Anti-ARTEX strict, RAM contrôlée
# ==============================================================================

param(
    [string]$VmrunPath   = "C:\Program Files\VMware\VMware Workstation\vmrun.exe",
    [string]$CloneBase   = "C:\Users\amlou\Documents\Virtual Machines\SecuCorp-Clones",
    [string]$TargetVm    = "siem-secucorp-clone-secucorp\siem-secucorp-clone-secucorp.vmx",
    [string]$EvidenceDir = "C:\Evidence\SecuCorp",
    [string]$Snapshot    = "J0-reference"
)

$Forbidden = "ARTEX"

function Test-NoArtex {
    param([string]$Path) { return $path -notlike "*$Forbidden*" }
}

function Get-Sha256 {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return $null }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $hash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace("-", "").ToLower()
    $sha.Dispose()
    return $hash
}

Write-Host "=== PHASE C : ACQUISITION FORENSIQUE ===" -ForegroundColor Cyan
Write-Host "Cible : $TargetVm" -ForegroundColor Gray
Write-Host "Preuves : $EvidenceDir" -ForegroundColor Gray
Write-Host ""

$vmPath = Join-Path $CloneBase $TargetVm
if (-not (Test-NoArtex $vmPath)) { Write-Error "BLOQUÉ : ARTEX détecté"; exit 1 }
if (-not (Test-Path $vmPath)) { Write-Error "VM introuvable : $vmPath"; exit 1 }

$vmName = [System.IO.Path]::GetFileNameWithoutExtension($vmPath)
$acqDate = Get-Date -Format "yyyyMMdd"
$originalDir = Join-Path $EvidenceDir "$vmName\original"
$workDir     = Join-Path $EvidenceDir "$vmName\work"
$reportsDir  = Join-Path $EvidenceDir "$vmName\reports"
New-Item -ItemType Directory -Force -Path $originalDir, $workDir, $reportsDir | Out-Null

# 1. État courant
Write-Host "État courant de la VM cible :" -ForegroundColor Gray
& $VmrunPath -T ws list 2>$null | Select-String $vmName > $null
if ($LASTEXITCODE -eq 0) {
    Write-Host "  [RUNNING] $vmName — arrêt requis pour acquisition à froid." -ForegroundColor Yellow
    Write-Host "  Arrêt en cours ..." -ForegroundColor Gray
    & $VmrunPath -T ws stop "$vmPath" soft
    if ($LASTEXITCODE -eq 0) { Write-Host "  [OK] Arrêté." -ForegroundColor Green }
    else { Write-Error "  [ÉCHEC] Arrêt de $vmName"; exit 1 }
} else {
    Write-Host "  [STOPPED] $vmName — acquisition à froid possible." -ForegroundColor Green
}

# 2. Snapshot J0-reference (si VM redémarrée pour snapshot, sinon ignorer)
# Le snapshot se fait sur une VM arrêtée ou running selon VMware. Ici on tente sur l'état actuel.
Write-Host "Création snapshot '$Snapshot' ..." -ForegroundColor Yellow
& $VmrunPath -T ws snapshot "$vmPath" "$Snapshot"
if ($LASTEXITCODE -eq 0) { Write-Host "  [OK] Snapshot créé." -ForegroundColor Green }
else { Write-Warning "  [ATTENTION] Snapshot peut-être déjà existant ou échec." }

# 3. Copie des fichiers disque et mémoire
$vmxDir = Split-Path -Parent $vmPath
$vmdkFiles = Get-ChildItem -Path $vmxDir -Filter "*.vmdk" -File | Where-Object { $_.Name -notlike "-s*" -and $_.Name -notlike "*-flat*" }
$memFiles  = Get-ChildItem -Path $vmxDir -Filter "*.vmem" -File

$hashReport = Join-Path $reportsDir "hashes-acquisition-$acqDate.txt"
"Fichier`tSHA-256`tDate(UTC)" | Out-File $hashReport -Encoding utf8

foreach ($vmdk in $vmdkFiles) {
    $dest = Join-Path $originalDir $vmdk.Name
    Copy-Item -Path $vmdk.FullName -Destination $dest -Force
    $hash = Get-Sha256 $dest
    "$($vmdk.Name)`t$hash`t$(Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")" | Out-File $hashReport -Encoding utf8 -Append
    Write-Host "  Disque copié : $($vmdk.Name) — SHA256=$hash" -ForegroundColor Green
}
foreach ($mem in $memFiles) {
    $dest = Join-Path $originalDir $mem.Name
    Copy-Item -Path $mem.FullName -Destination $dest -Force
    $hash = Get-Sha256 $dest
    "$($mem.Name)`t$hash`t$(Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")" | Out-File $hashReport -Encoding utf8 -Append
    Write-Host "  Mémoire copiée : $($mem.Name) — SHA256=$hash" -ForegroundColor Green
}

# 4. Copies de travail _WORK
Write-Host "Création des copies de travail (_WORK) ..." -ForegroundColor Yellow
$workReport = Join-Path $reportsDir "hashes-work-copies-$acqDate.txt"
"Copie`tSHA-256`tDate(UTC)" | Out-File $workReport -Encoding utf8

foreach ($src in (Get-ChildItem -Path $originalDir -File)) {
    $workName = $src.BaseName + "_WORK" + $src.Extension
    $dest = Join-Path $workDir $workName
    Copy-Item -Path $src.FullName -Destination $dest -Force
    $hash = Get-Sha256 $dest
    "$workName`t$hash`t$(Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")" | Out-File $workReport -Encoding utf8 -Append
    Write-Host "  $workName — SHA256=$hash" -ForegroundColor Green
}

# 5. Rapport d'acquisition
$report = Join-Path $reportsDir "rapport-acquisition-$acqDate.txt"
@"
=== RAPPORT D'ACQUISITION FORENSIQUE ===
VM source (clone) : $vmName
Date acquisition  : $(Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ") (UTC)
Snapshot          : $Snapshot
Disques copiés    : $($vmdkFiles.Count)
Mémoire copiée    : $($memFiles.Count)
Original          : $originalDir
Travail (_WORK)   : $workDir
Rapports          : $reportsDir
RÈGLE D'OR        : Toute analyse sur les copies _WORK uniquement.
                    SHA-256 avant/après doit être identique.
"@ | Out-File $report -Encoding utf8

Write-Host ""
Write-Host "=== ACQUISITION TERMINÉE ===" -ForegroundColor Cyan
Write-Host "Voir $hashReport pour les empreintes SHA-256." -ForegroundColor Gray
