# ==============================================================================
# scripts/vmware/phase-c-acquire.ps1
# Acquisition forensique Phase C : arret, snapshot J0-reference, copie disque/memoire,
# calcul SHA-256 avant/apres analyse.
#
# PRINCIPES FORENSIQUES :
#  - Travail UNIQUEMENT sur copies (jamais sur l'original avant hash)
#  - Snapshot J0-reference pris avant l'attaque pour comparaison
#  - SHA-256 calcule a l'acquisition et apres analyse (identite obligatoire)
#  - Interdiction absolue sur toute VM ARTEX
# ==============================================================================

param(
    [string]$VmrunPath     = "C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe",
    [string]$VmBaseDir     = "C:\VMs\SecuCorp",
    [string]$EvidenceDir   = "C:\Evidence\SecuCorp",
    [string]$TargetVm      = "pc-user-secucorp.vmx",   # VM a acquérir
    [string]$SnapshotName  = "J0-reference",
    [switch]$NoVerifyHash  = $false                    # si saute la verification post-analyse
)

$ForbiddenPattern = "ARTEX"

# --- Anti-ARTEX ---
function Test-NoArtex {
    param([string]$VmPath)
    $vmName = [System.IO.Path]::GetFileNameWithoutExtension($VmPath)
    if ($vmName -like "*$ForbiddenPattern*") {
        Write-Error "BLOQUE : VM '$vmName' contient le pattern interdit '$ForbiddenPattern'."
        return $false
    }
    return $true
}

# --- SHA-256 d'un fichier ---
function Get-Sha256 {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return $null }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $hash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace("-", "").ToLower()
    $sha.Dispose()
    return $hash
}

# --- Structure des preuves ---
$acqDate = Get-Date -Format "yyyyMMdd"
$evidenceVmDir = Join-Path $EvidenceDir $([System.IO.Path]::GetFileNameWithoutExtension($TargetVm))
$originalDir = Join-Path $evidenceVmDir "original"
$workDir     = Join-Path $evidenceVmDir "work"
$reportsDir  = Join-Path $evidenceVmDir "reports"
New-Item -ItemType Directory -Force -Path $originalDir, $workDir, $reportsDir | Out-Null

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  SECU CORP - Phase C : Acquisition forensique" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

$vmPath = Join-Path $VmBaseDir $TargetVm
$vmName = [System.IO.Path]::GetFileNameWithoutExtension($vmPath)

# 1. Anti-ARTEX
if (-not (Test-NoArtex $vmPath)) { exit 1 }

# 2. Verifier que la VM existe
if (-not (Test-Path $vmPath)) {
    Write-Error "VM introuvable : $vmPath"
    exit 1
}

# 3. Arret propre de la VM (acquisition a froid)
Write-Host "Arret propre de $vmName ..." -ForegroundColor Yellow
& $VmrunPath -T ws stop "$vmPath" soft
if ($LASTEXITCODE -ne 0) {
    Write-Warning "Arret soft echec, tentative arret dur."
    & $VmrunPath -T ws stop "$vmPath" hard
}
Write-Host "VM arrete." -ForegroundColor Green

# 4. Prendre snapshot J0-reference (etat propre avant attaque)
Write-Host "Creation du snapshot '$SnapshotName' sur $vmName ..." -ForegroundColor Yellow
& $VmrunPath -T ws snapshot "$vmPath" "$SnapshotName"
if ($LASTEXITCODE -eq 0) {
    Write-Host "Snapshot '$SnapshotName' cree." -ForegroundColor Green
} else {
    Write-Warning "Echec snapshot (peut-etre deja existant)."
}

# 5. Identifier les fichiers disques et memoire de la VM
$vmxDir = Split-Path -Parent $vmPath
$vmdkFiles = Get-ChildItem -Path $vmxDir -Filter "*.vmdk" -File | Where-Object { $_.Name -notlike "-s*" -and $_.Name -notlike "*-flat*" }
$memFiles  = Get-ChildItem -Path $vmxDir -Filter "*.vmem" -File
$vmssFiles = Get-ChildItem -Path $vmxDir -Filter "*.vmss" -File

Write-Host "Disques detects : $($vmdkFiles.Count)" -ForegroundColor Gray
Write-Host "Fichiers memoire detects : $($memFiles.Count)" -ForegroundColor Gray

# 6. Copie des disques vers /evidence/original (avec SHA-256 avant)
foreach ($vmdk in $vmdkFiles) {
    $dest = Join-Path $originalDir $vmdk.Name
    Write-Host "Copie disque : $($vmdk.Name) -> $dest" -ForegroundColor Gray
    Copy-Item -Path $vmdk.FullName -Destination $dest -Force
    $hash = Get-Sha256 $dest
    Add-Content -Path (Join-Path $reportsDir "hashes-acquisition.txt") -Value "$($vmdk.Name)`t$hash`t$acqDate"
    Write-Host "  SHA-256 acquisition : $hash" -ForegroundColor Green
}

# 7. Copie de la memoire si disponible
foreach ($mem in $memFiles) {
    $dest = Join-Path $originalDir $mem.Name
    Write-Host "Copie memoire : $($mem.Name) -> $dest" -ForegroundColor Gray
    Copy-Item -Path $mem.FullName -Destination $dest -Force
    $hash = Get-Sha256 $dest
    Add-Content -Path (Join-Path $reportsDir "hashes-acquisition.txt") -Value "$($mem.Name)`t$hash`t$acqDate"
    Write-Host "  SHA-256 acquisition : $hash" -ForegroundColor Green
}

# 8. Creation des copies de travail (_WORK) dans /evidence/work
Write-Host "Creation des copies de travail (_WORK) ..." -ForegroundColor Yellow
foreach ($src in (Get-ChildItem -Path $originalDir -File)) {
    $workName = $src.BaseName + "_WORK" + $src.Extension
    $dest = Join-Path $workDir $workName
    Copy-Item -Path $src.FullName -Destination $dest -Force
    $hashWork = Get-Sha256 $dest
    Add-Content -Path (Join-Path $reportsDir "hashes-work-copies.txt") -Value "$workName`t$hashWork`t$acqDate"
    Write-Host "  $workName (SHA-256 : $hashWork)" -ForegroundColor Green
}

# 9. Rapport d'acquisition
$report = Join-Path $reportsDir "rapport-acquisition-$acqDate.txt"
@"
=== RAPPON D'ACQUISITION FORENSIQUE ===
VM source    : $vmName
Date         : $(Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ") (UTC)
Snapshot     : $SnapshotName
Disques copies : $($vmdkFiles.Count)
Memoire copiee : $($memFiles.Count)
Repertoire original : $originalDir
Repertoire travail  : $workDir
Regle d'or     : TOUTE analyse realisee sur les copies _WORK uniquement.
                 SHA-256 avant/apres doit etre identique.
"@ | Out-File -FilePath $report -Encoding utf8

Write-Host ""
Write-Host "Acquisition terminee. Rapports dans : $reportsDir" -ForegroundColor Cyan
Write-Host "Voir hashes-acquisition.txt pour les empreintes SHA-256." -ForegroundColor Gray
