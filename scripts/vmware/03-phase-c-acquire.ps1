# ==============================================================================
# scripts/vmware/03-phase-c-acquire.ps1
# Acquisition forensique sur les CLONES -ceh-blue (download vers C:\Evidence\SecuCorp)
#
# Principes :
#  - aucune ecriture dans les VM ; l'acquisition est une COPIE hors VM ;
#  - disques : acquisition a FROID (VM arretee) ou en SUSPENDU (VM suspendue) ;
#    ne jamais copier un VMDK d'une VM allumee ;
#  - memoire : .vmem/.vmss n'existent que si la VM est allumee ou suspendue ;
#    -IncludeMemory suspend la VM (etat consistant) puis copie memoire + disques
#    et LAISSE la VM suspendue (pas de reprise automatique) ;
#  - AUCUN snapshot n'est cree ici : un "J0-reference" doit avoir ete pris AVANT
#    l'attaque (via vmrun snapshot). Apres l'attaque, creer un snapshot reviendrait
#    a figer l'etat compromis et fausserait la timeline ;
#  - chaque fichier est hache en SHA-256 a la source AVANT copie puis relu apres
#    copie ; une difference interrompt l'acquisition et invalide le manifeste ;
#  - pas de copie _WORK automatique des disques (plusieurs Go) : extraire les
#    fichiers utiles vers SIFT et travailler uniquement sur ces copies.
#
# Usage :
#   .\03-phase-c-acquire.ps1 -VmFolder "Server-ceh-blue"
#   .\03-phase-c-acquire.ps1 -VmFolder "Server-ceh-blue" -IncludeMemory
#   .\03-phase-c-acquire.ps1 -VmFolder "Server-ceh-blue" -SkipSourceHash   # deconseille
# ==============================================================================

param(
    [string]$VmrunPath   = "C:\Program Files\VMware\VMware Workstation\vmrun.exe",
    [string]$CloneBase   = "C:\Users\amlou\Documents\Virtual Machines\SecuCorp-Clones",
    [Parameter(Mandatory = $true)]
    [string]$VmFolder,
    [string]$EvidenceDir = "C:\Evidence\SecuCorp",
    [switch]$IncludeMemory,
    [switch]$SkipSourceHash
)

$ErrorActionPreference = "Stop"
$Forbidden = "ARTEX"

function Test-NoArtex {
    param([string]$Path)
    return ($Path -notlike "*$Forbidden*")
}

function Get-RunningVmx {
    $out = & $VmrunPath -T ws list 2>$null
    if ($LASTEXITCODE -ne 0) { throw "vmrun list a echoue (code $LASTEXITCODE)." }
    return @($out | Select-Object -Skip 1 | Where-Object { $_ -match "\.vmx$" } | ForEach-Object { $_.Trim() })
}

function Get-Sha256 {
    param([string]$Path)
    return (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant()
}

if (-not (Test-Path $VmrunPath)) { throw "vmrun introuvable : $VmrunPath" }
$vmDir = Join-Path $CloneBase $VmFolder
$vmx   = Join-Path $vmDir "$VmFolder.vmx"
if (-not (Test-NoArtex $vmDir) -or -not (Test-NoArtex $vmx)) { throw "BLOQUE : chemin interdit ARTEX." }
if (-not (Test-Path $vmx)) { throw "VM introuvable : $vmx" }

$stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$destRoot = Join-Path $EvidenceDir $VmFolder
$origDir  = Join-Path $destRoot "original"
$repDir   = Join-Path $destRoot "reports"
New-Item -ItemType Directory -Force -Path $origDir, $repDir | Out-Null
$manifest = Join-Path $repDir "acquisition-$stamp.csv"
$evidence = New-Object System.Collections.Generic.List[string]
$evidence.Add("nom;taille_octets;sha256_source;sha256_copie;statut;type;horodatage_utc")

$isRunning = (Get-RunningVmx) -contains $vmx

Write-Host "=== ACQUISITION FORENSIQUE - $VmFolder ===" -ForegroundColor Cyan
Write-Host "VMX    : $vmx"
Write-Host "Etat   : $(if ($isRunning) { 'ALLUMEE' } else { 'ARRETEE/SUSPENDUE' })"

# --- 1. Coherence etat de la VM / mode memoire --------------------------------
if ($isRunning -and -not $IncludeMemory) {
    Write-Error "La VM est allumee. Arreter proprement la VM (vmrun stop soft) pour un disque a froid, ou utiliser -IncludeMemory (suspension)."
    exit 2
}
if ($isRunning -and $IncludeMemory) {
    Write-Host "Suspension de la VM pour capturer la memoire de facon coherente ..." -ForegroundColor Yellow
    & $VmrunPath -T ws suspend "$vmx" soft
    if ($LASTEXITCODE -ne 0) { Write-Error "Echec de la suspension (code $LASTEXITCODE) : acquisition annulee."; exit 1 }
    Start-Sleep -Seconds 5
} elseif ($IncludeMemory) {
    Write-Warning "-IncludeMemory demande mais la VM est arretee : aucun .vmem/.vmss ne sera copie."
}

# --- 2. Inventaire des fichiers a acquerir -----------------------------------
$files = @()
$files += Get-ChildItem -Path $vmDir -Filter "*.vmdk" -File -ErrorAction SilentlyContinue
if ($IncludeMemory) {
    $files += Get-ChildItem -Path $vmDir -Filter "*.vmem" -File -ErrorAction SilentlyContinue
    $files += Get-ChildItem -Path $vmDir -Filter "*.vmss" -File -ErrorAction SilentlyContinue
}
foreach ($extra in @("$VmFolder.vmx", "$VmFolder.nvram")) {
    $p = Join-Path $vmDir $extra
    if (Test-Path $p) { $files += Get-Item $p }
}
$files = @($files | Sort-Object Name -Unique)

if ($files.Count -eq 0) { throw "Aucun fichier a acquerir dans $vmDir" }
Write-Host "Fichiers a acquerir : $($files.Count) ($([math]::Round((($files | Measure-Object Length -Sum).Sum)/1GB,2)) Go)" -ForegroundColor Gray

# --- 3. Copie + empreintes source/copie ----------------------------------------
$failed = $false
foreach ($f in $files) {
    $dest = Join-Path $origDir $f.Name
    $shaSrc = if ($SkipSourceHash) { "NON_CALCULE" } else { Get-Sha256 $f.FullName }
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    Write-Host "  Copie $($f.Name) ($([math]::Round($f.Length/1MB,1)) Mo) ..." -ForegroundColor Gray
    Copy-Item -LiteralPath $f.FullName -Destination $dest -Force
    $shaDst = Get-Sha256 $dest
    $statut = if ($SkipSourceHash) { "NON_VERIFIE_SOURCE" } elseif ($shaSrc -eq $shaDst) { "OK" } else { "ECHEC_HASH" }
    if ($statut -eq "ECHEC_HASH") { $failed = $true; Write-Error "    [ECHEC] SHA-256 source != copie pour $($f.Name)" }
    else { Write-Host "    [OK] SHA-256 copie = $shaDst" -ForegroundColor Green }
    $type = switch -Regex ($f.Extension) { '\.vmdk$' { 'disque' } '\.vmem$' { 'memoire' } '\.vmss$' { 'etat_suspendu' } '\.vmx$' { 'config_vmx' } '\.nvram$' { 'nvram' } default { 'autre' } }
    # separateur ';' : les chemins Windows contiennent des '\' mais pas de ';'
    $evidence.Add("$($f.Name);$($f.Length);$shaSrc;$shaDst;$statut;$type;$ts")
}
$evidence | Set-Content -Path $manifest -Encoding utf8

# --- 4. Rapport lisible ---------------------------------------------------------
$report = Join-Path $repDir "rapport-acquisition-$stamp.txt"
@"
=== RAPPORT D'ACQUISITION FORENSIQUE ===
VM (clone)        : $VmFolder
VMX               : $vmx
Debut (UTC)       : $stamp
Mode              : $(if ($IncludeMemory) { 'disques + memoire (VM suspendue si allumee)' } else { 'disques seuls (VM a froid)' })
Snapshot cree     : NON (aucun snapshot n'est cree par ce script)
Fichiers copies   : $($files.Count)
Statut global     : $(if ($failed) { 'ECHEC - ne pas utiliser ces copies comme preuves' } else { 'OK - empreintes copie = empreintes source (sauf mention NON_VERIFIE_SOURCE)' })
Repertoire copies : $origDir
Manifeste SHA-256 : $manifest
REGLES            : analyser uniquement des copies ; recalculer SHA-256 avant/apres analyse ;
                    toute difference invalide l'analyse.
"@ | Set-Content -Path $report -Encoding utf8

Write-Host ""
if ($failed) { Write-Error "ACQUISITION INVALIDE : voir $manifest"; exit 1 }
Write-Host "=== ACQUISITION TERMINEE - manifeste : $manifest ===" -ForegroundColor Cyan
