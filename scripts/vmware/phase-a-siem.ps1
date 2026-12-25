# ==============================================================================
# scripts/vmware/phase-a-siem.ps1
# Gestion des phases de demarrage/arret des 5 clones -ceh-blue (budget RAM 16 Go)
#
# Phases (voir 01-Architecture/Valeurs-de-reference.md) :
#   A  : siem + metasploitable2            (6 Go)
#   A2 : siem + metasploitable2 + server   (8 Go)
#   B  : siem + metasploitable2 + server + kali (10 Go)
#   C  : sift                              (4 Go) - jamais avec kali
#
# La RAM de chaque VM est lue dans son .vmx (memsize en Mo). Le script refuse
# de demarrer une phase si :
#   - le cumul RAM (VMs deja allumees + phase demandee) depasse -MaxRamGo ;
#   - la phase C (SIFT) serait allumee en meme temps que Kali.
# Aucune VM dont le chemin contient ARTEX n'est jamais touchee.
#
# Usage :
#   .\phase-a-siem.ps1 -Action status
#   .\phase-a-siem.ps1 -Phase A  -Action start
#   .\phase-a-siem.ps1 -Phase B  -Action start
#   .\phase-a-siem.ps1 -Phase B  -Action stop
#   .\phase-a-siem.ps1 -Phase C  -Action start
# ==============================================================================

param(
    [string]$VmrunPath = "C:\Program Files\VMware\VMware Workstation\vmrun.exe",
    [string]$CloneBase = "C:\Users\amlou\Documents\Virtual Machines\SecuCorp-Clones",
    [ValidateSet("start","stop","status")] [string]$Action = "status",
    [ValidateSet("A","A2","B","C")] [string]$Phase = "A",
    [double]$MaxRamGo = 10
)

$ErrorActionPreference = "Stop"
$Forbidden = "ARTEX"

$Vms = [ordered]@{
    "siem"          = @{ Folder = "siem-secucorp-ceh-blue";                  DefaultRamGo = 4 }
    "metasploitable"= @{ Folder = "Metasploitable2-Linux-ceh-blue";          DefaultRamGo = 2 }
    "server"        = @{ Folder = "Server-ceh-blue";                         DefaultRamGo = 2 }
    "kali"          = @{ Folder = "kali-ceh-blue";                           DefaultRamGo = 2 }
    "sift"          = @{ Folder = "sift-secucorp-ceh-blue";                  DefaultRamGo = 4 }
}

$Phases = @{
    "A"  = @("siem","metasploitable")
    "A2" = @("siem","metasploitable","server")
    "B"  = @("siem","metasploitable","server","kali")
    "C"  = @("sift")
}

function Test-NoArtex {
    param([string]$Path)
    return ($Path -notlike "*$Forbidden*")
}

function Get-VmxPath {
    param([string]$Key)
    $folder = $Vms[$Key].Folder
    return (Join-Path $CloneBase "$folder\$folder.vmx")
}

function Get-VmRamGo {
    param([string]$Key)
    $vmx = Get-VmxPath $Key
    if (Test-Path $vmx) {
        $m = Select-String -Path $vmx -Pattern '^memsize\s*=\s*"(\d+)"' | Select-Object -First 1
        if ($m) { return [math]::Round(([int]$m.Matches[0].Groups[1].Value) / 1024, 2) }
    }
    return [double]$Vms[$Key].DefaultRamGo
}

function Get-RunningVmx {
    $out = & $VmrunPath -T ws list 2>$null
    if ($LASTEXITCODE -ne 0) { throw "vmrun list a echoue (code $LASTEXITCODE)." }
    return @($out | Select-Object -Skip 1 | Where-Object { $_ -match "\.vmx$" } | ForEach-Object { $_.Trim() })
}

function Test-IsRunning {
    param([string]$Key, [string[]]$Running)
    $vmx = (Get-VmxPath $Key)
    return ($Running -contains $vmx)
}

if (-not (Test-Path $VmrunPath)) { Write-Error "vmrun introuvable : $VmrunPath"; exit 1 }
if (-not (Test-NoArtex $CloneBase)) { Write-Error "CloneBase contient ARTEX : refuse."; exit 1 }
foreach ($k in $Vms.Keys) {
    if (-not (Test-NoArtex (Get-VmxPath $k))) { Write-Error "Chemin interdit (ARTEX) pour $k"; exit 1 }
}

$running = Get-RunningVmx
$phaseKeys = $Phases[$Phase]

Write-Host "=== PHASE $Phase ($($phaseKeys -join ', ')) - action : $Action ===" -ForegroundColor Cyan
Write-Host "RAM max cumulee autorisee : $MaxRamGo Go" -ForegroundColor Gray

if ($Action -eq "status") {
    $total = 0
    foreach ($k in $Vms.Keys) {
        $vmx = Get-VmxPath $k
        $ram = Get-VmRamGo $k
        $state = if ($running -contains $vmx) { "RUNNING" } else { "STOPPED" }
        if ($state -eq "RUNNING") { $total += $ram }
        Write-Host ("  {0,-15} {1,-8} {2,5} Go  {3}" -f $k, $state, $ram, $vmx)
    }
    Write-Host "RAM cumulee (VMs allumees) : $total Go" -ForegroundColor Gray
    exit 0
}

if ($Action -eq "start") {
    # Controle prealable : cumul RAM + incompatibilite Kali/SIFT
    $toStart = @($phaseKeys | Where-Object { -not (Test-IsRunning $_ $running) })
    $already = @($Vms.Keys | Where-Object { (Test-IsRunning $_ $running) -and ($phaseKeys -notcontains $_) })
    $plannedGo = 0.0
    foreach ($k in $phaseKeys) { $plannedGo += (Get-VmRamGo $k) }
    $otherGo = 0.0
    foreach ($k in $already) { $otherGo += (Get-VmRamGo $k) }

    if (($plannedGo + $otherGo) -gt $MaxRamGo) {
        Write-Error ("REFUSE : RAM cumulee prevue {0} Go (phase {1} Go + autres VMs allumees {2} Go) > {3} Go. Arreter d'abord : {4}" -f ($plannedGo + $otherGo), $plannedGo, $otherGo, $MaxRamGo, ($already -join ", "))
        exit 2
    }
    if ((($phaseKeys -contains "sift") -and (($running | ForEach-Object { $_ }) -match 'kali-ceh-blue')) -or
        (($phaseKeys -contains "kali") -and (($running | ForEach-Object { $_ }) -match 'sift-secucorp-ceh-blue'))) {
        Write-Error "REFUSE : Kali et SIFT ne doivent jamais etre allumees en meme temps."
        exit 2
    }

    foreach ($k in $toStart) {
        $vmx = Get-VmxPath $k
        if (-not (Test-Path $vmx)) { Write-Warning "  [ABSENT] $vmx"; continue }
        Write-Host "  Demarrage $k ($(Get-VmRamGo $k) Go) ..." -ForegroundColor Yellow
        & $VmrunPath -T ws start "$vmx" nogui
        if ($LASTEXITCODE -eq 0) { Write-Host "    [OK] Demarre." -ForegroundColor Green }
        else { Write-Error "    [ECHEC] Demarrage de $k (code $LASTEXITCODE)" }
    }
    if ($toStart.Count -eq 0) { Write-Host "  Toutes les VMs de la phase sont deja allumees." -ForegroundColor Gray }
}

if ($Action -eq "stop") {
    foreach ($k in $phaseKeys) {
        if (-not (Test-IsRunning $k $running)) { Write-Host "  [DEJA ARRETE] $k" -ForegroundColor Gray; continue }
        $vmx = Get-VmxPath $k
        Write-Host "  Arret propre de $k ..." -ForegroundColor Yellow
        & $VmrunPath -T ws stop "$vmx" soft
        if ($LASTEXITCODE -eq 0) { Write-Host "    [OK] Arrete." -ForegroundColor Green }
        else { Write-Warning "    Arret soft en echec (code $LASTEXITCODE) : verifier la VM manuellement." }
    }
}

Write-Host "=== TERMINE ===" -ForegroundColor Cyan
