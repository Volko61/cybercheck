# CyberCheck — installateur Windows (PowerShell 5.1+ / 7+)
# Usage recommandé :
#   irm https://raw.githubusercontent.com/Volko61/cybercheck/main/scripts/install.ps1 | iex
# Variables optionnelles :
#   CYBERCHECK_REPO         votre-compte/votre-depot (par défaut : Volko61/cybercheck)
#   CYBERCHECK_VERSION      ex. v1.0.0 (par défaut : dernière version publiée)
#   CYBERCHECK_INSTALL_DIR  répertoire d'installation
#                           (par défaut : %LOCALAPPDATA%\CyberCheck\bin)

[CmdletBinding()]
param(
  [string]$Repo = $env:CYBERCHECK_REPO,
  [string]$Version = $env:CYBERCHECK_VERSION,
  [string]$InstallDir = $env:CYBERCHECK_INSTALL_DIR
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

if ([string]::IsNullOrWhiteSpace($Repo)) { $Repo = "Volko61/cybercheck" }
if ([string]::IsNullOrWhiteSpace($InstallDir)) {
  $InstallDir = Join-Path $env:LOCALAPPDATA "CyberCheck\bin"
}

$Asset = "cybercheck-windows-x64.exe"
if (-not [string]::IsNullOrWhiteSpace($Version)) {
  $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
} else {
  $BaseUrl = "https://github.com/$Repo/releases/latest/download"
}
$AssetUrl = "$BaseUrl/$Asset"
$SumsUrl = "$BaseUrl/SHA256SUMS.txt"

$TmpDir = Join-Path ([IO.Path]::GetTempPath()) ("cybercheck-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir | Out-Null
$ExeTmp = Join-Path $TmpDir $Asset
$SumsTmp = Join-Path $TmpDir "SHA256SUMS.txt"

try {
  Write-Host "  Téléchargement de $Asset..."
  try {
    Invoke-WebRequest -UseBasicParsing -Uri $AssetUrl -OutFile $ExeTmp -TimeoutSec 120
    Invoke-WebRequest -UseBasicParsing -Uri $SumsUrl -OutFile $SumsTmp -TimeoutSec 60
  } catch {
    throw "Impossible de télécharger CyberCheck depuis ${BaseUrl}. Vérifiez le dépôt, la version et votre connexion. Détail : $($_.Exception.Message)"
  }

  $Expected = $null
  foreach ($Line in Get-Content -Path $SumsTmp -Encoding UTF8) {
    $Parts = ($Line.Trim() -split '\s+')
    if ($Parts.Count -ge 2) {
      $FileName = $Parts[1].TrimStart('*')
      if ($FileName -eq $Asset) { $Expected = $Parts[0].ToLowerInvariant(); break }
    }
  }
  if (-not $Expected) {
    throw "Somme SHA-256 absente de SHA256SUMS.txt pour $Asset."
  }
  $Actual = (Get-FileHash -Algorithm SHA256 -Path $ExeTmp).Hash.ToLowerInvariant()
  if ($Actual -ne $Expected) {
    throw "Somme SHA-256 invalide pour $Asset (téléchargement altéré ou incomplet)."
  }
  Write-Host "  Somme SHA-256 vérifiée."

  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
  $Dest = Join-Path $InstallDir "cybercheck.exe"
  Copy-Item -Force -Path $ExeTmp -Destination $Dest
  Unblock-File -Path $Dest -ErrorAction SilentlyContinue

  # Ajoute le répertoire au PATH utilisateur s'il n'y est pas déjà.
  try {
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $Entries = @()
    if (-not [string]::IsNullOrWhiteSpace($UserPath)) {
      $Entries = $UserPath -split ';' | Where-Object { $_ -ne "" }
    }
    if (-not ($Entries -contains $InstallDir)) {
      $NewPath = (@($Entries) + $InstallDir) -join ';'
      [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
      $env:Path = "$env:Path;$InstallDir"
    }
  } catch {
    Write-Warning "Impossible de mettre à jour le PATH utilisateur : $($_.Exception.Message)"
  }

  Write-Host ""
  Write-Host "CyberCheck est installé : $Dest"
  Write-Host "Ouvrez un nouveau terminal puis lancez : cybercheck"
  Write-Host "Au premier lancement sans clé, CyberCheck ouvre cheapllm.shop pour autoriser l'analyse IA en un clic."
  & $Dest --version
} finally {
  Remove-Item -Recurse -Force -Path $TmpDir -ErrorAction SilentlyContinue
}
