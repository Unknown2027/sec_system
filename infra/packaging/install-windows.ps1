#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Instalador do FCF Endpoint Agent para Windows (Prompt 6, Req. 4).
  Alternativa ao MSI (WiX): copia o binário, regista o serviço e endurece o ACL.
.PARAMETER BinPath
  Caminho do fcf-agent.exe (default: .\fcf-agent.exe)
.PARAMETER ConfigPath
  Caminho do agent.yaml (default: .\agent.yaml)
.EXAMPLE
  .\install-windows.ps1
  .\install-windows.ps1 -BinPath C:\build\fcf-agent.exe
#>
param(
  [string]$BinPath    = ".\fcf-agent.exe",
  [string]$ConfigPath = ".\agent.yaml",
  [string]$ServiceName = "FCFAgent"
)

$ErrorActionPreference = "Stop"

function Assert-Exists($p, $label) {
  if (-not (Test-Path $p)) { throw "$label não encontrado: $p" }
}
Assert-Exists $BinPath "Binário"
Assert-Exists $ConfigPath "Configuração"

$installDir = Join-Path $env:ProgramFiles "FCF"
$dataDir    = Join-Path $env:ProgramData "FCF"
$spoolDir   = Join-Path $dataDir "spool"
$quarDir    = Join-Path $dataDir "quarantine"
New-Item -ItemType Directory -Force -Path $installDir, $dataDir, $spoolDir, $quarDir | Out-Null

$destBin    = Join-Path $installDir "fcf-agent.exe"
$destConfig = Join-Path $installDir "agent.yaml"
Copy-Item -Force $BinPath    $destBin
Copy-Item -Force $ConfigPath $destConfig

# ACL restritiva: só SYSTEM + Administradores leem/escrevem spool e config.
foreach ($d in @($spoolDir, $quarDir)) {
  icacls $d /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
}
icacls $destConfig /inheritance:r /grant:r "SYSTEM:R" "Administrators:R" | Out-Null

# Serviço (cria ou atualiza).
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
  sc.exe config $ServiceName binPath= "`"$destBin`" `"$destConfig`"" | Out-Null
} else {
  sc.exe create $ServiceName binPath= "`"$destBin`" `"$destConfig`"" `
    start= auto DisplayName= "FCF Endpoint Agent" | Out-Null
}
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null
Start-Service -Name $ServiceName
Write-Host "FCF Agent instalado como serviço '$ServiceName' ($destBin)" -ForegroundColor Green
