param(
    [string]$InstallDir = "C:\Program Files\TenonNode",
    [string]$ServiceName = "TenonNode",
    [string]$BinaryName = "main.exe",
    [string]$ConfigName = "config.toml"
)

$ErrorActionPreference = "Stop"

function Assert-FileExists {
    param(
        [string]$PathValue,
        [string]$Label
    )

    if (-not (Test-Path -LiteralPath $PathValue)) {
        throw "$Label not found: $PathValue"
    }
}

function Write-WrapperScript {
    param(
        [string]$WrapperPath,
        [string]$BinaryPath
    )

    $wrapperContent = @"
Set-Location -LiteralPath `$PSScriptRoot
& '$BinaryPath'
"@
    Set-Content -LiteralPath $WrapperPath -Value $wrapperContent -Encoding UTF8
}

$binaryPath = Join-Path $InstallDir $BinaryName
$configPath = Join-Path $InstallDir $ConfigName
$wrapperPath = Join-Path $InstallDir "node-client-launch.ps1"
$serviceDisplayName = "Tenon Node Client"
$powershellPath = Join-Path $PSHOME "powershell.exe"
$serviceCommand = "`"$powershellPath`" -NoProfile -ExecutionPolicy Bypass -File `"$wrapperPath`""

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Assert-FileExists -PathValue $binaryPath -Label "Node client binary"
Assert-FileExists -PathValue $configPath -Label "Config file"

Set-ItemProperty -LiteralPath $binaryPath -Name IsReadOnly -Value $false -ErrorAction SilentlyContinue
Set-ItemProperty -LiteralPath $configPath -Name IsReadOnly -Value $false -ErrorAction SilentlyContinue
Write-WrapperScript -WrapperPath $wrapperPath -BinaryPath $binaryPath

$existingService = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $existingService) {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    & sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 2
}

New-Service -Name $ServiceName -BinaryPathName $serviceCommand -DisplayName $serviceDisplayName -StartupType Automatic | Out-Null
Start-Service -Name $ServiceName

Write-Host "Installed $ServiceName into $InstallDir"
