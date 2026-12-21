param(
    [string]$InstallDir = "C:\Program Files\TenonNode",
    [string]$ServiceName = "TenonNode",
    [string]$BinaryName = "main.exe"
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($InstallDir) -or $InstallDir -match '^[A-Za-z]:\\?$') {
    throw "Invalid install directory: $InstallDir"
}

$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $service) {
    if ($service.Status -ne 'Stopped') {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20))
    }
    & sc.exe delete $ServiceName | Out-Null
}

if (Test-Path -LiteralPath $InstallDir) {
    $preserve = @("config.toml", "data")
    Get-ChildItem -LiteralPath $InstallDir -Force | ForEach-Object {
        if ($preserve -notcontains $_.Name.ToLower()) {
            Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Write-Output "[uninstall] Tenon Node Client uninstalled cleanly (config.toml and data preserved)"
