param(
    [string]$InstallDir = "C:\Program Files\TenonNode",
    [string]$ServiceName = "TenonNode",
    [string]$BinaryName = "main.exe",
    [string]$ConfigName = "config.toml",
    [string]$BootstrapToken = "",
    [string]$GatewayEndpoint = "",
    [string]$PanelHost = "",
    [int]$PanelPort = 443,
    [string]$NodeUuid = "",
    [string]$NodeName = "",
    [bool]$EnableSSL = $true,
    [string]$TlsCaFile = "",
    [string]$TlsClientCertFile = "",
    [string]$TlsClientKeyFile = ""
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

function ConvertTo-TomlString {
    param([string]$Value)
    $escaped = $Value.Replace('\', '\\').Replace('"', '\"')
    return "`"$escaped`""
}

function Set-TomlServerKey {
    param(
        [string]$Content,
        [string]$Key,
        [string]$TomlLiteral
    )
    $pattern = "(?m)^\s*" + [regex]::Escape($Key) + "\s*=.*$"
    if ([regex]::IsMatch($Content, $pattern)) {
        return [regex]::Replace($Content, $pattern, "$Key = $TomlLiteral", 1)
    }
    if ($Content -match "(?m)^\[server\]\s*$") {
        return [regex]::Replace($Content, "(?m)^\[server\]\s*$", "[server]`r`n$Key = $TomlLiteral", 1)
    }
    return "[server]`r`n$Key = $TomlLiteral`r`n`r`n$Content"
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
$pkiDir = Join-Path $InstallDir "data\pki"
$wrapperPath = Join-Path $InstallDir "node-client-launch.ps1"
$serviceDisplayName = "Tenon Node Client"
$powershellPath = Join-Path $PSHOME "powershell.exe"
$serviceCommand = "`"$powershellPath`" -NoProfile -ExecutionPolicy Bypass -File `"$wrapperPath`""

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $pkiDir | Out-Null
Assert-FileExists -PathValue $binaryPath -Label "Node client binary"

if (-not $TlsCaFile) { $TlsCaFile = Join-Path $pkiDir "ca.crt" }
if (-not $TlsClientCertFile) { $TlsClientCertFile = Join-Path $pkiDir "node.crt" }
if (-not $TlsClientKeyFile) { $TlsClientKeyFile = Join-Path $pkiDir "node.key" }

if (-not (Test-Path -LiteralPath $configPath)) {
    if (-not $BootstrapToken -and -not $GatewayEndpoint) {
        throw "Config file not found: $configPath (provide config.toml or -BootstrapToken / -GatewayEndpoint)"
    }
    $resolvedPanelHost = if ($PanelHost) { $PanelHost } else { "127.0.0.1" }
    $resolvedNodeName = if ($NodeName) { $NodeName } else { $env:COMPUTERNAME }
    $enableSslLiteral = if ($EnableSSL) { "true" } else { "false" }
    $initialToml = @"
[server]
server_host = $(ConvertTo-TomlString $resolvedPanelHost)
server_port = $PanelPort
enable_SSL = $enableSslLiteral
gateway_grpc_endpoint = $(ConvertTo-TomlString $GatewayEndpoint)
node_uuid = $(ConvertTo-TomlString $NodeUuid)
client_name = $(ConvertTo-TomlString $resolvedNodeName)
client_token = ""
bootstrap_token = $(ConvertTo-TomlString $BootstrapToken)
require_mtls = true
tls_ca_file = $(ConvertTo-TomlString $TlsCaFile)
tls_client_cert_file = $(ConvertTo-TomlString $TlsClientCertFile)
tls_client_key_file = $(ConvertTo-TomlString $TlsClientKeyFile)
re_connect = true

[safe]
execute_command = false
connect_terminal = false
download_file = false
process_list = false
process_kill = false
load_plugins = false
file_manager = false
file_manager_read = true
file_manager_write = false
file_manager_delete = false
file_manager_chmod = false
file_manager_upload = false
remote_desktop = false
docker_manager = false
"@
    Set-Content -LiteralPath $configPath -Value $initialToml -Encoding UTF8
} elseif ($BootstrapToken -or $GatewayEndpoint -or $PanelHost -or $NodeUuid -or $NodeName) {
    $tomlContent = Get-Content -LiteralPath $configPath -Raw -Encoding UTF8
    if ($GatewayEndpoint) { $tomlContent = Set-TomlServerKey $tomlContent "gateway_grpc_endpoint" (ConvertTo-TomlString $GatewayEndpoint) }
    if ($BootstrapToken) { $tomlContent = Set-TomlServerKey $tomlContent "bootstrap_token" (ConvertTo-TomlString $BootstrapToken) }
    if ($PanelHost) { $tomlContent = Set-TomlServerKey $tomlContent "server_host" (ConvertTo-TomlString $PanelHost) }
    if ($NodeUuid) { $tomlContent = Set-TomlServerKey $tomlContent "node_uuid" (ConvertTo-TomlString $NodeUuid) }
    if ($NodeName) { $tomlContent = Set-TomlServerKey $tomlContent "client_name" (ConvertTo-TomlString $NodeName) }
    if ($GatewayEndpoint -or $BootstrapToken) {
        $tomlContent = Set-TomlServerKey $tomlContent "require_mtls" "true"
    }
    Set-Content -LiteralPath $configPath -Value $tomlContent -Encoding UTF8
}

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

Write-Host "Installed $ServiceName (mTLS gRPC Gateway client) into $InstallDir"
