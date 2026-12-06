Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# 这个脚本是 Agent 发布物的一部分；唯一输入是固定 operation 枚举的 JSON，
# 不接收也不拼接任何用户 PowerShell。它使用 Windows Update Agent COM API。
try {
    $request = ([Console]::In.ReadToEnd() | ConvertFrom-Json)
    if ($request.operation -notin @('check_system_updates', 'install_system_updates')) {
        throw 'OPERATION_UNSUPPORTED'
    }
    $requestedKb = @($request.update_ids | ForEach-Object { ([string]$_).ToUpperInvariant() })
    foreach ($kb in $requestedKb) {
        if ($kb -notmatch '^KB\d{1,12}$') { throw 'WINDOWS_UPDATE_ID_INVALID' }
    }
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $result = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
    $updates = @()
    foreach ($update in $result.Updates) {
        $kbValues = @($update.KBArticleIDs | ForEach-Object { ('KB' + [string]$_).ToUpperInvariant() })
        if ($kbValues.Count -eq 0) { continue }
        $updates += [PSCustomObject]@{
            id = $kbValues[0]
            title = [string]$update.Title
            kb = $kbValues
            categories = @($update.Categories | ForEach-Object { [string]$_.Name })
            size_bytes = [int64]$update.MaxDownloadSize
            reboot_required = [bool]$update.RebootRequired
        }
    }
    $installable = @($result.Updates | Where-Object {
        $updateKb = @($_.KBArticleIDs | ForEach-Object { ('KB' + [string]$_).ToUpperInvariant() })
        $requestedKb.Count -eq 0 -or @($updateKb | Where-Object { $requestedKb -contains $_ }).Count -gt 0
    })
    if ($request.operation -eq 'install_system_updates' -and $requestedKb.Count -gt 0 -and $installable.Count -eq 0) {
        throw 'WINDOWS_UPDATE_NOT_FOUND'
    }
    if ($request.operation -eq 'install_system_updates' -and $installable.Count -gt 0) {
        $collection = New-Object -ComObject Microsoft.Update.UpdateColl
        foreach ($update in $installable) {
            if (-not $update.EulaAccepted) { $update.AcceptEula() }
            [void]$collection.Add($update)
        }
        $downloader = $session.CreateUpdateDownloader()
        $downloader.Updates = $collection
        [void]$downloader.Download()
        $installer = $session.CreateUpdateInstaller()
        $installer.Updates = $collection
        $installation = $installer.Install()
        $payload = [PSCustomObject]@{ status='succeeded'; result_code=[int]$installation.ResultCode; reboot_required=[bool]$installation.RebootRequired; updates=$updates }
    } else {
        $payload = [PSCustomObject]@{ status='succeeded'; reboot_required=($updates | Where-Object { $_.reboot_required }).Count -gt 0; updates=$updates }
    }
    $payload | ConvertTo-Json -Depth 6 -Compress
    exit 0
} catch {
    $code = ('0x{0:X8}' -f ([uint32]$_.Exception.HResult))
    [PSCustomObject]@{ status='failed'; error_code='WINDOWS_UPDATE_FAILED'; hresult=$code; error_message=[string]$_.Exception.Message } | ConvertTo-Json -Compress
    exit 1
}
