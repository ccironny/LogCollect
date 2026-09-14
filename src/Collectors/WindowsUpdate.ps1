<#
    WindowsUpdate.ps1 - servicing, update history and component store logs.
#>

function Invoke-WindowsUpdateCollector {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $out = New-CollectDirectory -Context $Context -RelativePath 'WindowsUpdate'

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'update-history' -As Csv -Script {
        # The COM API is the only way to see the outcome of updates that were
        # installed and then rolled back.
        $session  = New-Object -ComObject Microsoft.Update.Session
        $searcher = $session.CreateUpdateSearcher()
        $count    = $searcher.GetTotalHistoryCount()
        if ($count -le 0) { return }
        $searcher.QueryHistory(0, [math]::Min($count, 500)) | ForEach-Object {
            [pscustomobject]@{
                Date            = $_.Date
                Title           = $_.Title
                Operation       = switch ($_.Operation) { 1 { 'Install' } 2 { 'Uninstall' } default { $_.Operation } }
                ResultCode      = switch ($_.ResultCode) { 1 { 'InProgress' } 2 { 'Succeeded' } 3 { 'SucceededWithErrors' } 4 { 'Failed' } 5 { 'Aborted' } default { $_.ResultCode } }
                HResult         = '0x{0:X8}' -f $_.HResult
                ClientId        = $_.ClientApplicationID
                SupportUrl      = $_.SupportUrl
            }
        } | Sort-Object Date -Descending
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'pending-reboot' -Script {
        $signals = [ordered]@{
            'CBS RebootPending'          = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
            'WindowsUpdate RebootRequired' = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
            'PendingFileRenameOperations' = [bool](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue)
        }
        $signals.GetEnumerator() | ForEach-Object { '{0,-30}: {1}' -f $_.Key, $_.Value }
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'update-service-configuration' -Script {
        'Windows Update policy (WSUS / managed settings):'
        Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue |
            Format-List | Out-String -Width 4096
        Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue |
            Format-List | Out-String -Width 4096
        'Services:'
        Get-Service -Name wuauserv, bits, cryptsvc, trustedinstaller -ErrorAction SilentlyContinue |
            Select-Object Name, Status, StartType | Format-Table -AutoSize | Out-String -Width 4096
    } | Out-Null

    # CBS.log is the record of every servicing operation and is usually the file
    # that explains a failing update.
    Copy-CollectTree -Context $Context -Path (Join-Path $env:SystemRoot 'Logs\CBS') `
        -DestinationDirectory (Join-Path $out 'CBS') -Include @('CBS.log', 'CBS.persist.log', 'CbsPersist_*.log') `
        -MaxFiles 6 -Note 'component based servicing log' | Out-Null

    Copy-CollectTree -Context $Context -Path (Join-Path $env:SystemRoot 'Logs\DISM') `
        -DestinationDirectory (Join-Path $out 'DISM') -Include @('*.log') -MaxFiles 6 | Out-Null

    Copy-CollectTree -Context $Context -Path (Join-Path $env:SystemRoot 'Panther') `
        -DestinationDirectory (Join-Path $out 'Panther') -Include @('setupact.log', 'setuperr.log', '*.xml') `
        -MaxFiles 20 -Note 'feature update / setup logs' | Out-Null

    Copy-CollectItem -Context $Context -Path (Join-Path $env:SystemRoot 'WindowsUpdate.log') -DestinationDirectory $out `
        -Note 'legacy log, only present on older builds' | Out-Null

    # On Windows 10 and later the update log lives in ETL traces that have to be
    # converted. The conversion wants symbols, so it is best effort and slow.
    if ($Context.IsAdmin -and -not $Context.DryRun) {
        $target = Join-Path $out 'WindowsUpdate-converted.log'
        try {
            Get-WindowsUpdateLog -LogPath $target -ErrorAction Stop -WarningAction SilentlyContinue | Out-Null
            Add-ManifestEntry -Context $Context -Path $target -Source 'Get-WindowsUpdateLog' -Note 'converted from ETL traces'
        }
        catch {
            Add-CollectIssue -Context $Context -Item 'Get-WindowsUpdateLog' -Reason $_.Exception.Message
        }
    }
    else {
        Add-CollectIssue -Context $Context -Kind Skipped -Item 'Get-WindowsUpdateLog' -Reason 'requires an elevated session'
    }
}
