<#
    EventLog.ps1 - Windows event log export.

    Two forms of each log are produced:
      * an .evtx export, so the bundle can be opened in Event Viewer with the
        original message formatting and full event data intact;
      * a .csv of the same window, so the bundle can be grepped without Windows.
#>

# Channels worth having on almost every investigation. Anything not present on
# the machine is skipped quietly.
$script:DefaultEventChannels = @(
    'Application'
    'System'
    'Security'
    'Setup'
    'Microsoft-Windows-WindowsUpdateClient/Operational'
    'Microsoft-Windows-Windows Defender/Operational'
    'Microsoft-Windows-TaskScheduler/Operational'
    'Microsoft-Windows-GroupPolicy/Operational'
    'Microsoft-Windows-Diagnostics-Performance/Operational'
    'Microsoft-Windows-Kernel-PnP/Configuration'
    'Microsoft-Windows-StorageSpaces-Driver/Operational'
    'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
    'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'
    'Microsoft-Windows-PowerShell/Operational'
    'Microsoft-Windows-WLAN-AutoConfig/Operational'
    'Microsoft-Windows-NetworkProfile/Operational'
    'Microsoft-Windows-DNS-Client/Operational'
    'Microsoft-Windows-Bits-Client/Operational'
    'Microsoft-Windows-PrintService/Operational'
    'Microsoft-Windows-AppModel-Runtime/Admin'
    'Microsoft-Windows-User Profile Service/Operational'
    'Microsoft-Windows-Winlogon/Operational'
    'Microsoft-Windows-Storage-Storport/Operational'
    'Microsoft-Windows-Ntfs/Operational'
)

function Get-EventChannelName {
    <#
        .SYNOPSIS
        Turns a channel name into something safe to use as a file name.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Channel)

    $safe = $Channel -replace '[\\/:*?"<>|]', '-'
    return $safe.Trim('-', ' ')
}

function Export-EventChannel {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][string]$Channel,
        [Parameter(Mandatory)][string]$Directory
    )

    $safeName    = Get-EventChannelName -Channel $Channel
    $milliseconds = [int64]$Context.Days * 24 * 60 * 60 * 1000
    $query        = "*[System[TimeCreated[timediff(@SystemTime) <= $milliseconds]]]"
    $evtxPath     = Join-Path $Directory ('{0}.evtx' -f $safeName)

    if ($Context.DryRun) {
        Write-CollectLog -Level DEBUG -Message ('[dry-run] would export {0}' -f $Channel)
        return $false
    }

    $exported = $false
    try {
        $stderr = & wevtutil.exe epl "$Channel" "$evtxPath" "/q:$query" /ow:true 2>&1
    }
    catch {
        Add-CollectIssue -Context $Context -Item $Channel -Reason ('wevtutil unavailable: {0}' -f $_.Exception.Message)
        return $false
    }

    if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $evtxPath)) {
        Add-ManifestEntry -Context $Context -Path $evtxPath -Source ('event log: {0}' -f $Channel) `
            -Note ('last {0} day(s)' -f $Context.Days)
        $exported = $true
    }
    else {
        if (Test-Path -LiteralPath $evtxPath) { Remove-Item -LiteralPath $evtxPath -Force -ErrorAction SilentlyContinue }
        $reason = (($stderr | Out-String -Width 4096).Trim() -split "`n" | Select-Object -First 1)
        if (-not $reason) { $reason = 'wevtutil returned ' + $LASTEXITCODE }
        $kind = if ($reason -match 'channel was not found|specified channel could not be found') { 'Skipped' } else { 'Failed' }
        Add-CollectIssue -Context $Context -Kind $kind -Item $Channel -Reason $reason
    }

    # The CSV is a convenience view, so a failure here is not worth much noise.
    try {
        $events = Get-WinEvent -FilterHashtable @{ LogName = $Channel; StartTime = $Context.Since } -ErrorAction Stop |
            Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, MachineName, UserId,
                          @{ Name = 'Message'; Expression = { ($_.Message -replace '\s+', ' ') } }
        if ($events) {
            $csvPath = Join-Path $Directory ('{0}.csv' -f $safeName)
            $events | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
            Add-ManifestEntry -Context $Context -Path $csvPath -Source ('event log: {0}' -f $Channel) -Note 'flattened for searching'
        }
    }
    catch {
        Write-CollectLog -Level DEBUG -Message ('No CSV view for {0}: {1}' -f $Channel, $_.Exception.Message)
    }

    return $exported
}

function Invoke-EventLogCollector {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [string[]]$Channel
    )

    $out      = New-CollectDirectory -Context $Context -RelativePath 'EventLogs'
    $channels = if ($Channel) { $Channel } else { $script:DefaultEventChannels }

    if (-not $Context.IsAdmin) {
        Write-CollectLog -Level WARN -Message 'Not elevated: the Security log and some operational channels will be unavailable.'
    }

    $exported = 0
    foreach ($name in $channels) {
        if (Export-EventChannel -Context $Context -Channel $name -Directory $out) { $exported++ }
    }
    Write-CollectLog -Level OK -Message ('Exported {0} of {1} event channel(s).' -f $exported, $channels.Count)

    # A single cross-channel view of everything that went wrong in the window is
    # usually the first thing anyone opens.
    Invoke-CollectCommand -Context $Context -Directory $out -Name 'errors-and-warnings' -As Csv -Script {
        $filter = @{ LogName = @('System', 'Application'); StartTime = $Context.Since; Level = @(1, 2, 3) }
        Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue |
            Sort-Object TimeCreated -Descending |
            Select-Object TimeCreated, LogName, Id, LevelDisplayName, ProviderName,
                          @{ Name = 'Message'; Expression = { ($_.Message -replace '\s+', ' ') } }
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'top-event-sources' -As Csv -Script {
        $filter = @{ LogName = @('System', 'Application'); StartTime = $Context.Since; Level = @(1, 2, 3) }
        Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue |
            Group-Object ProviderName, Id |
            Sort-Object Count -Descending |
            Select-Object -First 50 Count, @{ Name = 'Source'; Expression = { $_.Name } }
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'unexpected-shutdowns' -As Csv -Script {
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = @(41, 1001, 6008, 6005, 6006, 1074) } -MaxEvents 200 -ErrorAction SilentlyContinue |
            Select-Object TimeCreated, Id, ProviderName,
                          @{ Name = 'Message'; Expression = { ($_.Message -replace '\s+', ' ') } }
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'available-channels' -As Csv -Script {
        Get-WinEvent -ListLog * -ErrorAction SilentlyContinue |
            Where-Object { $_.RecordCount -gt 0 } |
            Select-Object LogName, RecordCount, FileSize, IsEnabled, LogMode, LastWriteTime |
            Sort-Object RecordCount -Descending
    } -Note 'use -EventChannel to export any of these' | Out-Null
}
