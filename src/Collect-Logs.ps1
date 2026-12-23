<#
.SYNOPSIS
    Collects Windows diagnostic logs into a single zip archive.

.DESCRIPTION
    Collect-Logs gathers diagnostic data from a Windows machine and packages it
    as one timestamped zip file. Each source of data is a collector, and each
    collector is turned on with its own switch, so a run can be as narrow as
    "just the browser" or as wide as everything the machine will give up.

    With no collector switches, a default set runs: System, EventLogs, Network,
    Software, Processes and Crash.

    Nothing is uploaded anywhere. The archive is written to -OutputPath and
    that is the end of it.

.PARAMETER All
    Run every collector, including the slow ones (Performance, WindowsUpdate).

.PARAMETER System
    Machine identity, OS build, hardware, drivers, firmware and reliability
    history.

.PARAMETER EventLogs
    Windows event logs exported as both .evtx and .csv, plus cross-channel
    error summaries.

.PARAMETER Network
    Adapters, routing, DNS, firewall, proxy and wireless configuration.

.PARAMETER Browser
    Chromium family (Chrome, Edge, Brave, Vivaldi, Opera) and Firefox
    diagnostics: versions, profiles, extension inventories, managed policies,
    debug logs, crash report metadata and browser crash events.

    Cookies, saved passwords, autofill data and web storage are never
    collected. Browsing history requires -IncludeBrowsingHistory.

.PARAMETER Software
    Installed programs, store packages, hotfixes, startup entries and
    scheduled tasks.

.PARAMETER Processes
    Running processes with command lines, services and logged-on users.

.PARAMETER Security
    Defender status and detections, audit policy, local accounts, BitLocker
    status and certificate expiry. Most of this needs elevation.

.PARAMETER Crash
    Windows Error Reporting metadata, dump inventory, bugcheck and application
    crash events.

.PARAMETER WindowsUpdate
    Update history, servicing logs (CBS, DISM, Panther) and pending reboot
    state. Slow: converting the update ETL traces can take a few minutes.

.PARAMETER Storage
    Disks, volumes, free space, reliability counters and disk error events.

.PARAMETER Performance
    A live counter sample plus top processes by CPU and memory. Takes
    -PerfSampleSeconds to complete.

.PARAMETER Days
    How far back time-filtered sources reach. Defaults to 7.

.PARAMETER OutputPath
    Directory to write the archive to. Defaults to the desktop, falling back
    to the temp directory.

.PARAMETER Redact
    Run a best-effort scrubbing pass over collected text files: user names,
    host name, e-mail addresses, MAC addresses, bearer tokens, password-like
    assignments and product keys. Binary artefacts are not rewritten.

.PARAMETER IncludeBrowsingHistory
    Include browser history databases. Off by default.

.PARAMETER IncludeCrashDumps
    Include crash dump files rather than just listing them. Dumps are process
    or kernel memory and can contain credentials. Off by default.

.PARAMETER IncludeConnectivityTests
    Allow the network collector to make outbound connections. Off by default,
    so a plain run never generates traffic.

.PARAMETER EventChannel
    Export these event channels instead of the built-in list. Accepts the
    channel names shown in Event Viewer.

.PARAMETER BrowserProfile
    Only collect browser profiles whose directory name matches one of these
    wildcard patterns, for example 'Default' or 'Profile *'.

.PARAMETER MaxFileSizeMB
    Skip any single file larger than this. Defaults to 100.

.PARAMETER MaxTotalSizeMB
    Stop collecting files once the bundle reaches this size. Defaults to 2048.

.PARAMETER NoArchive
    Leave the collected folder in place instead of zipping it.

.PARAMETER ListCollectors
    Print the collector table and exit without collecting anything.

.PARAMETER DryRun
    Walk through the run and report what would be collected without writing
    any collected data.

.EXAMPLE
    .\Collect-Logs.ps1

    Runs the default collector set over the last 7 days.

.EXAMPLE
    .\Collect-Logs.ps1 -Browser -EventLogs -Days 3

    Browser diagnostics plus three days of event logs.

.EXAMPLE
    .\Collect-Logs.ps1 -All -Days 14 -Redact -OutputPath C:\Support

    Everything, two weeks back, scrubbed, written to C:\Support.

.EXAMPLE
    .\Collect-Logs.ps1 -Browser -IncludeBrowsingHistory -BrowserProfile 'Default'

    Browser diagnostics including history, for the default profile only.

.NOTES
    Run from an elevated prompt for a complete bundle. Without elevation the
    Security event log, firewall logs, Defender support logs and the converted
    Windows Update log are unavailable; the run still succeeds and records
    each skipped item.
#>

[CmdletBinding()]
param(
    [switch]$All,
    [switch]$System,
    [switch]$EventLogs,
    [switch]$Network,
    [switch]$Browser,
    [switch]$Software,
    [switch]$Processes,
    [switch]$Security,
    [switch]$Crash,
    [switch]$WindowsUpdate,
    [switch]$Storage,
    [switch]$Performance,

    [ValidateRange(1, 365)]
    [int]$Days = 7,

    [string]$OutputPath,
    [string]$Name,

    [switch]$Redact,
    [switch]$IncludeBrowsingHistory,
    [switch]$IncludeCrashDumps,
    [switch]$IncludeConnectivityTests,

    [string[]]$EventChannel,
    [string[]]$BrowserProfile,

    [ValidateRange(1, 10240)]
    [int]$MaxFileSizeMB = 100,

    [ValidateRange(1, 102400)]
    [int]$MaxTotalSizeMB = 2048,

    [ValidateRange(1, 300)]
    [int]$PerfSampleSeconds = 10,

    [switch]$NoArchive,
    [switch]$KeepStaging,
    [switch]$ListCollectors,
    [switch]$DryRun,
    [switch]$Quiet
)

$ErrorActionPreference = 'Continue'
$script:LogCollectVersion = '1.0.0'

# ---------------------------------------------------------------------------
# Load libraries and collectors
# ---------------------------------------------------------------------------

$scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Definition }

# When bundled into a single file by tools/Build-Standalone.ps1, everything
# between the markers below is replaced by the inlined source.
#region LOGCOLLECT-SOURCES
foreach ($library in @('Common.ps1', 'Redaction.ps1', 'Archive.ps1')) {
    . (Join-Path $scriptRoot (Join-Path 'Lib' $library))
}
foreach ($collector in (Get-ChildItem -LiteralPath (Join-Path $scriptRoot 'Collectors') -Filter '*.ps1' -ErrorAction Stop)) {
    . $collector.FullName
}
#endregion LOGCOLLECT-SOURCES

# ---------------------------------------------------------------------------
# Collector registry
# ---------------------------------------------------------------------------

$collectorRegistry = @(
    [pscustomobject]@{ Name = 'System';        Function = 'Invoke-SystemCollector';        InDefault = $true;  Elevated = $false; Description = 'OS build, hardware, drivers, firmware, reliability history' }
    [pscustomobject]@{ Name = 'EventLogs';     Function = 'Invoke-EventLogCollector';      InDefault = $true;  Elevated = $true;  Description = 'Event channels as .evtx and .csv, plus error summaries' }
    [pscustomobject]@{ Name = 'Network';       Function = 'Invoke-NetworkCollector';       InDefault = $true;  Elevated = $false; Description = 'Adapters, routing, DNS, firewall, proxy, wireless' }
    [pscustomobject]@{ Name = 'Browser';       Function = 'Invoke-BrowserCollector';       InDefault = $false; Elevated = $false; Description = 'Chromium and Firefox diagnostics, extensions, policies' }
    [pscustomobject]@{ Name = 'Software';      Function = 'Invoke-SoftwareCollector';      InDefault = $true;  Elevated = $false; Description = 'Installed programs, hotfixes, startup items, tasks' }
    [pscustomobject]@{ Name = 'Processes';     Function = 'Invoke-ProcessCollector';       InDefault = $true;  Elevated = $false; Description = 'Processes with command lines, services, sessions' }
    [pscustomobject]@{ Name = 'Security';      Function = 'Invoke-SecurityCollector';      InDefault = $false; Elevated = $true;  Description = 'Defender, audit policy, accounts, BitLocker, certs' }
    [pscustomobject]@{ Name = 'Crash';         Function = 'Invoke-CrashCollector';         InDefault = $true;  Elevated = $false; Description = 'Error reporting, dump inventory, crash events' }
    [pscustomobject]@{ Name = 'WindowsUpdate'; Function = 'Invoke-WindowsUpdateCollector'; InDefault = $false; Elevated = $true;  Description = 'Update history, CBS/DISM/Panther logs, reboot state' }
    [pscustomobject]@{ Name = 'Storage';       Function = 'Invoke-StorageCollector';       InDefault = $false; Elevated = $false; Description = 'Disks, volumes, free space, reliability counters' }
    [pscustomobject]@{ Name = 'Performance';   Function = 'Invoke-PerformanceCollector';   InDefault = $false; Elevated = $false; Description = 'Live counter sample and top processes' }
)

if ($ListCollectors) {
    Write-Host ''
    Write-Host 'LogCollect collectors' -ForegroundColor Cyan
    Write-Host '---------------------'
    $table = $collectorRegistry |
        Select-Object @{ Name = 'Switch'; Expression = { '-' + $_.Name } },
                      @{ Name = 'Default'; Expression = { if ($_.InDefault) { 'yes' } else { '' } } },
                      @{ Name = 'NeedsAdmin'; Expression = { if ($_.Elevated) { 'yes' } else { '' } } },
                      Description |
        Format-Table -AutoSize | Out-String -Width 160
    Write-Host $table.TrimEnd()
    Write-Host ''
    Write-Host 'Use -All for every collector. See Get-Help .\Collect-Logs.ps1 -Full for the options.'
    Write-Host ''
    return
}

# ---------------------------------------------------------------------------
# Work out what to run
# ---------------------------------------------------------------------------

$selected = New-Object System.Collections.ArrayList
foreach ($collector in $collectorRegistry) {
    $requested = $All -or (Get-Variable -Name $collector.Name -Scope Local -ValueOnly -ErrorAction SilentlyContinue)
    if ($requested) { $null = $selected.Add($collector) }
}

$usingDefaults = $false
if ($selected.Count -eq 0) {
    $usingDefaults = $true
    foreach ($collector in ($collectorRegistry | Where-Object { $_.InDefault })) { $null = $selected.Add($collector) }
}

# ---------------------------------------------------------------------------
# Output locations
# ---------------------------------------------------------------------------

if (-not $OutputPath) {
    $desktop = Join-Path $env:USERPROFILE 'Desktop'
    $OutputPath = if (Test-Path -LiteralPath $desktop) { $desktop } else { $env:TEMP }
}

try {
    if (-not (Test-Path -LiteralPath $OutputPath)) {
        $null = New-Item -ItemType Directory -Path $OutputPath -Force -ErrorAction Stop
    }
    $OutputPath = (Resolve-Path -LiteralPath $OutputPath -ErrorAction Stop).Path
}
catch {
    Write-Error ('Cannot use output path "{0}": {1}' -f $OutputPath, $_.Exception.Message)
    exit 1
}

$stamp        = Get-Date -Format 'yyyyMMdd-HHmmss'
$bundleName   = if ($Name) { $Name } else { '{0}-{1}' -f $env:COMPUTERNAME, $stamp }
$bundleName   = $bundleName -replace '[\\/:*?"<>|]', '-'
$stagingPath  = Join-Path ([System.IO.Path]::GetTempPath()) ('LogCollect-' + $bundleName)
$archivePath  = Join-Path $OutputPath ($bundleName + '.zip')

# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

$context = New-CollectContext -StagingPath $stagingPath -Days $Days `
    -MaxFileSizeMB $MaxFileSizeMB -MaxTotalSizeMB $MaxTotalSizeMB -PerfSampleSeconds $PerfSampleSeconds `
    -Redact:$Redact -IncludeBrowsingHistory:$IncludeBrowsingHistory -IncludeCrashDumps:$IncludeCrashDumps `
    -IncludeConnectivityTests:$IncludeConnectivityTests -BrowserProfile $BrowserProfile `
    -DryRun:$DryRun -Quiet:$Quiet -VerboseOutput:($VerbosePreference -ne 'SilentlyContinue')

Write-CollectLog -Message ('LogCollect {0} on {1}' -f $script:LogCollectVersion, $env:COMPUTERNAME)
Write-CollectLog -Message ('Collectors : {0}{1}' -f (($selected | ForEach-Object { $_.Name }) -join ', '),
    $(if ($usingDefaults) { ' (default set; use -All or named switches to change)' } else { '' }))
Write-CollectLog -Message ('Window     : last {0} day(s)' -f $Days)
Write-CollectLog -Message ('Staging    : {0}' -f $stagingPath)
Write-CollectLog -Message ('Elevated   : {0}' -f $context.IsAdmin)

if ($DryRun) { Write-CollectLog -Level WARN -Message 'Dry run: no collected data will be written.' }

if (-not $context.IsAdmin) {
    $needsAdmin = @($selected | Where-Object { $_.Elevated } | ForEach-Object { $_.Name })
    if ($needsAdmin.Count -gt 0) {
        Write-CollectLog -Level WARN -Message ('Not elevated. These collectors will be incomplete: {0}' -f ($needsAdmin -join ', '))
    }
}

foreach ($collector in $selected) {
    $context.CurrentCollector = $collector.Name
    $filesBefore = $context.Manifest.Count
    $started     = Get-Date

    Write-CollectLog -Message ('--- {0} ---' -f $collector.Name)

    $status = 'ok'
    $note   = ''
    try {
        if ($collector.Name -eq 'EventLogs' -and $EventChannel) {
            & $collector.Function -Context $context -Channel $EventChannel
        }
        else {
            & $collector.Function -Context $context
        }
    }
    catch {
        $status = 'error'
        $note   = $_.Exception.Message
        Add-CollectIssue -Context $context -Item $collector.Name -Reason $note
    }

    $elapsed = ((Get-Date) - $started).TotalSeconds
    $files   = $context.Manifest.Count - $filesBefore
    if ($status -eq 'ok' -and $files -eq 0) { $status = 'empty' }

    $null = $context.CollectorResults.Add([pscustomobject]@{
        Name    = $collector.Name
        Status  = $status
        Files   = $files
        Seconds = [math]::Round($elapsed, 1)
        Note    = $note
    })

    Write-CollectLog -Level $(if ($status -eq 'error') { 'ERROR' } else { 'OK' }) `
        -Message ('{0}: {1}, {2} file(s) in {3:N1}s' -f $collector.Name, $status, $files, $elapsed)
}

# Several of the Windows commands above return a non-zero code in normal use:
# query.exe does whenever it lists a user. Left alone, the last one becomes this
# script's own exit code and a good run looks like a failure to the caller.
$global:LASTEXITCODE = 0

# ---------------------------------------------------------------------------
# Redact, describe, package
# ---------------------------------------------------------------------------

if ($Redact -and -not $DryRun) {
    Write-CollectLog -Message '--- redaction ---'
    Invoke-RedactionPass -Context $context | Out-Null
}

Write-CollectManifest -Context $context | Out-Null
$summaryPath = Write-CollectSummary -Context $context

if ($DryRun) {
    Write-CollectLog -Level OK -Message 'Dry run complete. Nothing was archived.'
    Write-CollectLog -Message ('Would have written: {0}' -f $archivePath)
    if (-not $KeepStaging) { Remove-Item -LiteralPath $stagingPath -Recurse -Force -ErrorAction SilentlyContinue }
    return
}

if ($summaryPath -and -not $Quiet) {
    Write-Host ''
    Get-Content -LiteralPath $summaryPath | Select-Object -First 20 | ForEach-Object { Write-Host $_ -ForegroundColor Gray }
    Write-Host ''
}

if ($NoArchive) {
    Write-CollectLog -Level OK -Message ('Collection folder: {0}' -f $stagingPath)
    return
}

try {
    Write-CollectLog -Message 'Creating archive...'
    $archive = New-CollectArchive -SourceDirectory $stagingPath -DestinationPath $archivePath
    Write-CollectLog -Level OK -Message ('Archive : {0}' -f $archive.Path)
    Write-CollectLog -Level OK -Message ('Size    : {0}' -f $archive.Size)
    if ($archive.Sha256) { Write-CollectLog -Level OK -Message ('SHA256  : {0}' -f $archive.Sha256) }
}
catch {
    Write-CollectLog -Level ERROR -Message ('Could not create the archive: {0}' -f $_.Exception.Message)
    Write-CollectLog -Level WARN  -Message ('Collected data is still in {0}' -f $stagingPath)
    exit 1
}

if ($KeepStaging) {
    Write-CollectLog -Message ('Staging folder kept at {0}' -f $stagingPath)
}
else {
    Remove-Item -LiteralPath $stagingPath -Recurse -Force -ErrorAction SilentlyContinue
}
