<#
    Archive.ps1 - manifest, summary and zip creation.
#>

function Write-CollectManifest {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $Context.CurrentCollector = 'manifest'

    $payload = [pscustomobject]@{
        Tool            = 'LogCollect'
        Version         = $script:LogCollectVersion
        SchemaVersion   = 1
        Computer        = $env:COMPUTERNAME
        User            = $env:USERNAME
        Elevated        = $Context.IsAdmin
        StartedUtc      = $Context.StartTime.ToUniversalTime().ToString('o')
        CompletedUtc    = (Get-Date).ToUniversalTime().ToString('o')
        WindowDays      = $Context.Days
        WindowStartUtc  = $Context.Since.ToUniversalTime().ToString('o')
        Redacted        = $Context.Redact
        Options         = [pscustomobject]@{
            IncludeBrowsingHistory   = $Context.IncludeBrowsingHistory
            IncludeCrashDumps        = $Context.IncludeCrashDumps
            IncludeConnectivityTests = $Context.IncludeConnectivityTests
            MaxFileSizeBytes         = $Context.MaxFileSizeBytes
            MaxTotalSizeBytes        = $Context.MaxTotalSizeBytes
        }
        Collectors      = @($Context.CollectorResults)
        Files           = @($Context.Manifest)
        Issues          = @($Context.Issues)
    }

    $path = Join-Path $Context.StagingPath 'manifest.json'
    try {
        $payload | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $path -Encoding UTF8 -ErrorAction Stop
        return $path
    }
    catch {
        Write-CollectLog -Level WARN -Message ('Could not write manifest.json: {0}' -f $_.Exception.Message)
        return $null
    }
}

function Write-CollectSummary {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $Context.CurrentCollector = 'summary'
    $elapsed = (Get-Date) - $Context.StartTime
    $lines   = New-Object System.Collections.ArrayList

    function Add-Line { param([string]$Text = '') $null = $lines.Add($Text) }

    Add-Line 'LogCollect diagnostic bundle'
    Add-Line '============================'
    Add-Line
    Add-Line ('Computer        : {0}' -f $env:COMPUTERNAME)
    Add-Line ('Collected by    : {0}{1}' -f $env:USERNAME, $(if ($Context.IsAdmin) { ' (elevated)' } else { ' (not elevated)' }))
    Add-Line ('Started         : {0}' -f $Context.StartTime.ToString('yyyy-MM-dd HH:mm:ss zzz'))
    Add-Line ('Duration        : {0:N0}m {1:N0}s' -f [math]::Floor($elapsed.TotalMinutes), $elapsed.Seconds)
    Add-Line ('Time window     : last {0} day(s), since {1}' -f $Context.Days, $Context.Since.ToString('yyyy-MM-dd HH:mm'))
    Add-Line ('Files collected : {0} ({1})' -f $Context.Manifest.Count, (Get-FriendlySize $Context.BytesCollected))
    Add-Line ('Redaction       : {0}' -f $(if ($Context.Redact) { 'on (best effort, text files only)' } else { 'off' }))
    Add-Line

    if (-not $Context.IsAdmin) {
        Add-Line 'NOTE: this run was not elevated. The Security event log, firewall logs,'
        Add-Line '      Defender support logs and several other sources were unavailable.'
        Add-Line '      Re-run from an administrator prompt for a complete bundle.'
        Add-Line
    }

    Add-Line 'Collectors'
    Add-Line '----------'
    foreach ($result in $Context.CollectorResults) {
        Add-Line ('  {0,-16} {1,-9} {2,5} file(s)  {3:N1}s  {4}' -f
            $result.Name, $result.Status, $result.Files, $result.Seconds, $result.Note)
    }
    Add-Line

    Add-Line 'Contents by folder'
    Add-Line '------------------'
    $grouped = $Context.Manifest | Group-Object { ($_.File -split '[\\/]')[0] } | Sort-Object Name
    foreach ($group in $grouped) {
        $bytes = ($group.Group | Measure-Object -Property Bytes -Sum).Sum
        Add-Line ('  {0,-24} {1,5} file(s)  {2}' -f $group.Name, $group.Count, (Get-FriendlySize ([double]$bytes)))
    }
    Add-Line

    $failed  = @($Context.Issues | Where-Object { $_.Kind -eq 'Failed' })
    $skipped = @($Context.Issues | Where-Object { $_.Kind -eq 'Skipped' })

    Add-Line ('Skipped items ({0})' -f $skipped.Count)
    Add-Line '------------------'
    if ($skipped.Count -eq 0) { Add-Line '  none' }
    foreach ($issue in ($skipped | Select-Object -First 60)) {
        Add-Line ('  [{0}] {1} - {2}' -f $issue.Collector, $issue.Item, $issue.Reason)
    }
    if ($skipped.Count -gt 60) { Add-Line ('  ... and {0} more, see manifest.json' -f ($skipped.Count - 60)) }
    Add-Line

    Add-Line ('Failures ({0})' -f $failed.Count)
    Add-Line '-------------'
    if ($failed.Count -eq 0) { Add-Line '  none' }
    foreach ($issue in ($failed | Select-Object -First 60)) {
        Add-Line ('  [{0}] {1} - {2}' -f $issue.Collector, $issue.Item, $issue.Reason)
    }
    if ($failed.Count -gt 60) { Add-Line ('  ... and {0} more, see manifest.json' -f ($failed.Count - 60)) }
    Add-Line

    Add-Line 'Handling'
    Add-Line '--------'
    Add-Line '  This bundle describes one machine and the software on it. Treat it as'
    Add-Line '  confidential. Even with redaction enabled, event logs, crash reports and'
    Add-Line '  browser diagnostics can contain file names, URLs and account names.'
    Add-Line '  Binary artefacts (.evtx, .dmp, SQLite databases) are never redacted.'
    Add-Line
    Add-Line '  Passwords, cookies and browser login databases are never collected.'
    Add-Line '  See README.md in the LogCollect repository for the full exclusion list.'

    $path = Join-Path $Context.StagingPath 'SUMMARY.txt'
    try {
        Set-Content -LiteralPath $path -Value ($lines -join [Environment]::NewLine) -Encoding UTF8 -ErrorAction Stop
        return $path
    }
    catch {
        Write-CollectLog -Level WARN -Message ('Could not write SUMMARY.txt: {0}' -f $_.Exception.Message)
        return $null
    }
}

function New-CollectArchive {
    <#
        .SYNOPSIS
        Zips the staging folder and returns the archive path plus its hash.

        .DESCRIPTION
        Uses System.IO.Compression directly rather than Compress-Archive: it is
        considerably faster on the thousands of small files a full run produces,
        and it is not subject to the 2 GB limit of the Windows PowerShell 5.1
        implementation.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SourceDirectory,
        [Parameter(Mandatory)][string]$DestinationPath,
        [ValidateSet('Optimal', 'Fastest', 'NoCompression')][string]$CompressionLevel = 'Optimal'
    )

    if (Test-Path -LiteralPath $DestinationPath) {
        Remove-Item -LiteralPath $DestinationPath -Force -ErrorAction SilentlyContinue
    }

    $parent = Split-Path -Parent $DestinationPath
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        $null = New-Item -ItemType Directory -Path $parent -Force -ErrorAction SilentlyContinue
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    [System.IO.Compression.ZipFile]::CreateFromDirectory(
        $SourceDirectory,
        $DestinationPath,
        [System.IO.Compression.CompressionLevel]::$CompressionLevel,
        $false)

    $item = Get-Item -LiteralPath $DestinationPath
    $hash = $null
    try { $hash = (Get-FileHash -LiteralPath $DestinationPath -Algorithm SHA256 -ErrorAction Stop).Hash }
    catch { }

    [pscustomobject]@{
        Path   = $item.FullName
        Bytes  = $item.Length
        Size   = Get-FriendlySize -Bytes $item.Length
        Sha256 = $hash
    }
}
