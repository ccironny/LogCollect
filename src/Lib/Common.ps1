<#
    Common.ps1 - shared helpers used by every collector.

    Design rules for anything in here:
      * Never throw out of a collection helper. A diagnostic tool that dies
        half way through is worse than one that records what it could not get.
      * Everything that is collected, skipped or failed gets recorded so the
        resulting archive is self-describing.
#>

$script:CollectLogFile = $null
$script:CollectQuiet   = $false
$script:CollectVerbose = $false

function Write-CollectLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [AllowEmptyString()]
        [string]$Message,

        [ValidateSet('INFO', 'OK', 'WARN', 'ERROR', 'SKIP', 'DEBUG')]
        [string]$Level = 'INFO'
    )

    $stamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $line  = '{0} [{1,-5}] {2}' -f $stamp, $Level, $Message

    if ($script:CollectLogFile) {
        try { Add-Content -LiteralPath $script:CollectLogFile -Value $line -Encoding UTF8 -ErrorAction Stop }
        catch { }  # the log file itself must never break collection
    }

    if ($Level -eq 'DEBUG' -and -not $script:CollectVerbose) { return }
    if ($script:CollectQuiet -and $Level -notin @('WARN', 'ERROR')) { return }

    $color = switch ($Level) {
        'OK'    { 'Green' }
        'WARN'  { 'Yellow' }
        'ERROR' { 'Red' }
        'SKIP'  { 'DarkGray' }
        'DEBUG' { 'DarkGray' }
        default { 'Gray' }
    }
    Write-Host $line -ForegroundColor $color
}

function Test-IsAdministrator {
    [CmdletBinding()]
    param()
    try {
        $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

function Get-FriendlySize {
    [CmdletBinding()]
    param([Parameter(Mandatory)][double]$Bytes)

    $units = 'B', 'KB', 'MB', 'GB', 'TB'
    $index = 0
    $value = [double]$Bytes
    while ($value -ge 1024 -and $index -lt ($units.Count - 1)) {
        $value = $value / 1024
        $index++
    }
    if ($index -eq 0) { return ('{0:N0} {1}' -f $value, $units[$index]) }
    return ('{0:N2} {1}' -f $value, $units[$index])
}

function New-CollectContext {
    <#
        .SYNOPSIS
        Builds the state object that is threaded through every collector.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$StagingPath,
        [Parameter(Mandatory)][int]$Days,
        [int]$MaxFileSizeMB     = 100,
        [int]$MaxTotalSizeMB    = 2048,
        [int]$PerfSampleSeconds = 10,
        [switch]$Redact,
        [switch]$IncludeBrowsingHistory,
        [switch]$IncludeCrashDumps,
        [switch]$IncludeConnectivityTests,
        [string[]]$BrowserProfile,
        [switch]$DryRun,
        [switch]$Quiet,
        [switch]$VerboseOutput
    )

    $null = New-Item -ItemType Directory -Path $StagingPath -Force -ErrorAction SilentlyContinue

    $script:CollectLogFile = Join-Path $StagingPath 'collection.log'
    $script:CollectQuiet   = [bool]$Quiet
    $script:CollectVerbose = [bool]$VerboseOutput

    [pscustomobject]@{
        StagingPath              = $StagingPath
        LogFile                  = $script:CollectLogFile
        StartTime                = Get-Date
        Days                     = $Days
        Since                    = (Get-Date).AddDays(-$Days)
        MaxFileSizeBytes         = [int64]$MaxFileSizeMB * 1MB
        MaxTotalSizeBytes        = [int64]$MaxTotalSizeMB * 1MB
        PerfSampleSeconds        = $PerfSampleSeconds
        Redact                   = [bool]$Redact
        IncludeBrowsingHistory   = [bool]$IncludeBrowsingHistory
        IncludeCrashDumps        = [bool]$IncludeCrashDumps
        IncludeConnectivityTests = [bool]$IncludeConnectivityTests
        BrowserProfile           = $BrowserProfile
        DryRun                   = [bool]$DryRun
        IsAdmin                  = Test-IsAdministrator
        BytesCollected           = [int64]0
        Manifest                 = New-Object System.Collections.ArrayList
        Issues                   = New-Object System.Collections.ArrayList
        CollectorResults         = New-Object System.Collections.ArrayList
        CurrentCollector         = 'startup'
    }
}

function New-CollectDirectory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][string]$RelativePath
    )

    $full = Join-Path $Context.StagingPath $RelativePath
    if (-not (Test-Path -LiteralPath $full)) {
        $null = New-Item -ItemType Directory -Path $full -Force -ErrorAction SilentlyContinue
    }
    return $full
}

function Add-CollectIssue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][string]$Item,
        [Parameter(Mandatory)][string]$Reason,
        [ValidateSet('Skipped', 'Failed')][string]$Kind = 'Failed'
    )

    # Exception messages are often several lines; the summary lists one issue
    # per line, so collapse them here rather than at every call site.
    $flatReason = ($Reason -replace '\s+', ' ').Trim()

    $null = $Context.Issues.Add([pscustomobject]@{
        Collector = $Context.CurrentCollector
        Item      = $Item
        Kind      = $Kind
        Reason    = $flatReason
        Time      = (Get-Date).ToString('o')
    })

    $level = if ($Kind -eq 'Skipped') { 'SKIP' } else { 'WARN' }
    Write-CollectLog -Level $level -Message ('{0}: {1}' -f $Item, $flatReason)
}

function Add-ManifestEntry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][string]$Path,
        [string]$Source = '',
        [string]$Note   = ''
    )

    if (-not (Test-Path -LiteralPath $Path)) { return }

    $item     = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item -or $item.PSIsContainer) { return }
    $relative = $Path.Substring($Context.StagingPath.Length).TrimStart('\', '/')

    $null = $Context.Manifest.Add([pscustomobject]@{
        Collector = $Context.CurrentCollector
        File      = $relative
        Bytes     = $item.Length
        Size      = Get-FriendlySize -Bytes $item.Length
        Source    = $Source
        Note      = $Note
    })

    $Context.BytesCollected += $item.Length
}

function Test-CollectBudget {
    <#
        .SYNOPSIS
        Returns $true when there is still room in the total size budget.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [int64]$AdditionalBytes = 0
    )

    if ($Context.MaxTotalSizeBytes -le 0) { return $true }
    return (($Context.BytesCollected + $AdditionalBytes) -le $Context.MaxTotalSizeBytes)
}

function Test-NamePattern {
    <#
        .SYNOPSIS
        True when $Name matches any of the wildcard patterns in $Pattern.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Name,
        [string[]]$Pattern
    )

    if (-not $Pattern) { return $false }
    foreach ($candidate in $Pattern) {
        if ($Name -like $candidate) { return $true }
    }
    return $false
}

function Copy-LockedFile {
    <#
        .SYNOPSIS
        Copies a file that another process holds open (browser databases,
        active log files) by opening it with the widest possible share mode.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Destination
    )

    $share  = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    $source = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
    try {
        $target = [System.IO.File]::Create($Destination)
        try { $source.CopyTo($target) }
        finally { $target.Dispose() }
    }
    finally { $source.Dispose() }
}

function Copy-CollectItem {
    <#
        .SYNOPSIS
        Copies a single file into the staging tree, honouring the size budget
        and coping with files that are locked by a running process.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$DestinationDirectory,
        [string]$NewName,
        [string]$Note = ''
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Write-CollectLog -Level DEBUG -Message ('Not present: {0}' -f $Path)
        return $null
    }

    $file = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $file) { return $null }

    if ($Context.MaxFileSizeBytes -gt 0 -and $file.Length -gt $Context.MaxFileSizeBytes) {
        Add-CollectIssue -Context $Context -Kind Skipped -Item $Path -Reason (
            'file is {0}, over the {1} per-file limit' -f (Get-FriendlySize $file.Length), (Get-FriendlySize $Context.MaxFileSizeBytes))
        return $null
    }

    if (-not (Test-CollectBudget -Context $Context -AdditionalBytes $file.Length)) {
        Add-CollectIssue -Context $Context -Kind Skipped -Item $Path -Reason 'total size budget reached'
        return $null
    }

    if ($Context.DryRun) {
        Write-CollectLog -Level DEBUG -Message ('[dry-run] would copy {0}' -f $Path)
        return $null
    }

    if (-not (Test-Path -LiteralPath $DestinationDirectory)) {
        $null = New-Item -ItemType Directory -Path $DestinationDirectory -Force -ErrorAction SilentlyContinue
    }

    $leaf        = if ($NewName) { $NewName } else { $file.Name }
    $destination = Join-Path $DestinationDirectory $leaf

    try {
        Copy-Item -LiteralPath $Path -Destination $destination -Force -ErrorAction Stop
    }
    catch {
        try {
            Copy-LockedFile -Path $Path -Destination $destination
            $Note = (($Note, 'copied while locked by another process') | Where-Object { $_ }) -join '; '
        }
        catch {
            Add-CollectIssue -Context $Context -Item $Path -Reason $_.Exception.Message
            return $null
        }
    }

    Add-ManifestEntry -Context $Context -Path $destination -Source $Path -Note $Note
    return $destination
}

function Copy-CollectTree {
    <#
        .SYNOPSIS
        Copies a directory into staging with include/exclude filters, a file
        count cap and an age filter. Used for log directories such as CBS,
        WER and the browser crash report folders.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$DestinationDirectory,
        [string[]]$Include,
        [string[]]$Exclude,
        [int]$MaxFiles = 250,
        [switch]$Recurse,
        [switch]$RespectAgeFilter,
        [string]$Note = ''
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        Write-CollectLog -Level DEBUG -Message ('Not present: {0}' -f $Path)
        return 0
    }

    # Normalise before it is used as a prefix length below: a trailing
    # separator would make the Substring that rebuilds relative paths throw.
    $Path = $Path.TrimEnd([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)

    $params = @{ LiteralPath = $Path; File = $true; Force = $true; ErrorAction = 'SilentlyContinue' }
    if ($Recurse) { $params['Recurse'] = $true }

    $files = @(Get-ChildItem @params)
    if ($Include) {
        $files = @($files | Where-Object { Test-NamePattern -Name $_.Name -Pattern $Include })
    }
    if ($Exclude) {
        $files = @($files | Where-Object { -not (Test-NamePattern -Name $_.Name -Pattern $Exclude) })
    }
    if ($RespectAgeFilter) {
        $files = @($files | Where-Object { $_.LastWriteTime -ge $Context.Since })
    }

    $total = $files.Count
    $files = @($files | Sort-Object LastWriteTime -Descending | Select-Object -First $MaxFiles)
    if ($total -gt $files.Count) {
        Add-CollectIssue -Context $Context -Kind Skipped -Item $Path -Reason (
            'kept the {0} most recent of {1} files' -f $files.Count, $total)
    }

    $copied = 0
    foreach ($file in $files) {
        $relativeDir = if ($file.DirectoryName.Length -gt $Path.Length) {
            $file.DirectoryName.Substring($Path.Length).TrimStart('\', '/')
        } else { '' }
        $target      = if ($relativeDir) { Join-Path $DestinationDirectory $relativeDir } else { $DestinationDirectory }
        if (Copy-CollectItem -Context $Context -Path $file.FullName -DestinationDirectory $target -Note $Note) {
            $copied++
        }
    }

    return $copied
}

function Save-CollectText {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][string]$Path,
        [AllowNull()][AllowEmptyString()]$Content,
        [string]$Source = '',
        [string]$Note   = ''
    )

    if ($Context.DryRun) { return $null }

    $directory = Split-Path -Parent $Path
    if ($directory -and -not (Test-Path -LiteralPath $directory)) {
        $null = New-Item -ItemType Directory -Path $directory -Force -ErrorAction SilentlyContinue
    }

    try {
        $text = if ($null -eq $Content) { '' } elseif ($Content -is [string]) { $Content } else { ($Content | Out-String -Width 4096) }
        Set-Content -LiteralPath $Path -Value $text -Encoding UTF8 -ErrorAction Stop
        Add-ManifestEntry -Context $Context -Path $Path -Source $Source -Note $Note
        return $Path
    }
    catch {
        Add-CollectIssue -Context $Context -Item $Path -Reason $_.Exception.Message
        return $null
    }
}

function Invoke-CollectCommand {
    <#
        .SYNOPSIS
        Runs a diagnostic command and stores its output under the staging tree.

        .DESCRIPTION
        Failures are recorded as issues rather than thrown, so one missing
        cmdlet on an old build cannot abort the run. Output format is chosen
        with -As: Text (default), Csv, Json or List.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][scriptblock]$Script,
        [Parameter(Mandatory)][string]$Directory,
        [ValidateSet('Text', 'Csv', 'Json', 'List')][string]$As = 'Text',
        [switch]$RequiresAdmin,
        [string]$Note = ''
    )

    if ($RequiresAdmin -and -not $Context.IsAdmin) {
        Add-CollectIssue -Context $Context -Kind Skipped -Item $Name -Reason 'requires an elevated session'
        return $null
    }

    if ($Context.DryRun) {
        Write-CollectLog -Level DEBUG -Message ('[dry-run] would run {0}' -f $Name)
        return $null
    }

    $extension = switch ($As) { 'Csv' { 'csv' } 'Json' { 'json' } default { 'txt' } }
    $path      = Join-Path $Directory ('{0}.{1}' -f $Name, $extension)

    if (-not (Test-Path -LiteralPath $Directory)) {
        $null = New-Item -ItemType Directory -Path $Directory -Force -ErrorAction SilentlyContinue
    }

    try {
        $result = & $Script 2>&1
    }
    catch {
        Add-CollectIssue -Context $Context -Item $Name -Reason $_.Exception.Message
        return $null
    }

    if ($null -eq $result -or ($result -is [array] -and $result.Count -eq 0)) {
        Write-CollectLog -Level DEBUG -Message ('{0} produced no output' -f $Name)
        return $null
    }

    try {
        switch ($As) {
            'Csv'  { $result | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8 -ErrorAction Stop }
            'Json' { $result | ConvertTo-Json -Depth 5 -ErrorAction Stop | Set-Content -LiteralPath $path -Encoding UTF8 -ErrorAction Stop }
            'List' { $result | Format-List * | Out-String -Width 4096 | Set-Content -LiteralPath $path -Encoding UTF8 -ErrorAction Stop }
            default { $result | Out-String -Width 4096 | Set-Content -LiteralPath $path -Encoding UTF8 -ErrorAction Stop }
        }
    }
    catch {
        Add-CollectIssue -Context $Context -Item $Name -Reason $_.Exception.Message
        return $null
    }

    Add-ManifestEntry -Context $Context -Path $path -Source $Name -Note $Note
    Write-CollectLog -Level DEBUG -Message ('Captured {0}' -f $Name)
    return $path
}

function Get-CollectFileVersion {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try { return (Get-Item -LiteralPath $Path -ErrorAction Stop).VersionInfo.ProductVersion }
    catch { return $null }
}

function Get-UserProfileRoot {
    <#
        .SYNOPSIS
        Returns the profile directories to inspect for per-user data.

        .DESCRIPTION
        Defaults to the profile running the script. With -AllUsers (and
        elevation) every local profile under the profile root is returned,
        which is what you want when collecting from a machine where the
        problem user is not the one logged on.
    #>
    [CmdletBinding()]
    param([switch]$AllUsers)

    if (-not $AllUsers) {
        return @([pscustomobject]@{ Name = $env:USERNAME; Path = $env:USERPROFILE })
    }

    $root = Split-Path -Parent $env:USERPROFILE
    Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notin @('Public', 'Default', 'Default User', 'All Users') } |
        ForEach-Object { [pscustomobject]@{ Name = $_.Name; Path = $_.FullName } }
}
