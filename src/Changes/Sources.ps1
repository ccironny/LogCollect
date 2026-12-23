<#
    Sources.ps1 - reads the history Windows already keeps.

    Read only. Every source is optional: one that is missing, empty or blocked
    is recorded in the coverage list, which the report prints, because "we
    found nothing" and "we could not look" must never look the same.
#>

# Which events to read. Named fields need the event's XML, which is slower to
# get, so it is only asked for where the converters use it.
$script:EventQuery = @(
    @{ Log = 'Application'; Provider = 'MsiInstaller';                Id = @(1033, 1034, 1036); Fields = $false; Type = 'Change' }
    @{ Log = 'System';      Provider = 'Service Control Manager';     Id = @(7045);             Fields = $true;  Type = 'Change' }
    @{ Log = 'System';      Provider = 'Microsoft-Windows-WindowsUpdateClient'; Id = @(19);     Fields = $true;  Type = 'Change' }
    @{ Log = 'Microsoft-Windows-Kernel-PnP/Configuration'; Provider = 'Microsoft-Windows-Kernel-PnP'; Id = @(400); Fields = $true; Type = 'Change' }

    @{ Log = 'System';      Provider = 'Microsoft-Windows-WER-SystemErrorReporting'; Id = @(1001); Fields = $false; Type = 'Symptom' }
    @{ Log = 'System';      Provider = 'Microsoft-Windows-Kernel-Power'; Id = @(41);            Fields = $true;  Type = 'Symptom' }
    @{ Log = 'System';      Provider = 'Display';                     Id = @(4101);             Fields = $false; Type = 'Symptom' }
    @{ Log = 'System';      Provider = 'Microsoft-Windows-WHEA-Logger'; Id = @(1, 18, 19, 20, 46, 47); Fields = $false; Type = 'Symptom' }
    @{ Log = 'System';      Provider = 'disk';                        Id = @(7, 11, 51, 153);   Fields = $false; Type = 'Symptom' }
    @{ Log = 'System';      Provider = 'storahci';                    Id = @(11, 129);          Fields = $false; Type = 'Symptom' }
    @{ Log = 'System';      Provider = 'stornvme';                    Id = @(11, 129);          Fields = $false; Type = 'Symptom' }
    @{ Log = 'System';      Provider = 'Microsoft-Windows-Ntfs';      Id = @(55);               Fields = $false; Type = 'Symptom' }
    @{ Log = 'System';      Provider = 'Service Control Manager';     Id = @(7000, 7001, 7022, 7023, 7024, 7026, 7031, 7034); Fields = $true; Type = 'Symptom' }
    @{ Log = 'System';      Provider = 'Microsoft-Windows-WindowsUpdateClient'; Id = @(20);     Fields = $true;  Type = 'Symptom' }
    @{ Log = 'Application'; Provider = 'Application Error';           Id = @(1000);             Fields = $false; Type = 'Symptom' }
    @{ Log = 'Application'; Provider = 'Application Hang';            Id = @(1002);             Fields = $false; Type = 'Symptom' }
    @{ Log = 'Application'; Provider = 'Windows Error Reporting';     Id = @(1001);             Fields = $false; Type = 'Symptom' }
    @{ Log = 'Microsoft-Windows-Kernel-PnP/Configuration'; Provider = 'Microsoft-Windows-Kernel-PnP'; Id = @(411); Fields = $true; Type = 'Symptom' }
)

function New-CoverageEntry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][ValidateSet('Read', 'Empty', 'Unavailable')][string]$Status,
        [int]$Found = 0,
        [Nullable[datetime]]$Oldest,
        [string]$Note = ''
    )
    [pscustomobject]@{ Name = $Name; Status = $Status; Found = $Found; Oldest = $Oldest; Note = ($Note -replace '\s+', ' ').Trim() }
}

function Read-EventRecord {
    <#
        .SYNOPSIS
        Runs one event query and returns plain records.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Query, [Parameter(Mandatory)][datetime]$Since, [int]$MaxEvents = 3000)

    $filter = @{ LogName = $Query.Log; ProviderName = $Query.Provider; Id = $Query.Id; StartTime = $Since }
    try { $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction Stop) }
    catch {
        # An empty result is reported as an error, and so is a provider that
        # this machine does not have. Neither means the log was unreadable.
        if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound|NoMatchingProvidersFound|LogsAndProvidersDontOverlap') { return }
        throw
    }

    foreach ($item in $events) {
        $fields = @{}
        if ($Query.Fields) {
            foreach ($node in @(([xml]$item.ToXml()).Event.EventData.Data)) {
                if ($node -and $node.Name) { $fields[$node.Name] = $node.'#text' }
            }
        }
        [pscustomobject]@{
            Time     = $item.TimeCreated
            Provider = $item.ProviderName
            Id       = [int]$item.Id
            Values   = @($item.Properties | ForEach-Object { $_.Value })
            Fields   = $fields
        }
    }
}

function Add-DriverVendor {
    <#
        .SYNOPSIS
        Looks up who made a newly registered driver, and drops Windows' own.

        .DESCRIPTION
        Windows registers its built-in drivers the first time they are needed,
        in the same log and the same folder as third-party ones. The file's own
        version details are what tells them apart.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory, ValueFromPipeline)]$Change)

    process {
        if ($Change.Kind -ne 'KernelService') { return $Change }
        $path = Resolve-DriverPath -Path $Change.Path -SystemRoot $env:SystemRoot
        try { $Change.Vendor = [string](Get-Item -LiteralPath $path -ErrorAction Stop).VersionInfo.CompanyName }
        catch { return $Change }   # gone or unreadable: keep it, without a vendor
        if ((Get-VendorKey $Change.Vendor) -eq 'microsoft') { return }
        return $Change
    }
}

function Read-UpdateHistory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][datetime]$Since)

    $searcher = (New-Object -ComObject Microsoft.Update.Session -ErrorAction Stop).CreateUpdateSearcher()
    $count    = $searcher.GetTotalHistoryCount()
    if ($count -le 0) { return }

    foreach ($entry in $searcher.QueryHistory(0, [math]::Min($count, 1000))) {
        # Installs that worked, with or without complaints.
        if ($entry.Operation -ne 1 -or $entry.ResultCode -notin @(2, 3)) { continue }
        # This API reports UTC without saying so.
        $time = [datetime]::SpecifyKind($entry.Date, [DateTimeKind]::Utc).ToLocalTime()
        if ($time -lt $Since) { continue }
        ConvertFrom-UpdateTitle -Time $time -Title $entry.Title -Source 'Windows Update history'
    }
}

function Read-DriverInstallLog {
    [CmdletBinding()]
    param([Parameter(Mandatory)][datetime]$Since, [string]$Folder = (Join-Path $env:SystemRoot 'INF'))

    # Windows rotates this log, so older sections can be in a second file.
    $files = @(Get-ChildItem -LiteralPath $Folder -Filter 'setupapi.dev*.log' -File -ErrorAction Stop)
    if (-not $files.Count) { throw 'setupapi.dev.log is not there.' }

    foreach ($file in $files) {
        if ($file.LastWriteTime -lt $Since) { continue }
        # The file is often tens of thousands of lines and may be open.
        $share  = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
        $stream = [System.IO.File]::Open($file.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
        $reader = New-Object System.IO.StreamReader($stream)
        try { $lines = @($reader.ReadToEnd() -split "`r?`n" -match '^(>>>|<<<)|Provider:|Class GUID:|Driver Version:|already') }
        finally { $reader.Dispose() }

        ConvertFrom-SetupApiLog -Line $lines | Where-Object { $_.Time -ge $Since }
    }
}

function Read-InstalledProgram {
    [CmdletBinding()]
    param([Parameter(Mandatory)][datetime]$Since)

    $hives = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($entry in @(Get-ItemProperty -Path $hives -ErrorAction SilentlyContinue)) {
        ConvertFrom-UninstallEntry -Entry $entry | Where-Object { $_.Time -ge $Since.Date }
    }
}

function Read-WindowsInstall {
    [CmdletBinding()]
    param([Parameter(Mandatory)][datetime]$Since)

    # A feature update rewrites this date, which makes it the one reliable
    # record of the upgrade: the logs themselves start afresh.
    $current = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
    if (-not $current.InstallDate) { return }
    $epoch = New-Object datetime(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
    $time  = $epoch.AddSeconds([double]$current.InstallDate).ToLocalTime()
    if ($time -lt $Since) { return }
    New-ChangeRecord -Time $time -Kind FeatureUpdate -Version ([string]$current.DisplayVersion) -Vendor 'Microsoft' `
        -Title ('Windows {0} installed or upgraded' -f $current.DisplayVersion) -Source 'Windows setup record'
}

function Get-MachineTimeline {
    <#
        .SYNOPSIS
        Reads every source and returns one timeline for the analysis.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][int]$Days)

    $now      = Get-Date
    $since    = $now.AddDays(-$Days)
    $changes  = New-Object System.Collections.ArrayList
    $symptoms = New-Object System.Collections.ArrayList
    $coverage = New-Object System.Collections.ArrayList

    # Event logs, grouped so that coverage is reported once per log.
    foreach ($group in ($script:EventQuery | Group-Object { $_.Log })) {
        $found = 0
        $notes = @()
        foreach ($query in $group.Group) {
            try {
                foreach ($record in @(Read-EventRecord -Query $query -Since $since)) {
                    if (-not $record) { continue }
                    # Add to each list by name. "$target = if (...) { $changes }"
                    # would unroll the list, and an empty one becomes $null.
                    if ($query.Type -eq 'Change') {
                        foreach ($item in @(ConvertFrom-ChangeEvent -Record $record | Add-DriverVendor)) { if ($item) { $null = $changes.Add($item); $found++ } }
                    }
                    else {
                        foreach ($item in @(ConvertFrom-SymptomEvent -Record $record)) { if ($item) { $null = $symptoms.Add($item); $found++ } }
                    }
                }
            }
            catch { $notes += ('{0}: {1}' -f $query.Provider, $_.Exception.Message) }
        }

        $oldest = $null
        try { $oldest = (Get-WinEvent -LogName $group.Name -Oldest -MaxEvents 1 -ErrorAction Stop).TimeCreated }
        catch { $notes += $_.Exception.Message }

        $status = if ($notes.Count -and -not $found) { 'Unavailable' } elseif ($found) { 'Read' } else { 'Empty' }
        $null = $coverage.Add((New-CoverageEntry -Name ('{0} log' -f $group.Name) -Status $status -Found $found -Oldest $oldest `
            -Note ((@($notes) | Select-Object -Unique) -join '; ')))
    }

    foreach ($source in @(
        @{ Name = 'Windows Update history';  Read = { Read-UpdateHistory    -Since $since } }
        @{ Name = 'Driver install log';      Read = { Read-DriverInstallLog -Since $since } }
        @{ Name = 'Installed programs list'; Read = { Read-InstalledProgram -Since $since } }
        @{ Name = 'Windows setup record';    Read = { Read-WindowsInstall   -Since $since } }
    )) {
        try {
            $items = @(& $source.Read | Where-Object { $_ })
            foreach ($item in $items) { $null = $changes.Add($item) }
            $null = $coverage.Add((New-CoverageEntry -Name $source.Name -Status $(if ($items.Count) { 'Read' } else { 'Empty' }) -Found $items.Count))
        }
        catch { $null = $coverage.Add((New-CoverageEntry -Name $source.Name -Status Unavailable -Note $_.Exception.Message)) }
    }

    $boots = @()
    try {
        $boots = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 12; StartTime = $since } `
            -MaxEvents 500 -ErrorAction Stop | ForEach-Object { $_.TimeCreated })
    }
    catch { $boots = @() }

    $windows = ''
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $windows = ('{0} (build {1})' -f $os.Caption, $os.BuildNumber) -replace '^Microsoft ', ''
    }
    catch { $windows = 'Windows' }

    [pscustomobject]@{
        SchemaVersion = 1
        Computer      = $env:COMPUTERNAME
        Windows       = $windows
        Elevated      = Test-IsAdministrator
        Redacted      = $false
        WindowStart   = $since
        WindowEnd     = $now
        Changes       = @($changes)
        Symptoms      = @($symptoms)
        Boots         = @($boots)
        Coverage      = @($coverage)
    }
}

# ---------------------------------------------------------------------------
# Saving, loading and scrubbing
# ---------------------------------------------------------------------------

function ConvertTo-PlainTime {
    # Wall-clock time with no offset, so a timeline opened in another time zone
    # still shows the hours the user remembers.
    [CmdletBinding()]
    param($Time)
    if ($null -eq $Time) { return $null }
    return ([datetime]$Time).ToString('yyyy-MM-ddTHH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture)
}

function ConvertFrom-PlainTime {
    [CmdletBinding()]
    param($Text)
    if ($null -eq $Text -or $Text -eq '') { return $null }
    # PowerShell 7 has already made a date of it. Windows PowerShell has not.
    if ($Text -is [datetime]) { return $Text }
    return [datetime]::Parse([string]$Text, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None)
}

function Export-Timeline {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Timeline, [Parameter(Mandatory)][string]$Path)

    $copy = $Timeline | Select-Object *
    $copy.WindowStart = ConvertTo-PlainTime $Timeline.WindowStart
    $copy.WindowEnd   = ConvertTo-PlainTime $Timeline.WindowEnd
    $copy.Boots       = @($Timeline.Boots | ForEach-Object { ConvertTo-PlainTime $_ })
    $copy.Changes     = @($Timeline.Changes  | ForEach-Object { $row = $_ | Select-Object *; $row.Time = ConvertTo-PlainTime $_.Time; $row })
    $copy.Symptoms    = @($Timeline.Symptoms | ForEach-Object { $row = $_ | Select-Object *; $row.Time = ConvertTo-PlainTime $_.Time; $row })
    $copy.Coverage    = @($Timeline.Coverage | ForEach-Object { $row = $_ | Select-Object *; $row.Oldest = ConvertTo-PlainTime $_.Oldest; $row })
    $copy | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction Stop
}

function Import-Timeline {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    $timeline = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
    if ($timeline.SchemaVersion -ne 1) { throw ('{0} is not a timeline this version can read.' -f $Path) }

    $timeline.WindowStart = ConvertFrom-PlainTime $timeline.WindowStart
    $timeline.WindowEnd   = ConvertFrom-PlainTime $timeline.WindowEnd
    $timeline.Boots       = @(@($timeline.Boots) | Where-Object { $_ } | ForEach-Object { ConvertFrom-PlainTime $_ })
    foreach ($row in @($timeline.Changes) + @($timeline.Symptoms)) { if ($row) { $row.Time = ConvertFrom-PlainTime $row.Time } }
    foreach ($row in @($timeline.Coverage)) { if ($row) { $row.Oldest = ConvertFrom-PlainTime $row.Oldest } }
    return $timeline
}

function Protect-Timeline {
    <#
        .SYNOPSIS
        Scrubs names and other identifiers from every text value in place.

        .DESCRIPTION
        Runs before the analysis rather than on the finished page, so nothing
        derived from the timeline can carry an identifier past it.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Timeline, [Parameter(Mandatory)]$RuleSet)

    foreach ($row in @($Timeline.Changes) + @($Timeline.Symptoms) + @($Timeline.Coverage)) {
        if (-not $row) { continue }
        foreach ($property in $row.PSObject.Properties) {
            if ($property.Value -is [string] -and $property.Value) {
                $property.Value = Invoke-Redaction -Text $property.Value -RuleSet $RuleSet
            }
        }
    }
    $Timeline.Computer = '<HOSTNAME>'
    $Timeline.Redacted = $true
    return $Timeline
}
