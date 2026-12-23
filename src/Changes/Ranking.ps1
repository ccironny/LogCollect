<#
    Ranking.ps1 - decides which change best explains a problem.

    Fixed rules, no model. Each suspect is scored on three things:

      link      0-45  does the crash itself point at the thing that changed?
      timing    0-40  how soon before the problem did it take effect?
      kind      0-20  can this kind of change cause this kind of problem?

    Timing alone can never earn high confidence. Two things happening close
    together is a reason to look, not a finding, and the report says so.
#>

$script:TimingHalfLifeHours = 48
$script:SuspectThreshold    = 25

# How bad each symptom is, used to choose which problem to explain when the
# user has not said.
$script:SymptomWeight = @{
    BlueScreen = 10; HardwareError = 8; DiskError = 8; DisplayReset = 7; PowerLoss = 6
    AppCrash = 4; AppHang = 3
    # Windows logs these on healthy machines too, so they only win when there is
    # nothing a person would have noticed.
    DeviceFailure = 2; ServiceFailure = 1; UpdateFailure = 1
}

# Symptoms that share a cause when they start together: a failing graphics
# driver shows up as resets, blue screens and hard restarts.
$script:SystemSymptoms = @('BlueScreen', 'PowerLoss', 'DisplayReset', 'HardwareError', 'DiskError')

# Words too common in program names to identify anything.
$script:GenericWords = @('setup', 'update', 'updater', 'launcher', 'helper', 'service', 'windows', 'microsoft',
                         'client', 'desktop', 'application', 'program', 'host', 'system', 'installer', 'player',
                         'manager', 'server', 'tool', 'tools', 'driver', 'software', 'edition', 'version', 'main')

# ---------------------------------------------------------------------------
# Tidying the change list
# ---------------------------------------------------------------------------

function Merge-ChangeRecord {
    <#
        .SYNOPSIS
        Folds the several records Windows keeps of one change into one.

        .DESCRIPTION
        One graphics driver update can appear in Windows Update history, the
        driver install log and the device log, once per device it serves. Left
        alone it would fill every suspect slot by itself.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Change)

    $merged = New-Object System.Collections.ArrayList

    foreach ($item in @($Change | Where-Object { $_ } | Sort-Object Time)) {
        $match = $null
        for ($i = $merged.Count - 1; $i -ge 0 -and -not $match; $i--) {
            if (Test-SameChange -First $merged[$i] -Second $item) { $match = $merged[$i] }
        }

        if (-not $match) {
            $copy = $item | Select-Object *
            $copy | Add-Member -NotePropertyName Sources -NotePropertyValue @($item.Source) -Force
            $copy | Add-Member -NotePropertyName Classes -NotePropertyValue @(@($item.DeviceClass) | Where-Object { $_ }) -Force
            $null = $merged.Add($copy)
            continue
        }

        if ($match.Sources -notcontains $item.Source) { $match.Sources = @($match.Sources) + $item.Source }
        if ($item.DeviceClass -and $match.Classes -notcontains $item.DeviceClass) { $match.Classes = @($match.Classes) + $item.DeviceClass }
        # The package record says what the driver is for. The service does not.
        if ($match.Kind -eq 'KernelService' -and $item.Kind -eq 'Driver') {
            $match.Kind  = 'Driver'
            $match.Title = $item.Title
        }
        if (-not $match.Version) { $match.Version = $item.Version }
        if (-not $match.Path)    { $match.Path    = $item.Path }
        if (-not $match.Vendor)  { $match.Vendor  = $item.Vendor }
        # An exact time beats a bare date for the same event.
        if ($match.Precision -eq 'Day' -and $item.Precision -eq 'Exact') {
            $match.Time      = $item.Time
            $match.Precision = 'Exact'
        }
    }

    foreach ($item in $merged) {
        if ($item.Kind -eq 'Driver' -and $item.Classes.Count -gt 1) {
            $item.Title = '{0} drivers ({1})' -f $item.Vendor, ((@($item.Classes) | ForEach-Object { $_.ToLowerInvariant() }) -join ', ')
        }
    }

    return @($merged | Sort-Object Time)
}

function Get-ChangeFolder {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Change)

    if ($Change.Path -notmatch '^[A-Za-z]:\\.+') { return '' }
    $folder = $Change.Path
    if ($folder -match '\.(exe|ico|dll|sys)$') { $folder = $folder.Substring(0, $folder.LastIndexOf('\')) }
    $folder = $folder.TrimEnd('\')
    # Some installers register a shared folder. Everything would match that.
    if ($folder -match '^[A-Za-z]:(\\(Windows|Program Files( \(x86\))?|ProgramData)(\\System32)?)?$') { return '' }
    return $folder
}

function Test-PathInside {
    [CmdletBinding()]
    param([string]$Path, [string]$Folder)

    if (-not $Path -or -not $Folder) { return $false }
    return $Path.Trim('"').StartsWith($Folder + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Test-SameChange {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$First, [Parameter(Mandatory)]$Second)

    $hours   = [math]::Abs(($Second.Time - $First.Time).TotalHours)
    $sameDay = $First.Time.Date -eq $Second.Time.Date

    # A service or driver that lives in a program's own folder arrived with it.
    if ($First.Kind -in @('AppInstalled', 'AppUpdated') -and $Second.Kind -in @('Service', 'KernelService') -and $sameDay) {
        return (Test-PathInside -Path $Second.Path -Folder (Get-ChangeFolder -Change $First))
    }

    # A driver package and the service that runs it are logged separately.
    if (($First.Kind -eq 'Driver' -and $Second.Kind -eq 'KernelService') -or ($First.Kind -eq 'KernelService' -and $Second.Kind -eq 'Driver')) {
        return ($First.Vendor -and $hours -le 0.5 -and (Get-VendorKey $First.Vendor) -eq (Get-VendorKey $Second.Vendor))
    }

    if ($First.Kind -in @('Driver', 'Firmware') -and $First.Kind -eq $Second.Kind) {
        if ((Get-VendorKey $First.Vendor) -ne (Get-VendorKey $Second.Vendor)) { return $false }
        if ($First.Version -and $First.Version -eq $Second.Version -and $hours -le 24) { return $true }
        # A vendor's installer lays down several packages in one sitting.
        return ($hours -le 0.5)
    }

    if ($First.Kind -in @('WindowsUpdate', 'FeatureUpdate') -and $Second.Kind -in @('WindowsUpdate', 'FeatureUpdate')) {
        if ($First.Version) { return ($First.Version -eq $Second.Version -and $hours -le 48) }
        return ($First.Title -eq $Second.Title -and $hours -le 48)
    }

    if ($First.Kind -in @('AppInstalled', 'AppUpdated') -and $Second.Kind -in @('AppInstalled', 'AppUpdated')) {
        return ($First.Title -eq $Second.Title -and ($sameDay -or $hours -le 1))
    }

    return ($First.Kind -eq $Second.Kind -and $First.Title -eq $Second.Title -and $hours -le 1)
}

function Remove-DuplicateSymptom {
    <#
        .SYNOPSIS
        Drops the restart record that follows every blue screen.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Symptom)

    $all    = @($Symptom | Where-Object { $_ } | Sort-Object Time)
    $proper = @($all | Where-Object { $_.Kind -eq 'BlueScreen' -and $_.Source -eq 'System log' })

    return @($all | Where-Object {
        $item = $_
        $isRestart = $item.Kind -eq 'PowerLoss' -or $item.Source -like '*restart record*'
        if (-not $isRestart) { return $true }
        -not @($proper | Where-Object { [math]::Abs(($_.Time - $item.Time).TotalMinutes) -le 15 }).Count
    })
}

# ---------------------------------------------------------------------------
# Choosing the problem
# ---------------------------------------------------------------------------

function Get-Problem {
    <#
        .SYNOPSIS
        Picks the problem to explain and when it began.

        .DESCRIPTION
        With -When the user's word is taken for the start. Otherwise the start
        is the first time Windows logged the most serious recurring symptom.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Symptom,
        [Parameter(Mandatory)][datetime]$WindowStart,
        [Parameter(Mandatory)][datetime]$WindowEnd,
        [Nullable[datetime]]$When,
        [string]$App
    )

    $pool = @($Symptom | Where-Object { $_ })
    if ($App) {
        $wanted = $App -replace '\.exe$', ''
        $pool = @($pool | Where-Object { $_.App -and ($_.App -replace '\.exe$', '') -like ('*{0}*' -f $wanted) })
    }

    $groups = @(
        $pool | Group-Object Key | ForEach-Object {
            $ordered = @($_.Group | Sort-Object Time)
            [pscustomobject]@{
                Key    = $_.Name
                Kind   = $ordered[0].Kind
                Title  = $ordered[0].Title
                Count  = $ordered.Count
                First  = $ordered[0].Time
                Last   = $ordered[-1].Time
                Items  = $ordered
                Weight = 0.0
            }
        }
    )

    if ($When) {
        # A bare date means "some time that day".
        $slack = if ($When.TimeOfDay.TotalSeconds -eq 0) { 24 } else { 6 }
        $near  = @($groups | Where-Object { $_.Last -ge $When.AddHours(-6) })
    }
    else { $near = $groups }

    foreach ($group in $near) {
        $weight = $script:SymptomWeight[$group.Kind] * (1 + [math]::Log([math]::Min($group.Count, 32), 2) / 2)
        if ($When) {
            # Prefer whatever started when the user says it started.
            $gap = [math]::Abs(($group.First - $When).TotalHours)
            if ($gap -gt ($slack + 24)) { $weight = $weight * 0.4 }
        }
        else {
            # Something Windows was already logging when the records begin has
            # no known start, so no change can be blamed for it.
            if (($group.First - $WindowStart).TotalHours -lt 24) { $weight = $weight * 0.4 }
            if (($WindowEnd - $group.Last).TotalDays -gt 14)     { $weight = $weight * 0.5 }
        }
        $group.Weight = $weight
    }

    $main = @($near | Sort-Object @{ Expression = 'Weight'; Descending = $true }, @{ Expression = 'Last'; Descending = $true })[0]

    if (-not $main) {
        if (-not $When) { return $null }
        return [pscustomobject]@{
            Title = 'The problem you described'; Kind = ''; Groups = @(); Items = @(); Count = 0
            Start = $When; StartEnd = $When.AddHours($(if ($slack -eq 24) { 24 } else { 0 }))
            StartSource = 'User'; Earlier = $null; Chronic = $false
        }
    }

    $related = @($main)
    if ($main.Kind -in $script:SystemSymptoms) {
        $related += @($near | Where-Object {
            $_.Key -ne $main.Key -and $_.Kind -in $script:SystemSymptoms -and
            [math]::Abs(($_.First - $main.First).TotalHours) -le 48
        })
    }

    $first = @($related | Sort-Object First)[0].First
    $items = @($related | ForEach-Object { $_.Items } | Sort-Object Time)

    if ($When) {
        $start = $When
        $end   = if ($slack -eq 24) { $When.AddHours(24) } else { $When }
    }
    else {
        $start = $first
        $end   = $first
    }

    [pscustomobject]@{
        Title       = $main.Title
        Kind        = $main.Kind
        Groups      = $related
        Items       = $items
        Count       = $items.Count
        Start       = $start
        StartEnd    = $end
        StartSource = $(if ($When) { 'User' } else { 'Logs' })
        # The same fault logged before the date the user gave is worth saying.
        Earlier     = $(if ($When -and $first -lt $When.AddHours(-24)) { $first } else { $null })
        Chronic     = [bool](-not $When -and ($first - $WindowStart).TotalHours -lt 24)
    }
}

# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

function Test-NameMatch {
    <#
        .SYNOPSIS
        True when a program file plausibly belongs to an installed product.
    #>
    [CmdletBinding()]
    param([string]$FileName, [string]$ProductName)

    $file = ($FileName -replace '\.(exe|dll|sys)$', '').ToLowerInvariant()
    $file = $file -replace '[^a-z0-9]', ''
    if ($file.Length -lt 3 -or $script:GenericWords -contains $file) { return $false }

    $words = @(($ProductName.ToLowerInvariant() -split '[^a-z0-9]+') | Where-Object { $_ })
    if ($words -contains $file) { return $true }
    if ($file.Length -ge 5 -and ($words -join '').Contains($file)) { return $true }

    foreach ($word in $words) {
        if ($word.Length -ge 5 -and $script:GenericWords -notcontains $word -and $file.StartsWith($word)) { return $true }
    }
    return $false
}

function Get-ChangeLink {
    <#
        .SYNOPSIS
        How directly the problem's own records point at a change.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Change, [Parameter(Mandatory)]$Problem)

    $best = [pscustomobject]@{ Points = 0; Reason = '' }
    $classes = @(@($Change.Classes) + @($Change.DeviceClass) | Where-Object { $_ } | Select-Object -Unique)
    $isDriver = $Change.Kind -in @('Driver', 'Firmware', 'KernelService')
    $folder  = Get-ChangeFolder -Change $Change

    foreach ($item in $Problem.Items) {
        $candidate = $null
        $owner = Get-ModuleOwner $item.Module

        # The very driver file that was installed.
        if ($item.Module -and $Change.Kind -eq 'KernelService' -and ($Change.Path -split '[\\/]')[-1] -eq $item.Module) {
            $candidate = @(45, ('The crash names {0}, the driver this installed.' -f $item.Module))
        }
        elseif ($owner -and $owner.Vendor -and $isDriver -and (Get-VendorKey $Change.Vendor) -eq $owner.Vendor) {
            if (-not $classes.Count -or $classes -contains $owner.Class) {
                $candidate = @(45, ('The crash names {0}, which belongs to this driver.' -f $item.Module))
            }
            else { $candidate = @(10, ('The crash names {0}, from the same vendor.' -f $item.Module)) }
        }
        elseif ($owner -and $isDriver -and $classes -contains $owner.Class) {
            $candidate = @(25, ('The crash names {0}, a Windows file used by {1} drivers.' -f $item.Module, $owner.Class.ToLowerInvariant()))
        }

        # The program that crashed is the program that changed.
        if (-not $candidate -and $item.App -and $Change.Kind -in @('AppInstalled', 'AppUpdated', 'StoreApp', 'Service')) {
            if ((Test-PathInside -Path $item.Path -Folder $folder) -or (Test-NameMatch -FileName $item.App -ProductName $Change.Title)) {
                $candidate = @(45, ('{0} is the program having the problem.' -f $item.App))
            }
            elseif ($item.Module -and (Test-NameMatch -FileName $item.Module -ProductName $Change.Title)) {
                $candidate = @(40, ('{0} crashed inside {1}, which appears to belong to this.' -f $item.App, $item.Module))
            }
        }

        # The blue screen code narrows it to an area.
        if (-not $candidate -and $item.Code -and $isDriver) {
            $info = Get-BugCheckInfo -Code $item.Code
            if ($info.Class -and $classes -contains $info.Class) {
                $candidate = @(25, ('This crash code (0x{0:X}) points at the {1} driver.' -f $item.Code, $info.Class.ToLowerInvariant()))
            }
        }

        # Same area without a code: a disk error and a storage driver.
        if (-not $candidate -and $isDriver) {
            $area = switch ($item.Kind) { 'DiskError' { 'Storage' } 'DisplayReset' { 'Display' } default { '' } }
            if ($item.Kind -eq 'DeviceFailure' -and $item.Title -match '^(\w+) device') { $area = $Matches[1] }
            if ($area -and $classes -contains $area) {
                $candidate = @(25, ('The fault is in the same area: {0}.' -f $area.ToLowerInvariant()))
            }
        }

        if ($candidate -and $candidate[0] -gt $best.Points) {
            $best = [pscustomobject]@{ Points = $candidate[0]; Reason = $candidate[1] }
        }
    }
    return $best
}

function Get-KindPoint {
    <#
        .SYNOPSIS
        Whether this kind of change is able to cause this kind of problem.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Change, [Parameter(Mandatory)]$Problem)

    $system   = @{ Driver = 20; KernelService = 18; Firmware = 16; FeatureUpdate = 15; WindowsUpdate = 12
                   DeviceAdded = 8; Service = 4; AppInstalled = 4; AppUpdated = 4; AppRemoved = 2; StoreApp = 1 }
    $hardware = @{ Firmware = 16; DeviceAdded = 10; Driver = 6; KernelService = 3; FeatureUpdate = 3; WindowsUpdate = 2 }
    $program  = @{ AppUpdated = 14; AppInstalled = 12; FeatureUpdate = 12; WindowsUpdate = 8; Service = 8
                   KernelService = 8; Driver = 6; AppRemoved = 8; StoreApp = 6; Firmware = 1; DeviceAdded = 1 }
    $device   = @{ Driver = 20; Firmware = 14; FeatureUpdate = 14; WindowsUpdate = 12; DeviceAdded = 10
                   KernelService = 8; Service = 4; AppInstalled = 4; AppUpdated = 4; AppRemoved = 6 }
    $unknown  = @{ Driver = 14; KernelService = 12; Firmware = 12; FeatureUpdate = 14; WindowsUpdate = 12; Service = 8
                   AppInstalled = 10; AppUpdated = 10; AppRemoved = 6; StoreApp = 3; DeviceAdded = 6 }

    $table = switch ($Problem.Kind) {
        'HardwareError'  { $hardware }
        'DiskError'      { $hardware }
        'BlueScreen'     { if (Test-HardwareProblem -Problem $Problem) { $hardware } else { $system } }
        'PowerLoss'      { $system }
        'DisplayReset'   { $system }
        'AppCrash'       { $program }
        'AppHang'        { $program }
        'ServiceFailure' { $program }
        'DeviceFailure'  { $device }
        default          { $unknown }
    }
    if ($table.ContainsKey($Change.Kind)) { return $table[$Change.Kind] }
    return 0
}

function Test-HardwareProblem {
    [CmdletBinding()]
    param($Problem)

    if (-not $Problem) { return $false }
    if (@($Problem.Items | Where-Object { $_.Kind -in @('HardwareError', 'DiskError') }).Count) { return $true }
    return [bool]@($Problem.Items | Where-Object { $_.Code -and (Get-BugCheckInfo -Code $_.Code).Nature -eq 'hardware' }).Count
}

function Format-Lag {
    [CmdletBinding()]
    param([double]$Hours)

    if ($Hours -lt 1)  { return 'less than an hour' }
    if ($Hours -lt 36) { $n = [int][math]::Round($Hours); return ('{0} hour{1}' -f $n, $(if ($n -eq 1) { '' } else { 's' })) }
    return ('{0} days' -f [int][math]::Round($Hours / 24))
}

function Format-Moment {
    [CmdletBinding()]
    param([Parameter(Mandatory)][datetime]$Time, [switch]$DayOnly)

    $format = if ($DayOnly) { 'ddd d MMM' } else { 'ddd d MMM, HH:mm' }
    return $Time.ToString($format, [System.Globalization.CultureInfo]::InvariantCulture)
}

function Get-Suspect {
    <#
        .SYNOPSIS
        Scores every change that came before the problem, best first.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Change,
        [Parameter(Mandatory)]$Problem,
        [AllowEmptyCollection()][datetime[]]$Boot = @()
    )

    $needsRestart = @('Driver', 'KernelService', 'Firmware', 'WindowsUpdate', 'FeatureUpdate')

    $scored = foreach ($item in @($Change | Where-Object { $_ })) {
        if ($item.Kind -eq 'Definitions') { continue }

        $isDay = $item.Precision -eq 'Day'
        # A day-precise change could have happened at any hour of that day.
        if ($isDay) { if ($item.Time.Date -gt $Problem.StartEnd.Date) { continue } }
        elseif ($item.Time -gt $Problem.StartEnd) { continue }

        $reasons = New-Object System.Collections.ArrayList
        $active  = if ($isDay) { $item.Time.Date.AddHours(12) } else { $item.Time }
        $restart = $null
        if ($item.Kind -in $needsRestart -and -not $isDay) {
            $restart = @($Boot | Where-Object { $_ -gt $item.Time -and $_ -le $Problem.StartEnd } | Sort-Object)[0]
            # Only worth using when the restart came noticeably later.
            if ($restart -and ($restart - $item.Time).TotalHours -ge 12) { $active = $restart } else { $restart = $null }
        }

        $hours  = [math]::Max(0, ($Problem.Start - $active).TotalHours)
        $timing = 40 * [math]::Pow(0.5, $hours / $script:TimingHalfLifeHours)
        # A known day is weaker evidence than a known minute.
        if ($isDay -and $item.Time.Date -eq $Problem.Start.Date) { $timing = [math]::Min($timing, 34) }

        $link = Get-ChangeLink -Change $item -Problem $Problem
        $kind = Get-KindPoint  -Change $item -Problem $Problem
        if ($link.Points -eq 0 -and $kind -eq 0) { continue }
        $score = [int][math]::Min(100, [math]::Round($timing + $link.Points + $kind))
        if ($score -lt $script:SuspectThreshold) { continue }

        if ($link.Reason) { $null = $reasons.Add($link.Reason) }

        $what = if ($Problem.StartSource -eq 'User') { 'the problem started' } else { 'Windows first logged the problem' }
        if ($isDay -and $item.Time.Date -eq $Problem.Start.Date) {
            $null = $reasons.Add(('It happened on the same day {0}.' -f $what))
        }
        elseif ($restart) {
            $null = $reasons.Add(('It was put in place on {0}, but the first restart after it was on {1}, {2} before {3}.' -f
                (Format-Moment $item.Time), (Format-Moment $restart), (Format-Lag $hours), $what))
        }
        elseif ($item.Time -gt $Problem.Start) { $null = $reasons.Add(('It happened on the day {0}.' -f $what)) }
        else                  { $null = $reasons.Add(('It happened {0} before {1}.' -f (Format-Lag $hours), $what)) }

        if ($isDay) { $null = $reasons.Add('Windows only recorded the date of this change, not the time.') }

        $confidence = if ($link.Points -ge 40 -and $timing -ge 15) { 'High' }
                      elseif ($score -ge 45 -and ($link.Points -gt 0 -or $kind -ge 12)) { 'Medium' }
                      else { 'Low' }
        if ($link.Points -eq 0) { $null = $reasons.Add('Nothing in the logs names this directly. The link is timing only.') }

        [pscustomobject]@{
            Change     = $item
            Score      = $score
            Confidence = $confidence
            Timing     = [math]::Round($timing, 1)
            Link       = $link.Points
            Kind       = $kind
            Reasons    = @($reasons)
            Advice     = @(Get-Advice -Change $item)
        }
    }

    return @($scored | Sort-Object @{ Expression = 'Score'; Descending = $true }, @{ Expression = { $_.Change.Time }; Descending = $true })
}

function Get-Advice {
    <#
        .SYNOPSIS
        The least drastic thing to try first. Advice only: this tool never
        changes the machine.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Change)

    switch ($Change.Kind) {
        'Driver' {
            'Device Manager > the device > Properties > Driver > Roll Back Driver.'
            'If that button is greyed out, install the previous version from the maker''s website.'
        }
        'KernelService' {
            'Find the program this driver came with, then update or uninstall it.'
        }
        'Firmware' {
            'Check the PC maker''s support page for a newer firmware version. Do not try to downgrade firmware without their instructions.'
        }
        'WindowsUpdate' {
            'Settings > Windows Update > Update history > Uninstall updates, then restart and see whether the problem stops.'
            'If it does, pause updates briefly rather than leaving the PC unpatched.'
        }
        'FeatureUpdate' {
            'Settings > System > Recovery > Go back. Windows only offers this for a short time after the upgrade.'
        }
        'AppInstalled' { 'Repair or uninstall it from Settings > Apps > Installed apps, then see whether the problem stops.' }
        'AppUpdated'   { 'Repair it from Settings > Apps > Installed apps, or reinstall the previous version.' }
        'AppRemoved'   { 'Reinstall it if something else on the PC relied on it.' }
        'StoreApp'     { 'Settings > Apps > Installed apps > the app > Advanced options > Repair.' }
        'Service'      { 'Find the program this service came with, then repair, update or uninstall it.' }
        'DeviceAdded'  { 'Unplug it and see whether the problem stops.' }
    }
}

# ---------------------------------------------------------------------------
# Putting it together
# ---------------------------------------------------------------------------

function Resolve-Diagnosis {
    <#
        .SYNOPSIS
        Runs the whole analysis over a timeline and returns the result.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Timeline,
        [Nullable[datetime]]$When,
        [string]$App
    )

    $changes  = @(Merge-ChangeRecord -Change @($Timeline.Changes))
    $symptoms = @(Remove-DuplicateSymptom -Symptom @($Timeline.Symptoms))
    $problem  = Get-Problem -Symptom $symptoms -WindowStart $Timeline.WindowStart -WindowEnd $Timeline.WindowEnd -When $When -App $App

    $suspects = @()
    if ($problem) { $suspects = @(Get-Suspect -Change $changes -Problem $problem -Boot @($Timeline.Boots)) }
    $hardware = Test-HardwareProblem -Problem $problem

    $verdict = 'NoProblem'
    if ($problem) {
        $verdict = 'NothingFits'
        if ($hardware -and -not @($suspects | Where-Object { $_.Confidence -eq 'High' }).Count) { $verdict = 'Hardware' }
        elseif ($suspects.Count) { $verdict = $suspects[0].Confidence }
    }

    [pscustomobject]@{
        Verdict      = $verdict
        Headline     = Get-Headline -Verdict $verdict -Problem $problem -Suspect $suspects
        Problem      = $problem
        Suspects     = @($suspects | Select-Object -First 3)
        SuspectCount = $suspects.Count
        Hardware     = $hardware
        Changes      = $changes
        Symptoms     = $symptoms
        Timeline     = $Timeline
    }
}

function Get-Headline {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Verdict, $Problem, [AllowEmptyCollection()][object[]]$Suspect)

    $name = if (@($Suspect).Count) { $Suspect[0].Change.Title } else { '' }
    switch ($Verdict) {
        'High'        { 'Most likely cause: {0}' -f $name }
        'Medium'      { 'Check this first: {0}' -f $name }
        'Low'         { 'No strong suspect. The closest is {0}' -f $name }
        'Hardware'    { 'This looks like failing hardware rather than a change' }
        'NothingFits' { 'Nothing that changed explains this' }
        'NoProblem'   { 'Windows has not logged a serious problem in this period' }
    }
}
