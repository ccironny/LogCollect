<#
    Report.ps1 - the one-page result, as HTML and as console text.

    The page is a single file with no scripts and nothing loaded from
    elsewhere, so it can be e-mailed, printed or opened offline. Every value
    from the machine goes through ConvertTo-SafeHtml: program and service names
    are chosen by whoever wrote the program.
#>

function ConvertTo-SafeHtml {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text)
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

$script:KindLabel = @{
    Driver = 'Driver'; KernelService = 'Driver'; Service = 'Service'; Firmware = 'Firmware'
    WindowsUpdate = 'Windows update'; FeatureUpdate = 'Windows upgrade'; AppInstalled = 'Program'; AppUpdated = 'Program update'
    AppRemoved = 'Program removed'; StoreApp = 'Store app'; DeviceAdded = 'New device'; Definitions = 'Virus definitions'
}

$script:ReportStyle = @'
:root{--ground:#f6f7f5;--panel:#fff;--ink:#1c2321;--soft:#5b6663;--line:#d9dedb;--fault:#b3261e;--change:#0f6b6b;--mark:#e4efee}
@media (prefers-color-scheme:dark){:root{--ground:#151a19;--panel:#1e2423;--ink:#e8edeb;--soft:#9daaa6;--line:#343d3a;--fault:#ff8a80;--change:#6cc5c1;--mark:#22403f}}
*{box-sizing:border-box}
body{margin:0;background:var(--ground);color:var(--ink);font:16px/1.55 "Segoe UI",system-ui,sans-serif}
main{max-width:52rem;margin:0 auto;padding:2.5rem 1.25rem 4rem}
h1{font-size:1.9rem;line-height:1.2;margin:.25rem 0 .75rem;font-weight:650;text-wrap:balance}
h2{font-size:1.15rem;margin:2.5rem 0 .75rem;font-weight:650}
h3{font-size:1.05rem;margin:0;font-weight:650;overflow-wrap:anywhere}
p{margin:.4rem 0;max-width:42rem}
.meta,.note{color:var(--soft);font-size:.9rem}
.lead{font-size:1.05rem}
.suspect{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:1.1rem 1.25rem;margin:.75rem 0}
.suspect header{display:flex;flex-wrap:wrap;gap:.25rem 1rem;justify-content:space-between;align-items:baseline}
.level{font-size:.9rem;font-weight:600;white-space:nowrap}
.level-High{color:var(--change)}
.level-Medium,.level-Low{color:var(--soft)}
.suspect ul{margin:.6rem 0;padding-left:1.2rem}
.suspect li{margin:.2rem 0}
.try{border-top:1px solid var(--line);margin-top:.8rem;padding-top:.7rem}
.try b{display:block;margin-bottom:.15rem}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:.92rem}
th{text-align:left;font-weight:600;color:var(--soft);border-bottom:1px solid var(--line);padding:.4rem .75rem .4rem 0}
td{border-bottom:1px solid var(--line);padding:.45rem .75rem .45rem 0;vertical-align:top}
td.when{white-space:nowrap;font-variant-numeric:tabular-nums;color:var(--soft)}
td.what{overflow-wrap:anywhere}
@media (max-width:36rem){td.when{white-space:normal;min-width:5.5rem}}
tr.fault td.what{color:var(--fault)}
tr.start td{background:var(--mark)}
details summary{cursor:pointer;color:var(--soft)}
@media print{body{background:#fff}.suspect{break-inside:avoid}}
'@

function Get-ProblemSentence {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Diagnosis)

    $problem = $Diagnosis.Problem
    if (-not $problem) {
        return 'No crashes, blue screens, forced restarts or hardware errors were found. If something is wrong, run this again with -When and the date it started.'
    }

    $text = -join @(if ($problem.StartSource -eq 'User') {
        $day = Format-Moment $problem.Start -DayOnly:($problem.Start.TimeOfDay.TotalSeconds -eq 0)
        if ($problem.Count) { 'You said it started on {0}. Closest match in the logs: {1}, logged {2}.' -f $day, $problem.Title, (Format-Count $problem.Groups[0].Count) }
        else                { 'You said it started on {0}. Windows logged no crash or error to match, so this goes on timing only.' -f $day }
    }
    else {
        '{0}, logged {1}. First seen {2}, most recently {3}.' -f $problem.Title, (Format-Count $problem.Groups[0].Count),
            (Format-Moment $problem.Groups[0].First), (Format-Moment $problem.Groups[0].Last)
        $sign = @($problem.Groups | Sort-Object First)[0]
        if ($sign.Key -ne $problem.Groups[0].Key) {
            ' The first sign of trouble was on {0}: {1}.' -f (Format-Moment $sign.First), $sign.Title
        }
    })

    if ($problem.Earlier) {
        $text += ' Windows had already logged this on {0}, before the date you gave, so it may have started earlier than you noticed.' -f (Format-Moment $problem.Earlier)
    }
    if ($problem.Chronic) {
        $text += ' It was already happening when these records begin, so the real cause may be older. Try a larger -Days.'
    }
    return $text
}

function Format-Count {
    [CmdletBinding()]
    param([int]$Count)
    switch ($Count) { 1 { 'once' } 2 { 'twice' } default { '{0} times' -f $Count } }
}

function Get-VerdictNote {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Diagnosis)

    switch ($Diagnosis.Verdict) {
        'Hardware'    { 'The errors Windows logged usually come from a failing part, such as a drive, memory or an overheating processor. Back up anything important before trying fixes.' }
        'NothingFits' { 'No update, driver or program change in this period is a reasonable match. Hardware, heat, or something Windows does not keep a record of is more likely.' }
        'Low'         { 'Treat the list below as places to look, not as an answer.' }
        default       { if ($Diagnosis.Hardware) { 'Windows also logged hardware errors. Back up anything important before trying fixes.' } else { '' } }
    }
}

function New-DiagnosisReport {
    <#
        .SYNOPSIS
        Renders a diagnosis as one self-contained HTML page.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Diagnosis)

    $timeline = $Diagnosis.Timeline
    $html = New-Object System.Text.StringBuilder
    function Add-Html { param([string]$Text) $null = $html.AppendLine($Text) }

    Add-Html '<!DOCTYPE html>'
    Add-Html '<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
    Add-Html ('<title>What changed on {0}</title>' -f (ConvertTo-SafeHtml $timeline.Computer))
    Add-Html ('<style>{0}</style></head><body><main>' -f $script:ReportStyle)

    Add-Html ('<p class="meta">What changed on {0}, {1} to {2}. {3}</p>' -f (ConvertTo-SafeHtml $timeline.Computer),
        (Format-Moment $timeline.WindowStart -DayOnly), (Format-Moment $timeline.WindowEnd), (ConvertTo-SafeHtml $timeline.Windows))
    Add-Html ('<h1>{0}</h1>' -f (ConvertTo-SafeHtml $Diagnosis.Headline))
    Add-Html ('<p class="lead">{0}</p>' -f (ConvertTo-SafeHtml (Get-ProblemSentence $Diagnosis)))
    $note = Get-VerdictNote $Diagnosis
    if ($note) { Add-Html ('<p class="lead">{0}</p>' -f (ConvertTo-SafeHtml $note)) }

    if ($Diagnosis.Suspects.Count) {
        Add-Html ('<h2>{0}</h2>' -f $(if ($Diagnosis.Suspects.Count -eq 1) { 'The one suspect' } else { 'Suspects, most likely first' }))
        foreach ($suspect in $Diagnosis.Suspects) {
            $change = $suspect.Change
            $about  = @($script:KindLabel[$change.Kind], (Format-Moment $change.Time -DayOnly:($change.Precision -eq 'Day')))
            if ($change.Version -and -not $change.Title.Contains($change.Version)) { $about += 'version ' + $change.Version }
            Add-Html '<section class="suspect"><header>'
            Add-Html ('<h3>{0}</h3><span class="level level-{1}">{1} confidence</span></header>' -f (ConvertTo-SafeHtml $change.Title), $suspect.Confidence)
            Add-Html ('<p class="meta">{0}</p><ul>' -f (ConvertTo-SafeHtml ($about -join ', ')))
            foreach ($reason in $suspect.Reasons) { Add-Html ('<li>{0}</li>' -f (ConvertTo-SafeHtml $reason)) }
            Add-Html '</ul><div class="try"><b>Try first</b>'
            foreach ($step in $suspect.Advice) { Add-Html ('<p>{0}</p>' -f (ConvertTo-SafeHtml $step)) }
            Add-Html '</div></section>'
        }
        Add-Html '<p class="note">Make one change at a time and give it long enough to show whether the problem is gone. Create a restore point first.</p>'
    }

    # Changes and faults together, because the order is the argument.
    $rows = @(
        $Diagnosis.Changes | Where-Object { $_.Kind -ne 'Definitions' } | ForEach-Object {
            [pscustomobject]@{ Time = $_.Time; DayOnly = $_.Precision -eq 'Day'; Fault = $false; Label = $script:KindLabel[$_.Kind]
                               Text = $(if ($_.Version -and -not $_.Title.Contains($_.Version)) { '{0} {1}' -f $_.Title, $_.Version } else { $_.Title }); Count = 1 }
        }
        $Diagnosis.Symptoms | Where-Object { $_.Kind -notin @('ServiceFailure', 'UpdateFailure') } |
            Group-Object { '{0}|{1:yyyyMMdd}' -f $_.Key, $_.Time } | ForEach-Object {
                [pscustomobject]@{ Time = ($_.Group | Sort-Object Time)[0].Time; DayOnly = $false; Fault = $true; Label = 'Fault'
                                   Text = $_.Group[0].Title; Count = $_.Count }
            }
    ) | Sort-Object Time -Descending

    Add-Html '<h2>Everything in order, newest first</h2>'
    if (@($rows).Count) {
        $limit = 150
        Add-Html '<div class="scroll"><table><thead><tr><th>When</th><th>Type</th><th>What</th></tr></thead><tbody>'
        $marked = -not $Diagnosis.Problem
        foreach ($row in @($rows | Select-Object -First $limit)) {
            if (-not $marked -and $row.Time -lt $Diagnosis.Problem.Start) {
                Add-Html ('<tr class="start"><td class="when">{0}</td><td></td><td class="what">Problem starts here</td></tr>' -f
                    (Format-Moment $Diagnosis.Problem.Start -DayOnly:($Diagnosis.Problem.Start.TimeOfDay.TotalSeconds -eq 0)))
                $marked = $true
            }
            $text = ConvertTo-SafeHtml $row.Text
            if ($row.Count -gt 1) { $text += ' ({0} that day)' -f (Format-Count $row.Count) }
            Add-Html ('<tr{0}><td class="when">{1}</td><td>{2}</td><td class="what">{3}</td></tr>' -f
                $(if ($row.Fault) { ' class="fault"' } else { '' }), (Format-Moment $row.Time -DayOnly:$row.DayOnly), $row.Label, $text)
        }
        Add-Html '</tbody></table></div>'
        if (@($rows).Count -gt $limit) { Add-Html ('<p class="note">Showing the newest {0} of {1}.</p>' -f $limit, @($rows).Count) }
    }
    else { Add-Html '<p>No changes or faults were found.</p>' }

    Add-Html '<h2>What this could and could not see</h2>'
    foreach ($entry in @($timeline.Coverage | Where-Object { $_.Oldest -and $_.Oldest -gt $timeline.WindowStart.AddDays(1) })) {
        Add-Html ('<p>The {0} only goes back to {1}. Anything earlier is missing from this page.</p>' -f
            (ConvertTo-SafeHtml $entry.Name), (Format-Moment $entry.Oldest -DayOnly))
    }
    Add-Html '<p>Windows keeps no dated record of changed settings, or of programs that update themselves without an installer. Those cannot appear here.</p>'
    Add-Html '<details><summary>Sources read</summary><div class="scroll"><table><thead><tr><th>Source</th><th>Result</th><th>Records used</th></tr></thead><tbody>'
    foreach ($entry in @($timeline.Coverage)) {
        $result = switch ($entry.Status) { 'Read' { 'Read' } 'Empty' { 'Read, nothing relevant' } default { 'Could not be read' } }
        if ($entry.Note) { $result += ': ' + $entry.Note }
        Add-Html ('<tr><td>{0}</td><td>{1}</td><td>{2}</td></tr>' -f (ConvertTo-SafeHtml $entry.Name), (ConvertTo-SafeHtml $result), $entry.Found)
    }
    Add-Html '</tbody></table></div></details>'

    $handling = if ($timeline.Redacted) { 'Names of the user and computer were removed as far as possible. Read it through before sending it on.' }
                else { 'This page names programs and files on this computer. Use -Redact for a copy to send to someone else.' }
    Add-Html ('<p class="note">Read only: nothing on the computer was changed and nothing was uploaded. {0}</p>' -f $handling)
    Add-Html '</main></body></html>'

    return $html.ToString()
}

function Write-DiagnosisSummary {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Diagnosis)

    Write-Host ''
    Write-Host $Diagnosis.Headline -ForegroundColor Cyan
    Write-Host (Get-ProblemSentence $Diagnosis)
    $note = Get-VerdictNote $Diagnosis
    if ($note) { Write-Host $note -ForegroundColor Yellow }

    $number = 0
    foreach ($suspect in $Diagnosis.Suspects) {
        $number++
        Write-Host ''
        Write-Host ('{0}. {1}  [{2} confidence]' -f $number, $suspect.Change.Title, $suspect.Confidence) -ForegroundColor White
        foreach ($reason in $suspect.Reasons) { Write-Host ('   - {0}' -f $reason) }
        Write-Host ('   Try first: {0}' -f $suspect.Advice[0])
    }

    foreach ($entry in @($Diagnosis.Timeline.Coverage | Where-Object { $_.Status -eq 'Unavailable' })) {
        Write-Host ('Could not read: {0}. {1}' -f $entry.Name, $entry.Note) -ForegroundColor Yellow
    }
    Write-Host ''
}
