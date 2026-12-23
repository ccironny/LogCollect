<#
.SYNOPSIS
    Works out what changed on a Windows PC before it started misbehaving.

.DESCRIPTION
    Run this after something has gone wrong. Nothing has to be installed
    beforehand: it reads the history Windows already keeps (update history,
    driver install log, installer events, crash records), puts it in order, and
    names up to three changes that best explain the problem, with the evidence
    for each.

    It is read only. It never changes the PC and never uploads anything. The
    result is a single HTML page.

    This is a prototype. Its suggestions are leads to check, not findings.

.PARAMETER When
    When the problem started, as 2026-12-20 or '2026-12-20 14:30'. Without it,
    the first recurring crash or fault in the logs is used.

.PARAMETER App
    Only look at problems with this program, for example -App chrome.

.PARAMETER Days
    How far back to look. Defaults to 30.

.PARAMETER OutputPath
    Folder for the report. Defaults to the desktop, falling back to the temp
    directory.

.PARAMETER Redact
    Remove the user name, computer name, e-mail addresses and similar from the
    report. Best effort, for a copy to send to someone else.

.PARAMETER Open
    Open the report when it is ready.

.PARAMETER SaveTimeline
    Also save the raw timeline as JSON, so the analysis can be repeated later
    or on another machine with -FromTimeline.

.PARAMETER FromTimeline
    Analyse a timeline saved earlier instead of reading this PC.

.PARAMETER PassThru
    Return the result as an object as well as writing the report.

.EXAMPLE
    .\Find-WhatChanged.ps1 -Open

    Find the most serious recent problem and what came before it.

.EXAMPLE
    .\Find-WhatChanged.ps1 -When 2026-12-20 -Redact

    The trouble started on 20 December. Write a copy that is safer to send.

.NOTES
    Works without elevation. An administrator prompt may show more sources.
#>

[CmdletBinding()]
param(
    [Nullable[datetime]]$When,
    [string]$App,

    [ValidateRange(1, 365)]
    [int]$Days = 30,

    [string]$OutputPath,
    [switch]$Redact,
    [switch]$Open,
    [string]$SaveTimeline,
    [string]$FromTimeline,
    [switch]$PassThru,
    [switch]$Quiet
)

$ErrorActionPreference = 'Continue'

$scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Definition }

# Replaced by the inlined source when bundled by tools/Build-Standalone.ps1.
#region LOGCOLLECT-SOURCES
foreach ($library in @('Lib/Common.ps1', 'Lib/Redaction.ps1', 'Changes/Records.ps1', 'Changes/Sources.ps1', 'Changes/Ranking.ps1', 'Changes/Report.ps1')) {
    . (Join-Path $scriptRoot $library)
}
#endregion LOGCOLLECT-SOURCES

if (-not $FromTimeline -and $env:OS -ne 'Windows_NT') {
    throw 'This reads the history Windows keeps, so it has to run on Windows. Use -FromTimeline to analyse a saved timeline.'
}

if ($FromTimeline) {
    $timeline = Import-Timeline -Path $FromTimeline
}
else {
    # Reach back past the date given, or there would be nothing before it.
    if ($When) {
        if ($When -gt (Get-Date)) { throw ('-When is in the future: {0:yyyy-MM-dd HH:mm}. Write dates as year-month-day.' -f $When) }
        $Days = [math]::Max($Days, [int][math]::Ceiling(((Get-Date) - $When).TotalDays) + 14)
    }
    if (-not $Quiet) { Write-Host ('Reading the last {0} days of history. This can take a minute.' -f $Days) }
    $timeline = Get-MachineTimeline -Days $Days
}

if ($Redact -and -not $timeline.Redacted) {
    $names = @{}
    if ($FromTimeline) { $names = @{ UserName = ''; ComputerName = [string]$timeline.Computer; UserDomain = '' } }
    $timeline = Protect-Timeline -Timeline $timeline -RuleSet (New-RedactionRuleSet @names)
}

if ($SaveTimeline) { Export-Timeline -Timeline $timeline -Path $SaveTimeline }

$diagnosis = Resolve-Diagnosis -Timeline $timeline -When $When -App $App

if (-not $OutputPath) {
    $desktop    = if ($env:USERPROFILE) { Join-Path $env:USERPROFILE 'Desktop' } else { '' }
    $OutputPath = if ($desktop -and (Test-Path -LiteralPath $desktop)) { $desktop } else { [System.IO.Path]::GetTempPath() }
}
if (-not (Test-Path -LiteralPath $OutputPath)) { $null = New-Item -ItemType Directory -Path $OutputPath -Force -ErrorAction Stop }

$reportPath = Join-Path (Resolve-Path -LiteralPath $OutputPath).Path ('WhatChanged-{0}.html' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-DiagnosisReport -Diagnosis $diagnosis | Set-Content -LiteralPath $reportPath -Encoding UTF8 -ErrorAction Stop

if (-not $Quiet) {
    Write-DiagnosisSummary -Diagnosis $diagnosis
    Write-Host ('Report: {0}' -f $reportPath) -ForegroundColor Green
}
if ($Open) { Invoke-Item -LiteralPath $reportPath }

if ($PassThru) {
    $diagnosis | Add-Member -NotePropertyName ReportPath -NotePropertyValue $reportPath -Force
    $diagnosis
}
