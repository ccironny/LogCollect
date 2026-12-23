<#
.SYNOPSIS
    Breaks a throwaway Windows machine on purpose and checks that
    Find-WhatChanged names the cause.

.DESCRIPTION
    Installs a small program that crashes, runs it, and expects the tool to
    blame that program. Everything between the crash and the answer is real:
    Windows writes the crash record and the service record itself.

    This installs a service, writes to the registry and turns off the crash
    dialog, so it only runs on a CI machine unless -Force is given.

.PARAMETER ScriptPath
    The Find-WhatChanged.ps1 to test.

.PARAMETER OutputPath
    Where to leave the report and the timeline.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ScriptPath,
    [Parameter(Mandatory)][string]$OutputPath,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

if ($env:GITHUB_ACTIONS -ne 'true' -and -not $Force) {
    throw 'This changes the machine it runs on. Use a throwaway machine and pass -Force.'
}

$folder    = Join-Path $env:ProgramFiles 'LedgerDemo'
$program   = Join-Path $folder 'LedgerDemo.exe'
$uninstall = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\LedgerDemo'
$service   = 'LedgerDemoSync'
$reporting = 'HKCU:\SOFTWARE\Microsoft\Windows\Windows Error Reporting'

# A null write, so Windows records an ordinary access violation. The error mode
# is reset first because a CI runner starts its children with crash reporting off.
$source = @'
using System;
using System.Runtime.InteropServices;
static class Program {
    [DllImport("kernel32.dll")] static extern uint SetErrorMode(uint mode);
    [DllImport("kernel32.dll", EntryPoint = "RtlZeroMemory")] static extern void Zero(IntPtr target, IntPtr length);
    static void Main() { SetErrorMode(0); Zero(IntPtr.Zero, new IntPtr(64)); }
}
'@

try {
    # --- the change ---
    $null = New-Item -ItemType Directory -Path $folder, $OutputPath -Force
    $compiler = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $sourceFile = Join-Path $env:TEMP 'LedgerDemo.cs'
    Set-Content -LiteralPath $sourceFile -Value $source -Encoding ASCII
    & $compiler /nologo "/out:$program" $sourceFile
    if ($LASTEXITCODE -ne 0) { throw 'The demo program did not compile.' }

    $null = New-Item -Path $uninstall -Force
    Set-ItemProperty -LiteralPath $uninstall -Name DisplayName     -Value 'Ledger Demo'
    Set-ItemProperty -LiteralPath $uninstall -Name DisplayVersion  -Value '2.0'
    Set-ItemProperty -LiteralPath $uninstall -Name Publisher       -Value 'Contoso'
    Set-ItemProperty -LiteralPath $uninstall -Name InstallLocation -Value $folder
    Set-ItemProperty -LiteralPath $uninstall -Name InstallDate     -Value (Get-Date -Format 'yyyyMMdd')
    $null = New-Service -Name $service -BinaryPathName ('"{0}" -service' -f $program) -StartupType Manual

    # --- the breakage ---
    $null = New-Item -Path $reporting -Force
    Set-ItemProperty -LiteralPath $reporting -Name DontShowUI -Value 1 -Type DWord
    $started = Get-Date
    foreach ($run in 1..2) { Start-Process -FilePath $program -WindowStyle Hidden -Wait }

    # The record is written by a separate process a moment after the crash.
    $deadline = (Get-Date).AddSeconds(60)
    do {
        Start-Sleep -Seconds 2
        $logged = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Application Error'; Id = 1000; StartTime = $started } -ErrorAction SilentlyContinue |
            Where-Object { $_.Properties[0].Value -eq 'LedgerDemo.exe' })
    } until ($logged.Count -ge 1 -or (Get-Date) -gt $deadline)
    if (-not $logged.Count) { throw 'Windows did not record the crash, so there is nothing to test.' }

    # --- the answer ---
    # Once with no hints at all, which is how most people will run it.
    $open = & $ScriptPath -Days 30 -OutputPath $OutputPath -SaveTimeline (Join-Path $OutputPath 'timeline.json') -PassThru
    $result = & $ScriptPath -Days 30 -App LedgerDemo -OutputPath $OutputPath -PassThru -Quiet

    Write-Host ''
    Write-Host ('PowerShell {0}. Without a hint: {1}' -f $PSVersionTable.PSVersion, $open.Headline)
    Write-Host ('With -App LedgerDemo: {0}' -f $result.Headline)
    foreach ($entry in $open.Timeline.Coverage) {
        Write-Host ('  {0,-55} {1,-12} {2,4}  {3}' -f $entry.Name, $entry.Status, $entry.Found, $entry.Note)
    }

    # The driver log's format is undocumented in places, so compare what was
    # parsed with a plain count of the same thing in the real file.
    $raw = Get-Content -Path (Join-Path $env:SystemRoot 'INF\setupapi.dev*.log')
    Write-Host ('Driver log: {0} lines. Sections by type:' -f $raw.Count)
    $raw | Where-Object { $_ -match '^>>>\s+\[' } | ForEach-Object { ($_ -replace '^>>>\s+\[', '') -replace '\s+-\s.*$|\]\s*$', '' } |
        Group-Object | Sort-Object Count -Descending | Select-Object -First 12 | ForEach-Object { Write-Host ('  {0,4}  {1}' -f $_.Count, $_.Name) }
    $raw | Where-Object { $_ -match 'Provider:|Class GUID:|Driver Version:|already' } | Select-Object -First 8 | ForEach-Object { Write-Host ('  | {0}' -f $_) }
    Write-Host 'Changes found:'
    $open.Changes | Sort-Object Time -Descending | Select-Object -First 25 | ForEach-Object {
        Write-Host ('  {0:yyyy-MM-dd HH:mm}  {1,-14} {2} {3}  [{4}]' -f $_.Time, $_.Kind, $_.Title, $_.Version, ($_.Sources -join ', ')) }
    Write-Host 'Faults found:'
    $open.Symptoms | Group-Object Key | ForEach-Object { Write-Host ('  {0,4}  {1}' -f $_.Count, $_.Group[0].Title) }

    $problems = @()
    foreach ($attempt in @(@{ Name = 'without a hint'; Result = $open }, @{ Name = 'with -App'; Result = $result })) {
        $top = @($attempt.Result.Suspects)[0]
        if (-not $top) { $problems += ('{0}: no suspects at all' -f $attempt.Name); continue }
        if ($attempt.Result.Verdict -ne 'High')   { $problems += ('{0}: expected high confidence, got {1}' -f $attempt.Name, $attempt.Result.Verdict) }
        if ($top.Change.Title -ne 'Ledger Demo')  { $problems += ('{0}: blamed {1}' -f $attempt.Name, $top.Change.Title) }
        elseif ($top.Change.Sources -notcontains 'Service install log') { $problems += ('{0}: the new service was not tied to its program' -f $attempt.Name) }
    }
    $blocked = @($open.Timeline.Coverage | Where-Object { $_.Status -eq 'Unavailable' })
    if ($blocked.Count) { $problems += ('could not read: {0}' -f (($blocked | ForEach-Object { $_.Name }) -join ', ')) }
    if ($problems.Count) { throw ('Staged breakage failed: {0}' -f ($problems -join '; ')) }
    Write-Host 'The staged breakage was found and blamed on the right program.' -ForegroundColor Green
}
finally {
    if (Get-Service -Name $service -ErrorAction SilentlyContinue) { $null = & sc.exe delete $service }
    Remove-Item -LiteralPath $uninstall -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
}
