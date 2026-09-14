<#
    Crash.ps1 - Windows Error Reporting, application and kernel dumps.

    Dump files are listed by default and copied only with -IncludeCrashDumps,
    because a dump is a snapshot of process (or system) memory and can contain
    anything that was in memory at the time, including credentials.
#>

function Get-DumpInventory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$Path)

    foreach ($candidate in $Path) {
        if (-not (Test-Path -LiteralPath $candidate)) { continue }
        Get-ChildItem -LiteralPath $candidate -Recurse -File -Include '*.dmp', '*.mdmp', '*.hdmp' -ErrorAction SilentlyContinue |
            Select-Object FullName, Length, CreationTime, LastWriteTime
    }
}

function Invoke-CrashCollector {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $out = New-CollectDirectory -Context $Context -RelativePath 'Crash'

    $werRoots = @(
        (Join-Path $env:ProgramData 'Microsoft\Windows\WER\ReportArchive')
        (Join-Path $env:ProgramData 'Microsoft\Windows\WER\ReportQueue')
        (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\WER\ReportArchive')
        (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\WER\ReportQueue')
    )

    foreach ($root in $werRoots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $leaf = Split-Path -Leaf $root
        $scope = if ($root -like "$env:LOCALAPPDATA*") { 'user' } else { 'machine' }
        Copy-CollectTree -Context $Context -Path $root `
            -DestinationDirectory (Join-Path $out ('WER-{0}-{1}' -f $scope, $leaf)) `
            -Include @('*.wer', '*.txt', '*.xml') -Recurse -MaxFiles 150 -RespectAgeFilter `
            -Note 'Windows Error Reporting metadata' | Out-Null
    }

    $dumpLocations = @(
        (Join-Path $env:LOCALAPPDATA 'CrashDumps')
        (Join-Path $env:SystemRoot 'Minidump')
        (Join-Path $env:SystemRoot 'LiveKernelReports')
    ) + $werRoots

    $dumps = @(Get-DumpInventory -Path $dumpLocations)
    $inventory = New-Object System.Collections.ArrayList
    foreach ($dump in $dumps) {
        $null = $inventory.Add(('{0,-12} {1:yyyy-MM-dd HH:mm}  {2}' -f (Get-FriendlySize $dump.Length), $dump.LastWriteTime, $dump.FullName))
    }

    $memoryDump = Join-Path $env:SystemRoot 'MEMORY.DMP'
    if (Test-Path -LiteralPath $memoryDump) {
        $item = Get-Item -LiteralPath $memoryDump -ErrorAction SilentlyContinue
        $null = $inventory.Add(('{0,-12} {1:yyyy-MM-dd HH:mm}  {2}  (full kernel dump, never copied)' -f
            (Get-FriendlySize $item.Length), $item.LastWriteTime, $item.FullName))
    }

    $inventoryText = if ($inventory.Count -gt 0) { $inventory -join [Environment]::NewLine } else { 'No dump files found.' }
    Save-CollectText -Context $Context -Path (Join-Path $out 'dump-inventory.txt') -Content $inventoryText `
        -Note 'listing of dump files present on the machine' | Out-Null

    if ($Context.IncludeCrashDumps) {
        Write-CollectLog -Level WARN -Message 'Copying crash dumps (-IncludeCrashDumps). These can contain process memory.'
        foreach ($location in @((Join-Path $env:LOCALAPPDATA 'CrashDumps'), (Join-Path $env:SystemRoot 'Minidump'))) {
            Copy-CollectTree -Context $Context -Path $location `
                -DestinationDirectory (Join-Path $out (Split-Path -Leaf $location)) `
                -Include @('*.dmp') -MaxFiles 5 -RespectAgeFilter `
                -Note 'crash dump, may contain credentials held in memory' | Out-Null
        }
    }
    else {
        Add-CollectIssue -Context $Context -Kind Skipped -Item 'crash dumps' `
            -Reason 'listed but not copied, pass -IncludeCrashDumps to include them'
    }

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'bugcheck-events' -As Csv -Script {
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = @('Microsoft-Windows-WER-SystemErrorReporting', 'BugCheck') } -MaxEvents 100 -ErrorAction SilentlyContinue |
            Select-Object TimeCreated, Id, ProviderName, @{ Name = 'Message'; Expression = { ($_.Message -replace '\s+', ' ') } }
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'application-crashes' -As Csv -Script {
        Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = @(1000, 1001, 1002); StartTime = $Context.Since } -ErrorAction SilentlyContinue |
            Select-Object TimeCreated, Id, ProviderName, @{ Name = 'Message'; Expression = { ($_.Message -replace '\s+', ' ') } } |
            Sort-Object TimeCreated -Descending
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'crash-dump-configuration' -Script {
        Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' -ErrorAction SilentlyContinue |
            Select-Object CrashDumpEnabled, DumpFile, MinidumpDir, AutoReboot, Overwrite |
            Format-List | Out-String -Width 4096
    } | Out-Null
}
