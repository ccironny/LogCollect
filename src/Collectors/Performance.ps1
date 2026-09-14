<#
    Performance.ps1 - a short live sample of system load.

    This collector takes time proportional to -PerfSampleSeconds, so it is not
    part of the default set.
#>

function Invoke-PerformanceCollector {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $out = New-CollectDirectory -Context $Context -RelativePath 'Performance'

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'top-processes-by-memory' -As Csv -Script {
        Get-Process -ErrorAction SilentlyContinue |
            Sort-Object WorkingSet64 -Descending | Select-Object -First 25 |
            Select-Object ProcessName, Id,
                          @{ Name = 'WorkingSetMB'; Expression = { [math]::Round($_.WorkingSet64 / 1MB, 1) } },
                          @{ Name = 'PrivateMB';    Expression = { [math]::Round($_.PrivateMemorySize64 / 1MB, 1) } }
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'top-processes-by-cpu' -As Csv -Script {
        Get-Process -ErrorAction SilentlyContinue |
            Where-Object { $_.CPU } | Sort-Object CPU -Descending | Select-Object -First 25 |
            Select-Object ProcessName, Id, @{ Name = 'CpuSeconds'; Expression = { [math]::Round($_.CPU, 1) } }, StartTime
    } -Note 'cumulative CPU since process start, not instantaneous load' | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'memory-pressure' -Script {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        'Total physical   : {0:N2} GB' -f ($os.TotalVisibleMemorySize / 1MB)
        'Free physical    : {0:N2} GB' -f ($os.FreePhysicalMemory / 1MB)
        'Committed        : {0:N2} GB' -f (($os.TotalVirtualMemorySize - $os.FreeVirtualMemory) / 1MB)
        'Commit limit     : {0:N2} GB' -f ($os.TotalVirtualMemorySize / 1MB)
        ''
        'Page files:'
        Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue |
            Select-Object Name, AllocatedBaseSize, CurrentUsage, PeakUsage |
            Format-Table -AutoSize | Out-String -Width 4096
    } | Out-Null

    $seconds = [math]::Max(1, $Context.PerfSampleSeconds)
    Write-CollectLog -Message ('Sampling performance counters for {0}s...' -f $seconds)

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'counter-sample' -As Csv -Script {
        $counters = @(
            '\Processor(_Total)\% Processor Time'
            '\Memory\Available MBytes'
            '\Memory\Pages/sec'
            '\PhysicalDisk(_Total)\% Disk Time'
            '\PhysicalDisk(_Total)\Avg. Disk Queue Length'
            '\System\Processor Queue Length'
            '\Network Interface(*)\Bytes Total/sec'
        )
        (Get-Counter -Counter $counters -SampleInterval 1 -MaxSamples $seconds -ErrorAction Stop).CounterSamples |
            Select-Object Timestamp, Path, CookedValue
    } -Note ('{0} one-second samples' -f $seconds) | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'boot-performance-events' -As Csv -Script {
        Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Diagnostics-Performance/Operational'; StartTime = $Context.Since } -ErrorAction SilentlyContinue |
            Select-Object TimeCreated, Id, LevelDisplayName,
                          @{ Name = 'Message'; Expression = { ($_.Message -replace '\s+', ' ') } }
    } -Note 'slow boot / slow shutdown diagnostics' | Out-Null
}
