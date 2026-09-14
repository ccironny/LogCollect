<#
    Processes.ps1 - what is running right now.
#>

function Invoke-ProcessCollector {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $out = New-CollectDirectory -Context $Context -RelativePath 'Processes'

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'processes' -As Csv -Script {
        Get-Process -ErrorAction SilentlyContinue |
            Select-Object Id, ProcessName,
                          @{ Name = 'WorkingSetMB'; Expression = { [math]::Round($_.WorkingSet64 / 1MB, 1) } },
                          @{ Name = 'PrivateMB';    Expression = { [math]::Round($_.PrivateMemorySize64 / 1MB, 1) } },
                          @{ Name = 'CpuSeconds';   Expression = { if ($_.CPU) { [math]::Round($_.CPU, 1) } } },
                          Handles, @{ Name = 'Threads'; Expression = { $_.Threads.Count } },
                          StartTime, Responding, Path |
            Sort-Object WorkingSetMB -Descending
    } | Out-Null

    # Command lines expose how a process was started, which is often the whole
    # answer for "why is this running".
    Invoke-CollectCommand -Context $Context -Directory $out -Name 'process-command-lines' -As Csv -Script {
        Get-CimInstance -ClassName Win32_Process -ErrorAction Stop |
            Select-Object ProcessId, ParentProcessId, Name, CommandLine, ExecutablePath, CreationDate |
            Sort-Object Name
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'services' -As Csv -Script {
        Get-CimInstance -ClassName Win32_Service -ErrorAction Stop |
            Select-Object Name, DisplayName, State, StartMode, StartName, PathName, ProcessId, Description |
            Sort-Object Name
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'services-not-running-but-automatic' -As Csv -Script {
        Get-CimInstance -ClassName Win32_Service -ErrorAction Stop |
            Where-Object { $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' } |
            Select-Object Name, DisplayName, State, StartMode, ExitCode
    } -Note 'a common source of "worked yesterday" reports' | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'logged-on-users' -Script {
        query.exe user 2>&1
        ''
        'Explorer sessions:'
        Get-CimInstance -ClassName Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue |
            ForEach-Object { $_ | Invoke-CimMethod -MethodName GetOwner -ErrorAction SilentlyContinue } |
            Select-Object Domain, User | Format-Table -AutoSize | Out-String -Width 4096
    } | Out-Null
}
