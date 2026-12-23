<#
    System.ps1 - machine identity, OS build, hardware, drivers and firmware.
#>

function Invoke-SystemCollector {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $out = New-CollectDirectory -Context $Context -RelativePath 'System'

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'systeminfo' -Script {
        systeminfo.exe
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'computer-info' -As List -Script {
        Get-ComputerInfo -ErrorAction Stop
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'operating-system' -As List -Script {
        Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'computer-system' -As List -Script {
        Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'bios' -As List -Script {
        Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'processor' -As List -Script {
        Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop |
            Select-Object Name, Manufacturer, NumberOfCores, NumberOfLogicalProcessors,
                          MaxClockSpeed, L2CacheSize, L3CacheSize, Status
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'memory' -As Csv -Script {
        Get-CimInstance -ClassName Win32_PhysicalMemory -ErrorAction Stop |
            Select-Object BankLabel, DeviceLocator, Manufacturer, Capacity, Speed, PartNumber
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'uptime-and-boot' -Script {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $uptime = (Get-Date) - $os.LastBootUpTime
        [pscustomobject]@{
            LastBootUpTime = $os.LastBootUpTime
            UptimeDays     = [math]::Round($uptime.TotalDays, 2)
            UptimeReadable = '{0}d {1}h {2}m' -f $uptime.Days, $uptime.Hours, $uptime.Minutes
            LocalDateTime  = $os.LocalDateTime
            TimeZone       = (Get-TimeZone -ErrorAction SilentlyContinue).DisplayName
        } | Format-List
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'environment-variables' -As Csv -Script {
        Get-ChildItem Env: | Select-Object Name, Value
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'drivers' -Script {
        driverquery.exe /v /fo table
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'signed-drivers' -As Csv -Script {
        Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction Stop |
            Select-Object DeviceName, Manufacturer, DriverVersion, DriverDate, IsSigned, InfName
    } | Out-Null

    # The only dated record of driver packages that goes back further than the
    # event logs. Windows rotates it, hence the wildcard.
    Copy-CollectTree -Context $Context -Path (Join-Path $env:SystemRoot 'INF') `
        -DestinationDirectory (Join-Path $out 'DriverInstallLog') -Include @('setupapi.dev*.log') `
        -MaxFiles 4 -Note 'driver package install history' | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'problem-devices' -As Csv -Script {
        Get-PnpDevice -ErrorAction Stop |
            Where-Object { $_.Status -ne 'OK' } |
            Select-Object Status, Class, FriendlyName, InstanceId, Problem, ProblemDescription
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'power-scheme' -Script {
        powercfg.exe /list
        ''
        powercfg.exe /a
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'secure-boot-and-tpm' -Script {
        $report = [ordered]@{}
        try   { $report['SecureBootEnabled'] = Confirm-SecureBootUEFI -ErrorAction Stop }
        catch { $report['SecureBootEnabled'] = 'unavailable: ' + $_.Exception.Message }
        try   { $report['Tpm'] = (Get-Tpm -ErrorAction Stop | Out-String -Width 4096).Trim() }
        catch { $report['Tpm'] = 'unavailable: ' + $_.Exception.Message }
        $report.GetEnumerator() | ForEach-Object { '{0}: {1}' -f $_.Key, $_.Value }
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'domain-and-licensing' -Script {
        $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
        'PartOfDomain : {0}' -f $cs.PartOfDomain
        'Domain       : {0}' -f $cs.Domain
        'Workgroup    : {0}' -f $cs.Workgroup
        ''
        'Activation status:'
        Get-CimInstance SoftwareLicensingProduct -ErrorAction SilentlyContinue |
            Where-Object { $_.PartialProductKey } |
            Select-Object Name, LicenseStatus, GracePeriodRemaining |
            Format-Table -AutoSize | Out-String -Width 4096
    } | Out-Null

    # Reliability history is the fastest way to spot a machine that has been
    # crashing or failing to install updates over the collection window.
    Invoke-CollectCommand -Context $Context -Directory $out -Name 'reliability-records' -As Csv -Script {
        Get-CimInstance -ClassName Win32_ReliabilityRecords -ErrorAction Stop |
            Where-Object { $_.TimeGenerated -ge $Context.Since } |
            Select-Object TimeGenerated, SourceName, EventIdentifier, ProductName, Message |
            Sort-Object TimeGenerated -Descending
    } | Out-Null
}
