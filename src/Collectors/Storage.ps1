<#
    Storage.ps1 - disks, volumes, free space and drive health.
#>

function Invoke-StorageCollector {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $out = New-CollectDirectory -Context $Context -RelativePath 'Storage'

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'volumes' -As Csv -Script {
        Get-Volume -ErrorAction Stop |
            Select-Object DriveLetter, FileSystemLabel, FileSystem, HealthStatus, DriveType,
                          @{ Name = 'SizeGB';      Expression = { [math]::Round($_.Size / 1GB, 2) } },
                          @{ Name = 'FreeGB';      Expression = { [math]::Round($_.SizeRemaining / 1GB, 2) } },
                          @{ Name = 'FreePercent'; Expression = { if ($_.Size) { [math]::Round(100 * $_.SizeRemaining / $_.Size, 1) } } }
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'disks' -As Csv -Script {
        Get-Disk -ErrorAction Stop |
            Select-Object Number, FriendlyName, SerialNumber, HealthStatus, OperationalStatus, PartitionStyle, BusType,
                          @{ Name = 'SizeGB'; Expression = { [math]::Round($_.Size / 1GB, 2) } }
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'physical-disks' -As Csv -Script {
        Get-PhysicalDisk -ErrorAction Stop |
            Select-Object DeviceId, FriendlyName, MediaType, BusType, HealthStatus, OperationalStatus,
                          @{ Name = 'SizeGB'; Expression = { [math]::Round($_.Size / 1GB, 2) } }
    } | Out-Null

    # SMART-style counters explain slow or failing drives better than health
    # status alone, which often still reads Healthy on a dying disk.
    Invoke-CollectCommand -Context $Context -Directory $out -Name 'disk-reliability-counters' -As Csv -Script {
        Get-PhysicalDisk -ErrorAction Stop | ForEach-Object {
            $counters = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
            [pscustomobject]@{
                DeviceId            = $_.DeviceId
                FriendlyName        = $_.FriendlyName
                Temperature         = $counters.Temperature
                PowerOnHours        = $counters.PowerOnHours
                Wear                = $counters.Wear
                ReadErrorsTotal     = $counters.ReadErrorsTotal
                WriteErrorsTotal    = $counters.WriteErrorsTotal
                StartStopCycleCount = $counters.StartStopCycleCount
            }
        }
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'partitions' -As Csv -Script {
        Get-Partition -ErrorAction Stop |
            Select-Object DiskNumber, PartitionNumber, DriveLetter, Type, IsBoot, IsSystem,
                          @{ Name = 'SizeGB'; Expression = { [math]::Round($_.Size / 1GB, 2) } }
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'disk-errors' -As Csv -Script {
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = @('disk', 'Disk', 'Ntfs', 'volmgr', 'storahci', 'stornvme') ; StartTime = $Context.Since } -ErrorAction SilentlyContinue |
            Select-Object TimeCreated, Id, ProviderName, LevelDisplayName,
                          @{ Name = 'Message'; Expression = { ($_.Message -replace '\s+', ' ') } }
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'shadow-copies' -RequiresAdmin -Script {
        vssadmin.exe list shadowstorage
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'largest-temp-folders' -As Csv -Script {
        $targets = @($env:TEMP, (Join-Path $env:SystemRoot 'Temp'), (Join-Path $env:SystemRoot 'SoftwareDistribution\Download'))
        foreach ($target in $targets) {
            if (-not (Test-Path -LiteralPath $target)) { continue }
            $measure = Get-ChildItem -LiteralPath $target -Recurse -File -Force -ErrorAction SilentlyContinue |
                Measure-Object -Property Length -Sum
            [pscustomobject]@{
                Path    = $target
                Files   = $measure.Count
                SizeMB  = [math]::Round(($measure.Sum / 1MB), 1)
            }
        }
    } -Note 'the usual suspects when a system drive fills up' | Out-Null
}
