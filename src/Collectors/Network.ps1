<#
    Network.ps1 - adapters, routing, name resolution, firewall and proxy state.
#>

function Invoke-NetworkCollector {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $out = New-CollectDirectory -Context $Context -RelativePath 'Network'

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'ipconfig-all' -Script { ipconfig.exe /all } | Out-Null
    Invoke-CollectCommand -Context $Context -Directory $out -Name 'dns-cache'    -Script { ipconfig.exe /displaydns } | Out-Null
    Invoke-CollectCommand -Context $Context -Directory $out -Name 'route-table'  -Script { route.exe print } | Out-Null
    Invoke-CollectCommand -Context $Context -Directory $out -Name 'arp-cache'    -Script { arp.exe -a } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'adapters' -As Csv -Script {
        Get-NetAdapter -ErrorAction Stop |
            Select-Object Name, InterfaceDescription, Status, MacAddress, LinkSpeed, MediaType, DriverVersion, DriverDate
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'ip-configuration' -As List -Script {
        Get-NetIPConfiguration -Detailed -ErrorAction Stop
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'listening-ports' -As Csv -Script {
        $processes = @{}
        Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $processes[$_.Id] = $_.ProcessName }
        Get-NetTCPConnection -ErrorAction Stop |
            Select-Object State, LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess,
                          @{ Name = 'Process'; Expression = { $processes[[int]$_.OwningProcess] } } |
            Sort-Object State, LocalPort
    } | Out-Null

    # netstat -b needs elevation but names the owning executable, which the
    # cmdlet above cannot do for protected processes.
    Invoke-CollectCommand -Context $Context -Directory $out -Name 'netstat-processes' -RequiresAdmin -Script {
        netstat.exe -anob
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'hosts-file' -Script {
        Get-Content -LiteralPath (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts') -ErrorAction Stop
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'proxy-settings' -Script {
        'WinHTTP proxy:'
        netsh.exe winhttp show proxy
        ''
        'Per-user Internet Settings:'
        Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue |
            Select-Object ProxyEnable, ProxyServer, ProxyOverride, AutoConfigURL |
            Format-List | Out-String -Width 4096
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'firewall-profiles' -Script {
        netsh.exe advfirewall show allprofiles
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'firewall-rules-enabled' -As Csv -Script {
        Get-NetFirewallRule -Enabled True -ErrorAction Stop |
            Select-Object DisplayName, Direction, Action, Profile, Enabled, Description |
            Sort-Object Direction, DisplayName
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'wireless-profiles' -Script {
        netsh.exe wlan show interfaces
        ''
        netsh.exe wlan show profiles
    } -Note 'profile names only; keys are never requested' | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'network-profiles' -As Csv -Script {
        Get-NetConnectionProfile -ErrorAction Stop |
            Select-Object Name, InterfaceAlias, NetworkCategory, IPv4Connectivity, IPv6Connectivity
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'smb-shares' -As Csv -Script {
        Get-SmbShare -ErrorAction Stop | Select-Object Name, Path, Description, ShareState
    } | Out-Null

    if ($Context.IncludeConnectivityTests) {
        Write-CollectLog -Message 'Running outbound connectivity tests (-IncludeConnectivityTests).'
        Invoke-CollectCommand -Context $Context -Directory $out -Name 'connectivity-tests' -Script {
            foreach ($target in @('8.8.8.8', 'www.microsoft.com', 'login.microsoftonline.com')) {
                '=== {0} ===' -f $target
                Test-NetConnection -ComputerName $target -InformationLevel Detailed -WarningAction SilentlyContinue |
                    Format-List | Out-String -Width 4096
            }
        } -Note 'generated outbound traffic at collection time' | Out-Null
    }
    else {
        Add-CollectIssue -Context $Context -Kind Skipped -Item 'connectivity-tests' `
            -Reason 'off by default, pass -IncludeConnectivityTests to run live network probes'
    }
}
