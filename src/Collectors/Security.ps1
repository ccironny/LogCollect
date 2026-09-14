<#
    Security.ps1 - Defender, audit policy, local accounts and BitLocker.
#>

function Invoke-SecurityCollector {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $out = New-CollectDirectory -Context $Context -RelativePath 'Security'

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'defender-status' -As List -Script {
        Get-MpComputerStatus -ErrorAction Stop
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'defender-preferences' -As List -Script {
        Get-MpPreference -ErrorAction Stop
    } -Note 'includes exclusion paths, review before sharing externally' | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'defender-detections' -As Csv -Script {
        Get-MpThreatDetection -ErrorAction Stop |
            Select-Object InitialDetectionTime, ThreatID, ActionSuccess, Resources |
            Sort-Object InitialDetectionTime -Descending
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'defender-threats' -As Csv -Script {
        Get-MpThreat -ErrorAction Stop | Select-Object ThreatName, SeverityID, IsActive, Resources
    } | Out-Null

    Copy-CollectTree -Context $Context -Path (Join-Path $env:ProgramData 'Microsoft\Windows Defender\Support') `
        -DestinationDirectory (Join-Path $out 'Defender-Support') -Include @('MPLog-*.log', '*.log') `
        -MaxFiles 10 -RespectAgeFilter -Note 'Defender engine support logs' | Out-Null

    $firewallLog = Join-Path $env:SystemRoot 'System32\LogFiles\Firewall\pfirewall.log'
    if ($Context.IsAdmin) {
        Copy-CollectItem -Context $Context -Path $firewallLog -DestinationDirectory $out | Out-Null
    }
    else {
        Add-CollectIssue -Context $Context -Kind Skipped -Item $firewallLog -Reason 'requires an elevated session'
    }

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'audit-policy' -RequiresAdmin -Script {
        auditpol.exe /get /category:*
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'local-users' -As Csv -Script {
        Get-LocalUser -ErrorAction Stop |
            Select-Object Name, Enabled, LastLogon, PasswordLastSet, PasswordExpires, PasswordRequired, Description
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'local-administrators' -As Csv -Script {
        Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop |
            Select-Object Name, ObjectClass, PrincipalSource
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'bitlocker-status' -As Csv -Script {
        Get-BitLockerVolume -ErrorAction Stop |
            Select-Object MountPoint, VolumeType, ProtectionStatus, EncryptionPercentage, EncryptionMethod, VolumeStatus
    } -Note 'status only, recovery keys are never read' | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'certificates-expiring' -As Csv -Script {
        Get-ChildItem -LiteralPath 'Cert:\LocalMachine\My' -ErrorAction Stop |
            Select-Object Subject, Issuer, NotBefore, NotAfter, Thumbprint, HasPrivateKey |
            Sort-Object NotAfter
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'group-policy-result' -Script {
        gpresult.exe /z
    } -Note 'may take a minute on a domain-joined machine' | Out-Null
}
