<#
    Software.ps1 - what is installed and what starts automatically.
#>

function Invoke-SoftwareCollector {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $out = New-CollectDirectory -Context $Context -RelativePath 'Software'

    # The registry uninstall hives are read directly rather than via
    # Win32_Product, which triggers an MSI reconfiguration of every package.
    Invoke-CollectCommand -Context $Context -Directory $out -Name 'installed-programs' -As Csv -Script {
        $hives = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        )
        Get-ItemProperty -Path $hives -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName } |
            Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation,
                          @{ Name = 'Scope'; Expression = { if ($_.PSPath -like '*HKEY_CURRENT_USER*') { 'User' } else { 'Machine' } } } |
            Sort-Object DisplayName -Unique
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'appx-packages' -As Csv -Script {
        Get-AppxPackage -ErrorAction Stop | Select-Object Name, PackageFullName, Version, Publisher, InstallLocation, Status
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'hotfixes' -As Csv -Script {
        Get-HotFix -ErrorAction Stop | Select-Object HotFixID, Description, InstalledBy, InstalledOn | Sort-Object InstalledOn -Descending
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'dotnet-versions' -As Csv -Script {
        Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP' -Recurse -ErrorAction SilentlyContinue |
            Get-ItemProperty -Name Version, Release -ErrorAction SilentlyContinue |
            Where-Object { $_.Version } |
            Select-Object @{ Name = 'Key'; Expression = { $_.PSPath -replace '.*NDP\\', '' } }, Version, Release
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'powershell-environment' -Script {
        '$PSVersionTable:'
        $PSVersionTable | Format-List | Out-String -Width 4096
        'Execution policies:'
        Get-ExecutionPolicy -List | Format-Table -AutoSize | Out-String -Width 4096
        'Installed modules (top level):'
        Get-Module -ListAvailable -ErrorAction SilentlyContinue |
            Select-Object Name, Version, ModuleType | Sort-Object Name -Unique |
            Format-Table -AutoSize | Out-String -Width 4096
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'startup-entries' -As Csv -Script {
        $entries = New-Object System.Collections.ArrayList

        $runKeys = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
        )
        foreach ($key in $runKeys) {
            $properties = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
            if (-not $properties) { continue }
            foreach ($property in $properties.PSObject.Properties) {
                if ($property.Name -like 'PS*') { continue }
                $null = $entries.Add([pscustomobject]@{ Source = $key; Name = $property.Name; Command = $property.Value })
            }
        }

        $startupFolders = @(
            (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup')
            (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')
        )
        foreach ($folder in $startupFolders) {
            Get-ChildItem -LiteralPath $folder -File -ErrorAction SilentlyContinue | ForEach-Object {
                $null = $entries.Add([pscustomobject]@{ Source = $folder; Name = $_.Name; Command = $_.FullName })
            }
        }

        $entries
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'scheduled-tasks' -As Csv -Script {
        Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
            $info = $_ | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
            [pscustomobject]@{
                TaskPath       = $_.TaskPath
                TaskName       = $_.TaskName
                State          = $_.State
                Author         = $_.Author
                LastRunTime    = $info.LastRunTime
                LastTaskResult = $info.LastTaskResult
                NextRunTime    = $info.NextRunTime
                Actions        = (($_.Actions | ForEach-Object { $_.Execute }) -join ' | ')
            }
        } | Sort-Object TaskPath, TaskName
    } | Out-Null
}
