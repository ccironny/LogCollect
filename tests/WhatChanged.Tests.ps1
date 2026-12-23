<#
    WhatChanged.Tests.ps1 - tests for Find-WhatChanged, run by Invoke-Tests.ps1.

    The ten scenarios at the end are invented. They pin down how the ranking is
    meant to behave; they do not show how often it is right on real machines.
#>

$script:Now = [datetime]'2026-12-20T12:00:00'

function New-TestRecord {
    param([string]$Provider, [int]$Id, [datetime]$Time = $script:Now, [object[]]$Values = @(), [hashtable]$Fields = @{})
    [pscustomobject]@{ Time = $Time; Provider = $Provider; Id = $Id; Values = $Values; Fields = $Fields }
}

function New-TestTimeline {
    param([object[]]$Changes = @(), [object[]]$Symptoms = @(), [datetime[]]$Boots = @(), [int]$Days = 30)
    [pscustomobject]@{
        SchemaVersion = 1; Computer = 'WKSTN-0142'; Windows = 'Windows 11 Pro (build 26200)'; Elevated = $false; Redacted = $false
        WindowStart = $script:Now.AddDays(-$Days); WindowEnd = $script:Now
        Changes = @($Changes); Symptoms = @($Symptoms); Boots = @($Boots)
        Coverage = @(New-CoverageEntry -Name 'System log' -Status Read -Found 3 -Oldest $script:Now.AddDays(-90))
    }
}

# Short forms, in days and hours before "now", to keep the scenarios readable.
function At { param([double]$DaysAgo, [double]$Hours = 0) $script:Now.AddDays(-$DaysAgo).AddHours($Hours) }

function New-TestCrash {
    param([datetime]$Time, [string]$App, [string]$Module = 'ntdll.dll', [string]$Path = '')
    ConvertFrom-SymptomEvent -Record (New-TestRecord 'Application Error' 1000 $Time @($App, '1.0', '0', $Module, '1.0', '0', 'c0000005', '0', '0', '0', $Path))
}

function New-TestBlueScreen {
    param([datetime]$Time, [string]$Code)
    ConvertFrom-SymptomEvent -Record (New-TestRecord 'Microsoft-Windows-WER-SystemErrorReporting' 1001 $Time @("$Code (0x0, 0x0, 0x0, 0x0)", 'C:\Windows\MEMORY.DMP', 'id'))
}

Describe-Group 'WhatChanged: reading changes' {
    Test-Case 'reads a successful install' {
        $change = ConvertFrom-ChangeEvent -Record (New-TestRecord 'MsiInstaller' 1033 -Values @('Contoso VPN', '5.1', '1033', '0', 'Contoso Ltd'))
        Assert-Equal 'AppInstalled' $change.Kind
        Assert-Equal 'Contoso VPN' $change.Title
        Assert-Equal 'Contoso Ltd' $change.Vendor
    }
    Test-Case 'ignores an install that failed' {
        Assert-True ($null -eq (ConvertFrom-ChangeEvent -Record (New-TestRecord 'MsiInstaller' 1033 -Values @('Contoso VPN', '5.1', '1033', '1603', 'Contoso Ltd'))))
    }
    Test-Case 'counts an install that only needs a restart' {
        Assert-Equal 'AppInstalled' (ConvertFrom-ChangeEvent -Record (New-TestRecord 'MsiInstaller' 1033 -Values @('X', '1', '0', '3010', 'Y'))).Kind
    }
    Test-Case 'tells a driver service from a program service' {
        Assert-Equal 'KernelService' (ConvertFrom-ChangeEvent -Record (New-TestRecord 'Service Control Manager' 7045 -Fields @{ ServiceName = 'vgk'; ImagePath = 'C:\Program Files\Riot\vgk.sys' })).Kind
        Assert-Equal 'Service' (ConvertFrom-ChangeEvent -Record (New-TestRecord 'Service Control Manager' 7045 -Fields @{ ServiceName = 'Upd'; ImagePath = '"C:\Program Files\Upd\upd.exe" -k' })).Kind
    }
    Test-Case 'ignores the driver Defender loads with each definition update' {
        Assert-True ($null -eq (ConvertFrom-ChangeEvent -Record (New-TestRecord 'Service Control Manager' 7045 -Fields @{ ServiceName = 'MpKslabc123'; ImagePath = 'C:\x\MpKslDrv.sys' })))
    }
    Test-Case 'reads a driver from the device log' {
        $change = ConvertFrom-ChangeEvent -Record (New-TestRecord 'Microsoft-Windows-Kernel-PnP' 400 -Fields @{
            DriverProvider = 'NVIDIA'; DriverVersion = '32.0.15.6094'; ClassGuid = '{4d36e968-e325-11ce-bfc1-08002be10318}'; DeviceUpdated = 'true'; DriverName = 'oem12.inf' })
        Assert-Equal 'NVIDIA display driver' $change.Title
        Assert-Equal 'Display' $change.DeviceClass
    }
    Test-Case 'reports a plugged-in device but not the ones Windows adds itself' {
        $fields = @{ DriverProvider = 'Microsoft'; ClassGuid = '{36fc9e60-c465-11cf-8056-444553540000}'; DeviceUpdated = 'false'; DeviceInstanceId = 'USB\VID_046D&PID_C52B\5' }
        Assert-Equal 'DeviceAdded' (ConvertFrom-ChangeEvent -Record (New-TestRecord 'Microsoft-Windows-Kernel-PnP' 400 -Fields $fields)).Kind
        $fields.DeviceInstanceId = 'ACPI\VMBUS\0'
        Assert-True ($null -eq (ConvertFrom-ChangeEvent -Record (New-TestRecord 'Microsoft-Windows-Kernel-PnP' 400 -Fields $fields)))
    }
    Test-Case 'classifies Windows Update titles' {
        $cases = [ordered]@{
            'NVIDIA - Display - 32.0.15.6094'                                                          = 'Driver'
            'Realtek Semiconductor Corp. - MEDIA - 6.0.9571.1'                                         = 'Driver'
            'Dell, Inc. - Firmware - 1.21.0'                                                           = 'Firmware'
            '2026-12 Cumulative Update for Windows 11 Version 25H2 for x64-based Systems (KB5071417)'  = 'WindowsUpdate'
            'Windows 11, version 26H2'                                                                 = 'FeatureUpdate'
            'Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.4)'  = 'Definitions'
            '9NBLGGH4NNS1-Microsoft.DesktopAppInstaller'                                               = 'StoreApp'
        }
        foreach ($title in $cases.Keys) {
            Assert-Equal $cases[$title] (ConvertFrom-UpdateTitle -Time $script:Now -Title $title -Source 'test').Kind $title
        }
    }
    Test-Case 'reads only new, successful packages from the driver install log' {
        $log = @(
            '[Device Install Log]'
            '>>>  [Setup Import Driver Package - C:\Windows\SoftwareDistribution\Download\nv_dispi.inf]'
            '>>>  Section start 2026/12/10 09:14:22.123'
            '     inf: Provider: NVIDIA'
            '     inf: Class GUID: {4d36e968-e325-11ce-bfc1-08002be10318}'
            '     inf: Driver Version: 11/02/2026,32.0.15.6094'
            '<<<  Section end 2026/12/10 09:14:30.456'
            '<<<  [Exit status: SUCCESS]'
            '>>>  [Setup Import Driver Package - C:\x\broken.inf]'
            '>>>  Section start 2026/12/11 09:14:22.123'
            '     inf: Provider: Broken Inc'
            '<<<  [Exit status: FAILURE(0xe0000247)]'
            '>>>  [Setup Import Driver Package - C:\x\again.inf]'
            '>>>  Section start 2026/12/12 09:14:22.123'
            '     inf: Provider: Intel'
            "     sto: Driver package already imported as 'oem5.inf'."
            '<<<  [Exit status: SUCCESS]'
        )
        $found = @(ConvertFrom-SetupApiLog -Line $log)
        Assert-Equal 1 $found.Count
        Assert-Equal 'NVIDIA display driver' $found[0].Title
        Assert-Equal '32.0.15.6094' $found[0].Version
        Assert-Equal ([datetime]'2026-12-10T09:14:22') $found[0].Time
    }
    Test-Case 'keeps installed programs to the day and skips odd dates' {
        $entry = [pscustomobject]@{ DisplayName = 'Contoso VPN'; DisplayVersion = '5.1'; Publisher = 'Contoso'; InstallDate = '20261218'; InstallLocation = 'C:\Program Files\Contoso'; DisplayIcon = ''; SystemComponent = $null; ParentKeyName = $null }
        Assert-Equal 'Day' (ConvertFrom-UninstallEntry -Entry $entry).Precision
        $entry.InstallDate = '18/12/2026'
        Assert-True ($null -eq (ConvertFrom-UninstallEntry -Entry $entry))
    }
}

Describe-Group 'WhatChanged: reading symptoms' {
    Test-Case 'reads crash codes in each form Windows writes' {
        Assert-Equal 0x116 (ConvertTo-BugCheckCode '0x00000116 (0xffff, 0x0)')
        Assert-Equal 0x141 (ConvertTo-BugCheckCode '141')
        Assert-Equal 0x9F  (ConvertTo-BugCheckCode '0x1000009f')
        Assert-Equal 0     (ConvertTo-BugCheckCode '')
    }
    Test-Case 'reads a zero restart code as power loss, not a blue screen' {
        Assert-Equal 'PowerLoss' (ConvertFrom-SymptomEvent -Record (New-TestRecord 'Microsoft-Windows-Kernel-Power' 41 -Fields @{ BugcheckCode = '0' })).Kind
    }
    Test-Case 'reads the restart code as decimal' {
        Assert-Equal 0x116 (ConvertFrom-SymptomEvent -Record (New-TestRecord 'Microsoft-Windows-Kernel-Power' 41 -Fields @{ BugcheckCode = '278' })).Code
    }
    Test-Case 'counts a blue screen and its restart record once' {
        $pair = @(
            New-TestBlueScreen (At 2) '0x00000116'
            ConvertFrom-SymptomEvent -Record (New-TestRecord 'Microsoft-Windows-Kernel-Power' 41 (At 2 -0.05) -Fields @{ BugcheckCode = '278' })
        )
        Assert-Equal 1 @(Remove-DuplicateSymptom -Symptom $pair).Count
    }
    Test-Case 'ignores events it does not know' {
        Assert-True ($null -eq (ConvertFrom-SymptomEvent -Record (New-TestRecord 'Some Other Program' 1000 -Values @('x'))))
        Assert-True ($null -eq (ConvertFrom-ChangeEvent  -Record (New-TestRecord 'Some Other Program' 1033 -Values @('x'))))
    }
}

Describe-Group 'WhatChanged: merging and matching' {
    Test-Case 'folds one driver update from three logs into one change' {
        $merged = @(Merge-ChangeRecord -Change @(
            New-ChangeRecord -Time (At 5) -Kind Driver -Title 'NVIDIA display driver' -Vendor 'NVIDIA' -Version '32.0' -DeviceClass Display -Source 'a'
            New-ChangeRecord -Time (At 5 0.1) -Kind Driver -Title 'NVIDIA audio driver' -Vendor 'NVIDIA Corporation' -Version '1.4' -DeviceClass Audio -Source 'b'
            New-ChangeRecord -Time (At 5 6) -Kind Driver -Title 'NVIDIA display driver' -Vendor 'NVIDIA' -Version '32.0' -DeviceClass Display -Source 'c'
        ))
        Assert-Equal 1 $merged.Count
        Assert-Equal 'NVIDIA drivers (display, audio)' $merged[0].Title
        Assert-Equal 3 $merged[0].Sources.Count
    }
    Test-Case 'treats a driver package and its service as one change' {
        $merged = @(Merge-ChangeRecord -Change @(
            New-ChangeRecord -Time (At 5) -Kind KernelService -Title 'mlx5' -Vendor 'Mellanox' -Path 'C:\x\mlx5.sys' -Source 'a'
            New-ChangeRecord -Time (At 5 0.1) -Kind Driver -Title 'Mellanox Technologies network driver' -Vendor 'Mellanox Technologies Ltd.' -DeviceClass Network -Source 'b'
        ))
        Assert-Equal 1 $merged.Count
        Assert-Equal 'Mellanox Technologies network driver' $merged[0].Title
        Assert-Equal 'Driver' $merged[0].Kind
    }
    Test-Case 'reads every way Windows writes a driver path' {
        foreach ($text in @('\SystemRoot\System32\drivers\a.sys', 'System32\drivers\a.sys', '%SystemRoot%\System32\drivers\a.sys', '\??\C:\Windows\System32\drivers\a.sys', '"C:\Windows\System32\drivers\a.sys"')) {
            Assert-Equal 'C:\Windows\System32\drivers\a.sys' (Resolve-DriverPath -Path $text -SystemRoot 'C:\Windows') $text
        }
    }
    Test-Case 'keeps different vendors apart' {
        Assert-Equal 2 @(Merge-ChangeRecord -Change @(
            New-ChangeRecord -Time (At 5) -Kind Driver -Title 'a' -Vendor 'NVIDIA' -Source 'a'
            New-ChangeRecord -Time (At 5) -Kind Driver -Title 'b' -Vendor 'Intel' -Source 'a'
        )).Count
    }
    Test-Case 'treats a program and its own service as one change' {
        $merged = @(Merge-ChangeRecord -Change @(
            New-ChangeRecord -Time (At 5).Date -Kind AppInstalled -Title 'Ledger' -Path 'C:\Program Files\Ledger\' -Source 'a' -Precision Day
            New-ChangeRecord -Time (At 5) -Kind Service -Title 'LedgerSync' -Path '"C:\Program Files\Ledger\sync.exe" -k' -Source 'b'
            New-ChangeRecord -Time (At 5) -Kind Service -Title 'Unrelated' -Path 'C:\Program Files\LedgerTwo\x.exe' -Source 'b'
        ))
        Assert-Equal 2 $merged.Count
        $ledger = @($merged | Where-Object { $_.Title -eq 'Ledger' })[0]
        Assert-Equal 'Exact' $ledger.Precision
        Assert-Equal (At 5) $ledger.Time
    }
    Test-Case 'does not treat a shared folder as belonging to one program' {
        foreach ($shared in @('C:\', 'C:\Windows', 'C:\Windows\System32', 'C:\Program Files', 'C:\Program Files (x86)\')) {
            Assert-Equal '' (Get-ChangeFolder -Change ([pscustomobject]@{ Path = $shared })) $shared
        }
    }
    Test-Case 'a crash outranks a stream of device warnings' {
        $noise = 1..9 | ForEach-Object { ConvertFrom-SymptomEvent -Record (New-TestRecord 'Microsoft-Windows-Kernel-PnP' 411 (At $_) -Fields @{ DeviceInstanceId = 'VMBUS\1' }) }
        $result = Resolve-Diagnosis -Timeline (New-TestTimeline -Symptoms (@($noise) + @((New-TestCrash (At 2) 'ledger.exe'), (New-TestCrash (At 1) 'ledger.exe'))))
        Assert-Equal 'AppCrash' $result.Problem.Kind
    }
    Test-Case 'matches a program file to its product' {
        Assert-True  (Test-NameMatch 'Discord.exe' 'Discord')
        Assert-True  (Test-NameMatch 'photoshop.exe' 'Adobe Photoshop 2026')
        Assert-True  (Test-NameMatch 'ContosoVpnUi.exe' 'Contoso VPN Client')
        Assert-False (Test-NameMatch 'chrome.exe' 'Adobe Photoshop 2026')
    }
    Test-Case 'does not match on words every program uses' {
        Assert-False (Test-NameMatch 'setup.exe' 'Contoso Setup')
        Assert-False (Test-NameMatch 'updater.exe' 'Fabrikam Updater')
    }
}

Describe-Group 'WhatChanged: ten invented breakages' {
    $nvidia = { param($Time) New-ChangeRecord -Time $Time -Kind Driver -Title 'NVIDIA display driver' -Vendor 'NVIDIA' -Version '32.0.15.6094' -DeviceClass Display -Source 'test' }
    $patch  = { param($Time) New-ChangeRecord -Time $Time -Kind WindowsUpdate -Title '2026-12 Cumulative Update (KB5071417)' -Version 'KB5071417' -Vendor 'Microsoft' -Source 'test' }
    $app    = { param($Time, $Title, $Path = '') New-ChangeRecord -Time $Time -Kind AppInstalled -Title $Title -Path $Path -Source 'test' }

    Test-Case '1. graphics driver, then graphics crashes: high confidence' {
        $result = Resolve-Diagnosis -Timeline (New-TestTimeline -Changes @((& $nvidia (At 6)), (& $app (At 6 2) 'Spotify'), (& $patch (At 9))) -Symptoms @(
            ConvertFrom-SymptomEvent -Record (New-TestRecord 'Display' 4101 (At 5) @('nvlddmkm'))
            New-TestBlueScreen (At 4) '0x00000116'
        ))
        Assert-Equal 'NVIDIA display driver' $result.Suspects[0].Change.Title
        Assert-Equal 'High' $result.Verdict
    }
    Test-Case '2. a program update, then that program crashes' {
        $result = Resolve-Diagnosis -Timeline (New-TestTimeline -Changes @((& $app (At 3) 'Contoso Ledger'), (& $patch (At 3 5))) -Symptoms @(
            (New-TestCrash (At 2) 'ledger.exe'), (New-TestCrash (At 1) 'ledger.exe')))
        Assert-Equal 'Contoso Ledger' $result.Suspects[0].Change.Title
        Assert-Equal 'High' $result.Verdict
    }
    Test-Case '3. a program that crashes inside the graphics driver blames the driver' {
        $result = Resolve-Diagnosis -Timeline (New-TestTimeline -Changes @((& $nvidia (At 3)), (& $app (At 2.5) 'Spotify')) -Symptoms @(
            (New-TestCrash (At 2) 'game.exe' 'nvwgf2umx.dll')))
        Assert-Equal 'NVIDIA display driver' $result.Suspects[0].Change.Title
    }
    Test-Case '4. a generic blue screen after a new driver stays below high confidence' {
        $result = Resolve-Diagnosis -Timeline (New-TestTimeline -Changes @(
            New-ChangeRecord -Time (At 3) -Kind KernelService -Title 'antitamper' -Path 'C:\x\antitamper.sys' -Source 'test') `
            -Symptoms @((New-TestBlueScreen (At 2.5) '0x0000003B')))
        Assert-Equal 'antitamper' $result.Suspects[0].Change.Title
        Assert-Equal 'Medium' $result.Verdict 'timing alone must not reach high'
    }
    Test-Case '5. hardware errors point at hardware, not at the nearest change' {
        $whea = 1..4 | ForEach-Object { ConvertFrom-SymptomEvent -Record (New-TestRecord 'Microsoft-Windows-WHEA-Logger' 18 (At (5 - $_))) }
        Assert-Equal 'Hardware' (Resolve-Diagnosis -Timeline (New-TestTimeline -Changes @((& $app (At 4.2) 'Spotify')) -Symptoms $whea)).Verdict
    }
    Test-Case '6. nothing changed before the problem: says so' {
        $result = Resolve-Diagnosis -Timeline (New-TestTimeline -Changes @((& $nvidia (At 1))) -Symptoms @((New-TestBlueScreen (At 5) '0x00000116')))
        Assert-Equal 'NothingFits' $result.Verdict
        Assert-Equal 0 $result.Suspects.Count 'a later change cannot be the cause'
    }
    Test-Case '7. an update that waited for a restart is timed from the restart' {
        $result = Resolve-Diagnosis -Timeline (New-TestTimeline -Changes @((& $patch (At 12))) -Boots @((At 3)) -Symptoms @((New-TestBlueScreen (At 2.8) '0x0000007E')))
        Assert-Match ($result.Suspects[0].Reasons -join ' ') 'first restart after it'
        Assert-True ($result.Suspects[0].Timing -gt 30)
    }
    Test-Case '8. a crash that was already happening is not pinned on a later change' {
        $crashes = @(29.8, 20, 10, 2) | ForEach-Object { New-TestBlueScreen (At $_) '0x0000009F' }
        $result = Resolve-Diagnosis -Timeline (New-TestTimeline -Changes @((& $nvidia (At 3))) -Symptoms $crashes)
        Assert-True $result.Problem.Chronic
        Assert-Equal 0 $result.Suspects.Count
    }
    Test-Case '9. the user gives a date and nothing was logged' {
        $result = Resolve-Diagnosis -Timeline (New-TestTimeline -Changes @(
            New-ChangeRecord -Time (At 6) -Kind Driver -Title 'Realtek audio driver' -Vendor 'Realtek' -DeviceClass Audio -Source 'test')) -When (At 5).Date
        Assert-Equal 'Realtek audio driver' $result.Suspects[0].Change.Title
        Assert-False ($result.Verdict -eq 'High') 'there is no evidence beyond timing'
    }
    Test-Case '10. a healthy PC gets no accusation' {
        $result = Resolve-Diagnosis -Timeline (New-TestTimeline -Changes @((& $nvidia (At 6)), (& $patch (At 9))))
        Assert-Equal 'NoProblem' $result.Verdict
        Assert-Equal 0 $result.Suspects.Count
    }

    Test-Case 'virus definitions are never a suspect' {
        $result = Resolve-Diagnosis -Timeline (New-TestTimeline -Changes @(
            ConvertFrom-UpdateTitle -Time (At 3) -Title 'Security Intelligence Update - KB2267602' -Source 'test') -Symptoms @((New-TestBlueScreen (At 2.9) '0x0000003B')))
        Assert-Equal 0 $result.Suspects.Count
    }
    Test-Case '-App narrows the problem to one program' {
        $result = Resolve-Diagnosis -App 'ledger' -Timeline (New-TestTimeline -Symptoms @((New-TestBlueScreen (At 4) '0x0000003B'), (New-TestCrash (At 2) 'ledger.exe')))
        Assert-Equal 'AppCrash' $result.Problem.Kind
    }
}

Describe-Group 'WhatChanged: report, saving and redaction' {
    $timeline = New-TestTimeline -Changes @(
        New-ChangeRecord -Time (At 3) -Kind AppInstalled -Title '<script>alert(1)</script> Ledger' -Path 'C:\Users\jsmith\AppData\Local\Ledger' -Version '2.0' -Source 'test'
        New-ChangeRecord -Time (At 4).Date -Kind AppInstalled -Title 'Mail sync for anna@contoso.com' -Source 'test' -Precision Day
    ) -Symptoms @((New-TestCrash (At 2) 'ledger.exe' 'ntdll.dll' 'C:\Users\jsmith\AppData\Local\Ledger\ledger.exe')) -Boots @((At 2.5))

    Test-Case 'escapes names that contain markup' {
        $page = New-DiagnosisReport -Diagnosis (Resolve-Diagnosis -Timeline $timeline)
        Assert-NotMatch $page '<script'
        Assert-Match $page '&lt;script&gt;'
    }
    Test-Case 'loads nothing from outside the page' {
        Assert-NotMatch (New-DiagnosisReport -Diagnosis (Resolve-Diagnosis -Timeline $timeline)) '(src|href)\s*=|@import|url\('
    }
    Test-Case 'gives the same answer after saving and loading' {
        $path = Join-Path $script:TestRoot 'timeline.json'
        Export-Timeline -Timeline $timeline -Path $path
        $before = Resolve-Diagnosis -Timeline $timeline
        $after  = Resolve-Diagnosis -Timeline (Import-Timeline -Path $path)
        Assert-Equal $before.Headline $after.Headline
        Assert-Equal $before.Suspects[0].Score $after.Suspects[0].Score
        Assert-Equal $before.Problem.Start $after.Problem.Start
    }
    Test-Case 'the command removes names and still finds the cause' {
        $saved = Join-Path $script:TestRoot 'to-redact.json'
        Export-Timeline -Timeline $timeline -Path $saved
        $scrubbed = Join-Path $script:TestRoot 'redacted.json'
        $result = & (Join-Path $sourceRoot 'Find-WhatChanged.ps1') -FromTimeline $saved -Redact -SaveTimeline $scrubbed `
            -OutputPath $script:TestRoot -Quiet -PassThru
        $page = Get-Content -LiteralPath $result.ReportPath -Raw
        Assert-Match $page 'Mail sync for &lt;EMAIL&gt;'
        foreach ($text in @($page, (Get-Content -LiteralPath $scrubbed -Raw))) {
            Assert-NotMatch $text 'jsmith|anna@contoso|WKSTN-0142'
        }
        Assert-Equal 'High' $result.Verdict
    }
    Test-Case 'reports a source that could not be read' {
        $partial = New-TestTimeline
        $partial.Coverage = @(New-CoverageEntry -Name 'System log' -Status Unavailable -Note 'Access is denied')
        Assert-Match (New-DiagnosisReport -Diagnosis (Resolve-Diagnosis -Timeline $partial)) 'Could not be read: Access is denied'
    }
}
