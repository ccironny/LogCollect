<#
    Records.ps1 - turns raw Windows history into two kinds of record:

      change   something that was installed, updated, removed or added
      symptom  something that went wrong

    Everything here is a pure function over plain objects, so it can be tested
    on any platform. Reading the machine is the job of Sources.ps1.

    Event text is never parsed. Messages are translated on non-English Windows,
    so only the event's own data values are used.
#>

$script:DeviceClassByGuid = @{
    '4d36e968-e325-11ce-bfc1-08002be10318' = 'Display'
    '4d36e96c-e325-11ce-bfc1-08002be10318' = 'Audio'
    '4d36e972-e325-11ce-bfc1-08002be10318' = 'Network'
    '4d36e96a-e325-11ce-bfc1-08002be10318' = 'Storage'
    '4d36e97b-e325-11ce-bfc1-08002be10318' = 'Storage'
    '4d36e967-e325-11ce-bfc1-08002be10318' = 'Storage'
    '4d36e97d-e325-11ce-bfc1-08002be10318' = 'System'
    '4d36e96b-e325-11ce-bfc1-08002be10318' = 'Input'
    '4d36e96f-e325-11ce-bfc1-08002be10318' = 'Input'
    '745a17a0-74d3-11d0-b6fe-00a0c90f57da' = 'Input'
    '36fc9e60-c465-11cf-8056-444553540000' = 'USB'
    'e0cbf06c-cd8b-4647-bb8a-263b43f0f974' = 'Bluetooth'
    '4d36e979-e325-11ce-bfc1-08002be10318' = 'Printer'
    '1ed2bbf9-11f0-4084-b21f-ad83a8e6dcdc' = 'Printer'
    'ca3e7ab9-b4c3-4ae6-8251-579ef933890f' = 'Camera'
    '6bdd1fc6-810f-11d0-bec7-08002be2092f' = 'Camera'
    'f2e7dd72-6468-4e36-b6f1-6488f42c1b52' = 'Firmware'
}

# Windows Update spells the class out in the title instead.
$script:DeviceClassByName = @{
    'display' = 'Display'; 'media' = 'Audio'; 'audioprocessingobject' = 'Audio'
    'net' = 'Network'; 'network' = 'Network'; 'hdc' = 'Storage'; 'scsiadapter' = 'Storage'
    'diskdrive' = 'Storage'; 'system' = 'System'; 'hidclass' = 'Input'; 'keyboard' = 'Input'
    'mouse' = 'Input'; 'usb' = 'USB'; 'usbdevice' = 'USB'; 'bluetooth' = 'Bluetooth'
    'printer' = 'Printer'; 'printqueue' = 'Printer'; 'camera' = 'Camera'; 'image' = 'Camera'
    'firmware' = 'Firmware'
}

# Driver files that turn up in crash records, and whose they are. An empty
# vendor means the file is part of Windows and only tells us the area.
$script:KnownModule = @(
    @{ Pattern = '^nv(lddmkm|ldumd|wgf2um|d3dum|oglv|cuda)';               Vendor = 'nvidia';   Class = 'Display' }
    @{ Pattern = '^(amdkmdag|atikmdag|atikmpag|amdxx|atiumd|atidxx|atio6axx|amdxc)'; Vendor = 'amd'; Class = 'Display' }
    @{ Pattern = '^(igdkmd|igfx|igd1|igdum|igxelp|igc)';                   Vendor = 'intel';    Class = 'Display' }
    @{ Pattern = '^rtkvhd';                                                Vendor = 'realtek';  Class = 'Audio' }
    @{ Pattern = '^(rt640|rt68|rtux|rtwlan|rtw8|rtl8)';                    Vendor = 'realtek';  Class = 'Network' }
    @{ Pattern = '^(netwtw|netwbw|netwsw|e1[a-z]|e2f)';                    Vendor = 'intel';    Class = 'Network' }
    @{ Pattern = '^iastor';                                                Vendor = 'intel';    Class = 'Storage' }
    @{ Pattern = '^(athw|qca)';                                            Vendor = 'qualcomm'; Class = 'Network' }
    @{ Pattern = '^bcmwl';                                                 Vendor = 'broadcom'; Class = 'Network' }
    @{ Pattern = '^(dxgkrnl|dxgmms|watchdog\.)';                           Vendor = '';         Class = 'Display' }
    @{ Pattern = '^(stornvme|storport|storahci|classpnp|ntfs\.)';          Vendor = '';         Class = 'Storage' }
    @{ Pattern = '^(usbxhci|usbhub|ucx01000)';                             Vendor = '';         Class = 'USB' }
    @{ Pattern = '^(bthport|bthusb)';                                      Vendor = '';         Class = 'Bluetooth' }
    @{ Pattern = '^(ndis\.|tcpip\.|netio\.|nwifi\.)';                      Vendor = '';         Class = 'Network' }
    @{ Pattern = '^(portcls|hdaudbus|hdaudio)';                            Vendor = '';         Class = 'Audio' }
)

# Nature says what kind of cause the code usually has. 'any' is deliberate for
# the common codes that every kind of fault can produce.
$script:KnownBugCheck = @{
    0x0A  = @{ Name = 'IRQL_NOT_LESS_OR_EQUAL';          Nature = 'driver';   Class = '' }
    0x1A  = @{ Name = 'MEMORY_MANAGEMENT';               Nature = 'any';      Class = '' }
    0x1E  = @{ Name = 'KMODE_EXCEPTION_NOT_HANDLED';     Nature = 'driver';   Class = '' }
    0x24  = @{ Name = 'NTFS_FILE_SYSTEM';                Nature = 'any';      Class = 'Storage' }
    0x3B  = @{ Name = 'SYSTEM_SERVICE_EXCEPTION';        Nature = 'driver';   Class = '' }
    0x50  = @{ Name = 'PAGE_FAULT_IN_NONPAGED_AREA';     Nature = 'any';      Class = '' }
    0x7B  = @{ Name = 'INACCESSIBLE_BOOT_DEVICE';        Nature = 'any';      Class = 'Storage' }
    0x7E  = @{ Name = 'SYSTEM_THREAD_EXCEPTION_NOT_HANDLED'; Nature = 'driver'; Class = '' }
    0x9C  = @{ Name = 'MACHINE_CHECK_EXCEPTION';         Nature = 'hardware'; Class = '' }
    0x9F  = @{ Name = 'DRIVER_POWER_STATE_FAILURE';      Nature = 'driver';   Class = '' }
    0xD1  = @{ Name = 'DRIVER_IRQL_NOT_LESS_OR_EQUAL';   Nature = 'driver';   Class = '' }
    0xEF  = @{ Name = 'CRITICAL_PROCESS_DIED';           Nature = 'any';      Class = '' }
    0xF4  = @{ Name = 'CRITICAL_OBJECT_TERMINATION';     Nature = 'any';      Class = 'Storage' }
    0x101 = @{ Name = 'CLOCK_WATCHDOG_TIMEOUT';          Nature = 'hardware'; Class = '' }
    0x10E = @{ Name = 'VIDEO_MEMORY_MANAGEMENT_INTERNAL'; Nature = 'driver';  Class = 'Display' }
    0x113 = @{ Name = 'VIDEO_DXGKRNL_FATAL_ERROR';       Nature = 'driver';   Class = 'Display' }
    0x116 = @{ Name = 'VIDEO_TDR_FAILURE';               Nature = 'driver';   Class = 'Display' }
    0x117 = @{ Name = 'VIDEO_TDR_TIMEOUT_DETECTED';      Nature = 'driver';   Class = 'Display' }
    0x119 = @{ Name = 'VIDEO_SCHEDULER_INTERNAL_ERROR';  Nature = 'driver';   Class = 'Display' }
    0x124 = @{ Name = 'WHEA_UNCORRECTABLE_ERROR';        Nature = 'hardware'; Class = '' }
    0x133 = @{ Name = 'DPC_WATCHDOG_VIOLATION';          Nature = 'driver';   Class = '' }
    0x139 = @{ Name = 'KERNEL_SECURITY_CHECK_FAILURE';   Nature = 'driver';   Class = '' }
    0x141 = @{ Name = 'VIDEO_ENGINE_TIMEOUT_DETECTED';   Nature = 'driver';   Class = 'Display' }
    0x154 = @{ Name = 'UNEXPECTED_STORE_EXCEPTION';      Nature = 'any';      Class = 'Storage' }
}

# ---------------------------------------------------------------------------
# Record shapes
# ---------------------------------------------------------------------------

function New-ChangeRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][datetime]$Time,
        [Parameter(Mandatory)]
        [ValidateSet('Driver', 'KernelService', 'Service', 'Firmware', 'WindowsUpdate', 'FeatureUpdate',
                     'AppInstalled', 'AppUpdated', 'AppRemoved', 'StoreApp', 'DeviceAdded', 'Definitions')]
        [string]$Kind,
        [Parameter(Mandatory)][string]$Title,
        [string]$Version     = '',
        [string]$Vendor      = '',
        [string]$DeviceClass = '',
        [string]$Path        = '',
        [Parameter(Mandatory)][string]$Source,
        [ValidateSet('Exact', 'Day')][string]$Precision = 'Exact'
    )

    [pscustomobject]@{
        Time        = $Time
        Kind        = $Kind
        Title       = ($Title -replace '\s+', ' ').Trim()
        Version     = $Version.Trim()
        Vendor      = $Vendor.Trim()
        DeviceClass = $DeviceClass
        Path        = $Path.Trim().Trim('"')
        Source      = $Source
        Precision   = $Precision
    }
}

function New-SymptomRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][datetime]$Time,
        [Parameter(Mandatory)]
        [ValidateSet('BlueScreen', 'PowerLoss', 'DisplayReset', 'HardwareError', 'DiskError',
                     'AppCrash', 'AppHang', 'DeviceFailure', 'ServiceFailure', 'UpdateFailure')]
        [string]$Kind,
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][string]$Title,
        [string]$App    = '',
        [string]$Path   = '',
        [string]$Module = '',
        [int]$Code      = 0,
        [Parameter(Mandatory)][string]$Source
    )

    [pscustomobject]@{
        Time   = $Time
        Kind   = $Kind
        Key    = '{0}:{1}' -f $Kind, $Key.ToLowerInvariant()
        Title  = ($Title -replace '\s+', ' ').Trim()
        App    = $App
        Path   = $Path
        Module = $Module
        Code   = $Code
        Source = $Source
    }
}

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

function Get-DeviceClassName {
    [CmdletBinding()]
    param([string]$Class)

    $key = $Class.Trim().Trim('{', '}').ToLowerInvariant()
    if ($script:DeviceClassByGuid.ContainsKey($key)) { return $script:DeviceClassByGuid[$key] }
    if ($script:DeviceClassByName.ContainsKey($key)) { return $script:DeviceClassByName[$key] }
    return ''
}

function Get-VendorKey {
    <#
        .SYNOPSIS
        Reduces the many spellings of a vendor to one comparable word.
    #>
    [CmdletBinding()]
    param([string]$Vendor)

    $text = $Vendor.ToLowerInvariant()
    if (-not $text.Trim()) { return '' }
    if ($text -match 'nvidia')                              { return 'nvidia' }
    if ($text -match 'advanced micro devices|\bamd\b|\bati\b') { return 'amd' }
    if ($text -match 'qualcomm|atheros')                    { return 'qualcomm' }
    foreach ($known in @('intel', 'realtek', 'broadcom', 'mediatek', 'microsoft')) {
        if ($text -match ('\b{0}\b' -f $known)) { return $known }
    }
    return (($text -replace '[^a-z0-9 ]', ' ').Trim() -split '\s+')[0]
}

function Get-ModuleOwner {
    <#
        .SYNOPSIS
        Says whose driver a file name from a crash record is, if it is known.
    #>
    [CmdletBinding()]
    param([string]$Module)

    if (-not $Module) { return $null }
    $name = $Module.ToLowerInvariant()
    foreach ($entry in $script:KnownModule) {
        if ($name -match $entry.Pattern) {
            return [pscustomobject]@{ Vendor = $entry.Vendor; Class = $entry.Class }
        }
    }
    return $null
}

function Get-BugCheckInfo {
    [CmdletBinding()]
    param([int]$Code)

    if ($script:KnownBugCheck.ContainsKey($Code)) {
        $entry = $script:KnownBugCheck[$Code]
        return [pscustomobject]@{ Code = $Code; Name = $entry.Name; Nature = $entry.Nature; Class = $entry.Class }
    }
    return [pscustomobject]@{ Code = $Code; Name = ''; Nature = 'any'; Class = '' }
}

function ConvertTo-BugCheckCode {
    <#
        .SYNOPSIS
        Reads '0x00000116 (0x..., ...)', '0x116', '141' (hex, as WER writes
        it) into a number. Returns 0 when there is nothing to read.
    #>
    [CmdletBinding()]
    param([string]$Text)

    if ($Text -notmatch '^\s*(?:0x)?([0-9a-fA-F]{1,8})\b') { return 0 }
    $value = [Convert]::ToInt64($Matches[1], 16)
    # Live dumps and some hosts set high marker bits on top of the real code.
    return [int]($value -band 0xFFFFFFF)
}

function Resolve-DriverPath {
    <#
        .SYNOPSIS
        Turns the path forms used for driver services into an ordinary path.
    #>
    [CmdletBinding()]
    param([string]$Path, [Parameter(Mandatory)][string]$SystemRoot)

    $text = $Path.Trim().Trim('"') -replace '^\\\?\?\\', ''
    if ($text -match '^(?:\\SystemRoot\\|%SystemRoot%\\)(.+)$') { return ('{0}\{1}' -f $SystemRoot.TrimEnd('\'), $Matches[1]) }
    if ($text -match '^system32\\')                              { return ('{0}\{1}' -f $SystemRoot.TrimEnd('\'), $text) }
    return $text
}

function Get-RecordValue {
    [CmdletBinding()]
    param($Record, [int]$Index)

    $values = @($Record.Values)
    if ($Index -lt $values.Count -and $null -ne $values[$Index]) {
        $text = [string]$values[$Index]
        if ($text -ne '(NULL)') { return $text.Trim() }
    }
    return ''
}

function Get-RecordField {
    [CmdletBinding()]
    param($Record, [string]$Name)

    if ($Record.Fields -and $Record.Fields.Contains($Name) -and $null -ne $Record.Fields[$Name]) {
        return ([string]$Record.Fields[$Name]).Trim()
    }
    return ''
}

# ---------------------------------------------------------------------------
# Changes
# ---------------------------------------------------------------------------

function ConvertFrom-ChangeEvent {
    <#
        .SYNOPSIS
        Turns one event record into a change, or nothing if it is not one.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Record)

    # 3010 and 1641 are "succeeded, restart needed".
    $succeeded = @('0', '3010', '1641')

    switch ('{0}/{1}' -f $Record.Provider, $Record.Id) {
        'MsiInstaller/1033' {
            if ((Get-RecordValue $Record 3) -notin $succeeded) { return }
            $name = Get-RecordValue $Record 0
            if (-not $name) { return }
            New-ChangeRecord -Time $Record.Time -Kind AppInstalled -Title $name -Version (Get-RecordValue $Record 1) `
                -Vendor (Get-RecordValue $Record 4) -Source 'Windows Installer log'
        }
        'MsiInstaller/1034' {
            if ((Get-RecordValue $Record 3) -notin $succeeded) { return }
            $name = Get-RecordValue $Record 0
            if (-not $name) { return }
            New-ChangeRecord -Time $Record.Time -Kind AppRemoved -Title $name -Version (Get-RecordValue $Record 1) `
                -Vendor (Get-RecordValue $Record 4) -Source 'Windows Installer log'
        }
        'MsiInstaller/1036' {
            if ((Get-RecordValue $Record 4) -notin $succeeded) { return }
            $name = Get-RecordValue $Record 0
            if (-not $name) { return }
            New-ChangeRecord -Time $Record.Time -Kind AppUpdated -Title $name -Version (Get-RecordValue $Record 1) `
                -Vendor (Get-RecordValue $Record 5) -Source 'Windows Installer log'
        }
        'Service Control Manager/7045' {
            $name = Get-RecordField $Record 'ServiceName'
            $path = Get-RecordField $Record 'ImagePath'
            if (-not $name) { return }
            # Defender loads a short-lived driver with every definition update.
            if ($name -like 'MpKsl*' -or $path -match 'Windows Defender\\Definition Updates') { return }
            $kind = if ($path -match '\.sys\b') { 'KernelService' } else { 'Service' }
            New-ChangeRecord -Time $Record.Time -Kind $kind -Title $name -Path $path -Source 'Service install log'
        }
        'Microsoft-Windows-Kernel-PnP/400' {
            $provider = Get-RecordField $Record 'DriverProvider'
            $version  = Get-RecordField $Record 'DriverVersion'
            $class    = Get-DeviceClassName (Get-RecordField $Record 'ClassGuid')
            $isUpdate = (Get-RecordField $Record 'DeviceUpdated') -eq 'true'
            $isInbox  = (Get-RecordField $Record 'DriverInbox') -eq 'true' -or (Get-VendorKey $provider) -eq 'microsoft'

            if ($isInbox) {
                # A new device on a driver Windows already had. Only things a
                # person plugs in or pairs count: Windows also "adds" dozens of
                # internal and virtual devices that nobody could act on.
                if ($isUpdate -or -not $class) { return }
                if ((Get-RecordField $Record 'DeviceInstanceId') -notmatch '^(USB|USBSTOR|BTHENUM|BTHLE)\\') { return }
                New-ChangeRecord -Time $Record.Time -Kind DeviceAdded -Title ('{0} device connected' -f $class) `
                    -DeviceClass $class -Vendor $provider -Path (Get-RecordField $Record 'DeviceInstanceId') -Source 'Device log'
                return
            }
            if (-not $provider) { return }
            $kind = if ($class -eq 'Firmware') { 'Firmware' } else { 'Driver' }
            New-ChangeRecord -Time $Record.Time -Kind $kind -Title (Get-DriverTitle -Vendor $provider -DeviceClass $class -Kind $kind) `
                -Version $version -Vendor $provider -DeviceClass $class `
                -Path (Get-RecordField $Record 'DriverName') -Source 'Device log'
        }
        'Microsoft-Windows-WindowsUpdateClient/19' {
            ConvertFrom-UpdateTitle -Time $Record.Time -Title (Get-RecordField $Record 'updateTitle') -Source 'Windows Update log'
        }
    }
}

function Get-DriverTitle {
    [CmdletBinding()]
    param([string]$Vendor, [string]$DeviceClass, [string]$Kind = 'Driver')

    if ($Kind -eq 'Firmware') { return ('{0} firmware' -f $Vendor) }
    if ($DeviceClass)         { return ('{0} {1} driver' -f $Vendor, $DeviceClass.ToLowerInvariant()) }
    return ('{0} driver' -f $Vendor)
}

function ConvertFrom-UpdateTitle {
    <#
        .SYNOPSIS
        Classifies one successful Windows Update entry by its title.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][datetime]$Time,
        [string]$Title,
        [Parameter(Mandatory)][string]$Source
    )

    $text = $Title.Trim()
    if (-not $text) { return }

    # Store apps: a product id, then the package name.
    if ($text -match '^9[A-Z0-9]{11}-(.+)$') {
        New-ChangeRecord -Time $Time -Kind StoreApp -Title $Matches[1] -Source $Source
        return
    }

    # Anti-virus definitions arrive daily and would bury everything else.
    if ($text -match 'KB2267602|KB915597|KB890830|KB4052623') {
        New-ChangeRecord -Time $Time -Kind Definitions -Title $text -Source $Source
        return
    }

    # Drivers: 'Vendor - Class - 1.2.3.4', and older 'Vendor driver update for X'.
    if ($text -match '^(?<vendor>.+?) - (?<class>[A-Za-z ]+?)(?: - .+?)? - (?<version>\d+(?:\.\d+){1,3})$') {
        $vendor  = $Matches['vendor']
        $version = $Matches['version']
        $class   = Get-DeviceClassName ($Matches['class'] -replace ' ', '')
        $kind    = if ($class -eq 'Firmware') { 'Firmware' } else { 'Driver' }
        New-ChangeRecord -Time $Time -Kind $kind -Title (Get-DriverTitle -Vendor $vendor -DeviceClass $class -Kind $kind) `
            -Version $version -Vendor $vendor -DeviceClass $class -Source $Source
        return
    }
    if ($text -match '^(?<vendor>.+?) driver update(?: for (?<device>.+))?') {
        New-ChangeRecord -Time $Time -Kind Driver -Title $text -Vendor $Matches['vendor'] -Source $Source
        return
    }

    $version = if ($text -match '\b(KB\d{6,8})\b') { $Matches[1] } else { '' }
    # A feature update names a Windows version and has no KB of its own.
    $kind = if (-not $version -and $text -match '\bWindows 1\d\b.*\b\d\dH\d\b') { 'FeatureUpdate' } else { 'WindowsUpdate' }
    New-ChangeRecord -Time $Time -Kind $kind -Title $text -Version $version -Vendor 'Microsoft' -Source $Source
}

function ConvertFrom-SetupApiLog {
    <#
        .SYNOPSIS
        Reads driver package imports out of setupapi.dev.log.

        .DESCRIPTION
        This file is the one place Windows keeps a dated, local-time record of
        driver packages going back months. Only successful imports count:
        re-imports of a package that is already there change nothing.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][AllowEmptyCollection()][string[]]$Line)

    $invariant = [System.Globalization.CultureInfo]::InvariantCulture
    $section   = $null

    foreach ($text in $Line) {
        if ($text -match '^>>>\s+\[(?<title>.+)\]\s*$') {
            $section = @{ Title = $Matches['title']; Start = $null; Provider = ''; Class = ''; Version = ''; Present = $false }
            continue
        }
        if (-not $section) { continue }

        if ($text -match '^>>>\s+Section start (?<at>\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)') {
            $section.Start = [datetime]::ParseExact($Matches['at'], 'yyyy/MM/dd HH:mm:ss', $invariant)
        }
        elseif ($text -match '^<<<\s+\[Exit status: (?<status>[A-Z]+)') {
            $isImport = $section.Title -match '^Setup Import Driver Package\b.*?-\s*(?<inf>\S.*)$'
            $inf      = if ($isImport) { ($Matches['inf'] -split '[\\/]')[-1] } else { '' }
            $worked   = $text -match 'Exit status: SUCCESS'
            if ($isImport -and $worked -and $section.Start -and $section.Provider -and -not $section.Present) {
                $class = Get-DeviceClassName $section.Class
                $kind  = if ($class -eq 'Firmware') { 'Firmware' } else { 'Driver' }
                New-ChangeRecord -Time $section.Start -Kind $kind `
                    -Title (Get-DriverTitle -Vendor $section.Provider -DeviceClass $class -Kind $kind) `
                    -Version $section.Version -Vendor $section.Provider -DeviceClass $class -Path $inf `
                    -Source 'Driver install log'
            }
            $section = $null
        }
        elseif (-not $section.Provider -and $text -match '\bProvider:\s+(?<v>\S.*?)\s*$')           { $section.Provider = $Matches['v'] }
        elseif (-not $section.Class    -and $text -match '\bClass GUID:\s+(?<v>\{[0-9a-fA-F-]+\})') { $section.Class = $Matches['v'] }
        elseif (-not $section.Version  -and $text -match '\bDriver Version:\s+[\d/]+,\s*(?<v>[\d.]+)') { $section.Version = $Matches['v'] }
        elseif ($text -match '[Dd]river package already (?:imported|exists)')                        { $section.Present = $true }
    }
}

function ConvertFrom-UninstallEntry {
    <#
        .SYNOPSIS
        Turns an "installed programs" registry entry into a day-precise change.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Entry)

    if (-not $Entry.DisplayName -or $Entry.SystemComponent -eq 1 -or $Entry.ParentKeyName) { return }

    $day = [datetime]::MinValue
    $parsed = [datetime]::TryParseExact([string]$Entry.InstallDate, 'yyyyMMdd',
        [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$day)
    if (-not $parsed) { return }

    $path = [string]$Entry.InstallLocation
    if (-not $path) { $path = ([string]$Entry.DisplayIcon) -replace ',-?\d+$', '' }

    # The registry does not say whether this was a first install or an update.
    New-ChangeRecord -Time $day -Kind AppInstalled -Title ([string]$Entry.DisplayName) -Version ([string]$Entry.DisplayVersion) `
        -Vendor ([string]$Entry.Publisher) -Path $path -Source 'Installed programs list' -Precision Day
}

# ---------------------------------------------------------------------------
# Symptoms
# ---------------------------------------------------------------------------

function Get-BlueScreenTitle {
    [CmdletBinding()]
    param([int]$Code)

    $info = Get-BugCheckInfo -Code $Code
    if ($info.Name) { return ('Blue screen 0x{0:X} ({1})' -f $Code, $info.Name) }
    return ('Blue screen 0x{0:X}' -f $Code)
}

function ConvertFrom-SymptomEvent {
    <#
        .SYNOPSIS
        Turns one event record into a symptom, or nothing if it is not one.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Record)

    $time = $Record.Time

    switch ('{0}/{1}' -f $Record.Provider, $Record.Id) {
        'Microsoft-Windows-WER-SystemErrorReporting/1001' {
            $code = ConvertTo-BugCheckCode (Get-RecordValue $Record 0)
            if (-not $code) { return }
            New-SymptomRecord -Time $time -Kind BlueScreen -Key ('0x{0:X}' -f $code) -Title (Get-BlueScreenTitle $code) `
                -Code $code -Source 'System log'
        }
        'Microsoft-Windows-Kernel-Power/41' {
            # The code is decimal here, and zero when Windows never got the
            # chance to crash properly: power loss, a held button or a freeze.
            $code = 0
            $null = [int]::TryParse((Get-RecordField $Record 'BugcheckCode'), [ref]$code)
            if ($code) {
                New-SymptomRecord -Time $time -Kind BlueScreen -Key ('0x{0:X}' -f $code) -Title (Get-BlueScreenTitle $code) `
                    -Code $code -Source 'System log (restart record)'
            }
            else {
                New-SymptomRecord -Time $time -Kind PowerLoss -Key 'restart' `
                    -Title 'Restarted without shutting down (freeze, power loss or held power button)' -Source 'System log'
            }
        }
        'Display/4101' {
            $module = Get-RecordValue $Record 0
            if ($module -and $module -notmatch '\.') { $module += '.sys' }
            New-SymptomRecord -Time $time -Kind DisplayReset -Key 'display' -Title 'Display driver stopped responding and was reset' `
                -Module $module -Source 'System log'
        }
        'Windows Error Reporting/1001' {
            # Only live kernel dumps are taken from here. Program crashes are
            # already covered by their own events.
            if ((Get-RecordValue $Record 2) -ne 'LiveKernelEvent') { return }
            $code = ConvertTo-BugCheckCode (Get-RecordValue $Record 5)
            $info = Get-BugCheckInfo -Code $code
            if ($info.Class -ne 'Display') { return }
            New-SymptomRecord -Time $time -Kind DisplayReset -Key 'display' -Title 'Graphics hardware timed out and was reset' `
                -Code $code -Source 'Error reports'
        }
        'Application Error/1000' {
            $app = Get-RecordValue $Record 0
            if (-not $app) { return }
            New-SymptomRecord -Time $time -Kind AppCrash -Key $app -Title ('{0} crashed' -f $app) -App $app `
                -Path (Get-RecordValue $Record 10) -Module (Get-RecordValue $Record 3) -Source 'Application log'
        }
        'Application Hang/1002' {
            $app = Get-RecordValue $Record 0
            if (-not $app) { return }
            New-SymptomRecord -Time $time -Kind AppHang -Key $app -Title ('{0} stopped responding' -f $app) -App $app `
                -Path (Get-RecordValue $Record 5) -Source 'Application log'
        }
        'Microsoft-Windows-Kernel-PnP/411' {
            $device = Get-RecordField $Record 'DeviceInstanceId'
            $class  = Get-DeviceClassName (Get-RecordField $Record 'ClassGuid')
            $label  = if ($class) { '{0} device' -f $class } else { 'Device' }
            New-SymptomRecord -Time $time -Kind DeviceFailure -Key $device -Title ('{0} failed to start' -f $label) `
                -Path $device -Source 'Device log'
        }
        'Microsoft-Windows-WindowsUpdateClient/20' {
            $title = Get-RecordField $Record 'updateTitle'
            if (-not $title) { return }
            New-SymptomRecord -Time $time -Kind UpdateFailure -Key $title -Title ('Update failed: {0}' -f $title) -Source 'Windows Update log'
        }
        { $_ -match '^Service Control Manager/(7000|7001|7022|7023|7024|7026|7031|7034)$' } {
            $name = Get-RecordField $Record 'param1'
            if (-not $name) { return }
            New-SymptomRecord -Time $time -Kind ServiceFailure -Key $name -Title ('Service failed: {0}' -f $name) -App $name -Source 'System log'
        }
        { $_ -match '^Microsoft-Windows-WHEA-Logger/(1|18|19|20|46|47)$' } {
            New-SymptomRecord -Time $time -Kind HardwareError -Key 'whea' -Title 'Windows logged a hardware error' -Source 'System log'
        }
        { $_ -match '^(disk/(7|11|51|153)|stor(ahci|nvme)/(11|129)|(Microsoft-Windows-)?Ntfs/55)$' } {
            New-SymptomRecord -Time $time -Kind DiskError -Key 'disk' -Title 'Windows logged a disk error' -Source 'System log'
        }
    }
}
