<#
    Browser.ps1 - browser diagnostics for the Chromium family and Firefox.

    What this collector will NOT touch, ever, regardless of flags:

        Cookies, Cookies-journal, Network\Cookies      (session tokens)
        Login Data, Login Data For Account             (saved passwords)
        Web Data                                       (autofill, card data)
        Local State -> os_crypt.encrypted_key          (the DPAPI key that
                                                        decrypts the above)
        Secure Preferences                             (device identifiers)
        Local Storage, Session Storage, IndexedDB      (site auth tokens)
        logins.json, key4.db, signons.sqlite           (Firefox passwords)
        cookies.sqlite, formhistory.sqlite             (Firefox session/forms)
        sessionstore*.jsonlz4                          (open tabs and cookies)

    Browsing history is off by default and is only collected when the caller
    passes -IncludeBrowsingHistory, which is a deliberate, logged decision.
#>

$script:BrowserDenyList = @(
    'Cookies', 'Cookies-journal', 'Login Data', 'Login Data-journal',
    'Login Data For Account', 'Login Data For Account-journal',
    'Web Data', 'Web Data-journal', 'Secure Preferences',
    'logins.json', 'logins-backup.json', 'key3.db', 'key4.db', 'signons.sqlite',
    'cookies.sqlite', 'cookies.sqlite-wal', 'formhistory.sqlite', 'credentialstate.sqlite'
)

function Get-ChromiumBrowserDefinition {
    <#
        .SYNOPSIS
        Known Chromium based browsers and where they keep their user data.
    #>
    [CmdletBinding()]
    param()

    $local   = $env:LOCALAPPDATA
    $roaming = $env:APPDATA

    @(
        [pscustomobject]@{ Name = 'Chrome';        UserData = Join-Path $local   'Google\Chrome\User Data' }
        [pscustomobject]@{ Name = 'Chrome Beta';   UserData = Join-Path $local   'Google\Chrome Beta\User Data' }
        [pscustomobject]@{ Name = 'Chrome Dev';    UserData = Join-Path $local   'Google\Chrome Dev\User Data' }
        [pscustomobject]@{ Name = 'Chrome Canary'; UserData = Join-Path $local   'Google\Chrome SxS\User Data' }
        [pscustomobject]@{ Name = 'Edge';          UserData = Join-Path $local   'Microsoft\Edge\User Data' }
        [pscustomobject]@{ Name = 'Edge Beta';     UserData = Join-Path $local   'Microsoft\Edge Beta\User Data' }
        [pscustomobject]@{ Name = 'Edge Dev';      UserData = Join-Path $local   'Microsoft\Edge Dev\User Data' }
        [pscustomobject]@{ Name = 'Brave';         UserData = Join-Path $local   'BraveSoftware\Brave-Browser\User Data' }
        [pscustomobject]@{ Name = 'Vivaldi';       UserData = Join-Path $local   'Vivaldi\User Data' }
        [pscustomobject]@{ Name = 'Opera';         UserData = Join-Path $roaming 'Opera Software\Opera Stable' }
        [pscustomobject]@{ Name = 'Opera GX';      UserData = Join-Path $roaming 'Opera Software\Opera GX Stable' }
    )
}

function Select-JsonPath {
    <#
        .SYNOPSIS
        Reads a dotted path out of an object graph produced by ConvertFrom-Json.
        Returns $null when any segment is missing rather than throwing.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()]$InputObject,
        [Parameter(Mandatory)][string]$Path
    )

    $node = $InputObject
    foreach ($segment in ($Path -split '\.')) {
        if ($null -eq $node) { return $null }
        $property = $node.PSObject.Properties[$segment]
        if (-not $property) { return $null }
        $node = $property.Value
    }
    return $node
}

function Select-JsonSubset {
    <#
        .SYNOPSIS
        Builds a new object containing only the named dotted paths.

        .DESCRIPTION
        This is how browser configuration files are collected: an allow list of
        keys is copied out rather than the original file, so nothing unexpected
        travels with the bundle when a browser adds a new field.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()]$InputObject,
        [Parameter(Mandatory)][string[]]$Path
    )

    $result = [ordered]@{}
    foreach ($candidate in $Path) {
        $value = Select-JsonPath -InputObject $InputObject -Path $candidate
        if ($null -ne $value) { $result[$candidate] = $value }
    }
    return [pscustomobject]$result
}

function Resolve-ExtensionMessage {
    <#
        .SYNOPSIS
        Resolves a browser extension's __MSG_key__ placeholder to real text.

        .DESCRIPTION
        Localised extensions put a placeholder in manifest.json and the display
        string in the default locale's message catalogue. Anything that is not
        a placeholder is returned unchanged.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyString()][string]$Value,
        [AllowNull()][AllowEmptyString()][string]$MessageCatalogPath
    )

    if (-not $Value -or $Value -notlike '__MSG_*__') { return $Value }
    if (-not $MessageCatalogPath -or -not (Test-Path -LiteralPath $MessageCatalogPath)) { return $Value }

    $key = $Value.Trim('_') -replace '^MSG_', ''
    try {
        $messages = Get-Content -LiteralPath $MessageCatalogPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    }
    catch { return $Value }

    # Message keys are matched case-insensitively, as the browsers do.
    $entry = $messages.PSObject.Properties | Where-Object { $_.Name -eq $key } | Select-Object -First 1
    if ($entry -and $entry.Value.message) { return $entry.Value.message }
    return $Value
}

function Get-ChromiumExtensionInventory {
    <#
        .SYNOPSIS
        Lists the extensions installed in a Chromium profile with the
        permissions each one asked for.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ProfilePath)

    $extensionRoot = Join-Path $ProfilePath 'Extensions'
    if (-not (Test-Path -LiteralPath $extensionRoot)) { return @() }

    $inventory = New-Object System.Collections.ArrayList

    foreach ($extension in (Get-ChildItem -LiteralPath $extensionRoot -Directory -ErrorAction SilentlyContinue)) {
        foreach ($version in (Get-ChildItem -LiteralPath $extension.FullName -Directory -ErrorAction SilentlyContinue)) {
            $manifestPath = Join-Path $version.FullName 'manifest.json'
            if (-not (Test-Path -LiteralPath $manifestPath)) { continue }

            try { $manifest = Get-Content -LiteralPath $manifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
            catch { continue }

            $locale      = if ($manifest.default_locale) { $manifest.default_locale } else { 'en' }
            $messagePath = Join-Path $version.FullName ('_locales\{0}\messages.json' -f $locale)
            $name        = Resolve-ExtensionMessage -Value $manifest.name        -MessageCatalogPath $messagePath
            $description = Resolve-ExtensionMessage -Value $manifest.description -MessageCatalogPath $messagePath

            $null = $inventory.Add([pscustomobject]@{
                Id               = $extension.Name
                Name             = $name
                Version          = $manifest.version
                ManifestVersion  = $manifest.manifest_version
                Description      = $description
                Permissions      = ($manifest.permissions -join ', ')
                HostPermissions  = ($manifest.host_permissions -join ', ')
                ContentScripts   = @($manifest.content_scripts).Count
                UpdateUrl        = $manifest.update_url
                InstalledPath    = $version.FullName
                InstalledOn      = $version.CreationTime
            })
        }
    }

    return $inventory
}

function Invoke-ChromiumProfileCollection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][string]$ProfilePath,
        [Parameter(Mandatory)][string]$Destination
    )

    $preferencesPath = Join-Path $ProfilePath 'Preferences'
    if (Test-Path -LiteralPath $preferencesPath) {
        try {
            $preferences = Get-Content -LiteralPath $preferencesPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            $subset = Select-JsonSubset -InputObject $preferences -Path @(
                'profile.name'
                'profile.created_by_version'
                'profile.exit_type'
                'profile.managed_user_id'
                'profile.content_settings.pref_version'
                'browser.window_placement'
                'browser.has_seen_welcome_page'
                'session.restore_on_startup'
                'session.startup_urls'
                'homepage'
                'homepage_is_newtabpage'
                'download.default_directory'
                'download.prompt_for_download'
                'default_search_provider_data.template_url_data.short_name'
                'default_search_provider_data.template_url_data.keyword'
                'safebrowsing.enabled'
                'safebrowsing.enhanced'
                'net.network_prediction_options'
                'hardware_acceleration_mode.enabled'
                'plugins.always_open_pdf_externally'
                'protocol_handler.excluded_schemes'
                'extensions.alerts.initialized'
                'extensions.theme.id'
                'proxy'
                'policy'
            )
            Save-CollectText -Context $Context -Path (Join-Path $Destination 'preferences-subset.json') `
                -Content ($subset | ConvertTo-Json -Depth 6) -Source $preferencesPath `
                -Note 'allow-listed keys only, full Preferences file not collected' | Out-Null
        }
        catch {
            Add-CollectIssue -Context $Context -Item $preferencesPath -Reason ('unreadable: {0}' -f $_.Exception.Message)
        }
    }

    # The @() matters: in Windows PowerShell 5.1 a lone object has no Count, so
    # a profile with exactly one extension would be skipped.
    $extensions = @(Get-ChromiumExtensionInventory -ProfilePath $ProfilePath)
    if ($extensions.Count -gt 0) {
        $csv = Join-Path $Destination 'extensions.csv'
        if (-not $Context.DryRun) {
            try {
                $extensions | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
                Add-ManifestEntry -Context $Context -Path $csv -Source (Join-Path $ProfilePath 'Extensions') `
                    -Note ('{0} extension(s)' -f $extensions.Count)
            }
            catch {
                Add-CollectIssue -Context $Context -Item $csv -Reason $_.Exception.Message
            }
        }
    }

    foreach ($logName in @('chrome_debug.log', 'debug.log', 'net-internals-log.json')) {
        Copy-CollectItem -Context $Context -Path (Join-Path $ProfilePath $logName) -DestinationDirectory $Destination | Out-Null
    }

    if ($Context.IncludeBrowsingHistory) {
        Write-CollectLog -Level WARN -Message ('Collecting browsing history from {0} (-IncludeBrowsingHistory).' -f $ProfilePath)
        foreach ($database in @('History', 'Top Sites', 'Shortcuts')) {
            Copy-CollectItem -Context $Context -Path (Join-Path $ProfilePath $database) -DestinationDirectory $Destination `
                -Note 'browsing history, collected on explicit request' | Out-Null
        }
    }
}

function Invoke-ChromiumCollection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][string]$Root
    )

    foreach ($browser in (Get-ChromiumBrowserDefinition)) {
        if (-not (Test-Path -LiteralPath $browser.UserData)) { continue }

        Write-CollectLog -Message ('Browser: {0}' -f $browser.Name)
        $destination = New-CollectDirectory -Context $Context -RelativePath (Join-Path $Root ($browser.Name -replace '\s', '-'))

        # Opera keeps the profile directly in the user-data folder; every other
        # Chromium build uses "Default" plus numbered profiles.
        $profiles = @(Get-ChildItem -LiteralPath $browser.UserData -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' -or $_.Name -eq 'Guest Profile' })
        if ($profiles.Count -eq 0 -and (Test-Path -LiteralPath (Join-Path $browser.UserData 'Preferences'))) {
            $profiles = @(Get-Item -LiteralPath $browser.UserData)
        }
        if ($Context.BrowserProfile) {
            $profiles = @($profiles | Where-Object { Test-NamePattern -Name $_.Name -Pattern $Context.BrowserProfile })
        }

        $localStatePath = Join-Path $browser.UserData 'Local State'
        if (Test-Path -LiteralPath $localStatePath) {
            try {
                $localState = Get-Content -LiteralPath $localStatePath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                $subset = Select-JsonSubset -InputObject $localState -Path @(
                    'browser.enabled_labs_experiments'
                    'browser.last_redirect_origin'
                    'hardware_acceleration_mode_previous'
                    'user_experience_metrics.stability'
                    'variations_country'
                    'variations_permanent_consistency_country'
                    'variations_crash_streak'
                    'variations_failed_to_fetch_seed_streak'
                    'variations_last_fetch_time'
                    'policy.last_statistics_update'
                    'os_update_handler.last_version'
                    'legacy.profile.name.migrated'
                    'was.restarted'
                    'uninstall_metrics'
                )
                # profile.info_cache carries signed-in account names; only the
                # directory layout is useful for diagnostics.
                $infoCache = Select-JsonPath -InputObject $localState -Path 'profile.info_cache'
                if ($infoCache) {
                    $subset | Add-Member -NotePropertyName 'profiles' -NotePropertyValue @(
                        $infoCache.PSObject.Properties | ForEach-Object {
                            [pscustomobject]@{
                                Directory    = $_.Name
                                IsUsingDefaultName = $_.Value.is_using_default_name
                                IsEphemeral  = $_.Value.is_ephemeral
                                Metrics      = $_.Value.metrics_bucket_index
                            }
                        }
                    )
                }
                Save-CollectText -Context $Context -Path (Join-Path $destination 'local-state-subset.json') `
                    -Content ($subset | ConvertTo-Json -Depth 6) -Source $localStatePath `
                    -Note 'allow-listed keys; os_crypt encryption key deliberately excluded' | Out-Null
            }
            catch {
                Add-CollectIssue -Context $Context -Item $localStatePath -Reason ('unreadable: {0}' -f $_.Exception.Message)
            }
        }

        foreach ($logName in @('chrome_debug.log', 'debug.log')) {
            Copy-CollectItem -Context $Context -Path (Join-Path $browser.UserData $logName) -DestinationDirectory $destination | Out-Null
        }

        # Crash report metadata is always useful; the dumps themselves can hold
        # process memory, so they need an explicit opt in.
        $crashpad = Join-Path $browser.UserData 'Crashpad'
        if (Test-Path -LiteralPath $crashpad) {
            $reports = @(Get-ChildItem -LiteralPath (Join-Path $crashpad 'reports') -File -ErrorAction SilentlyContinue |
                Select-Object Name, Length, CreationTime, LastWriteTime)
            if ($reports.Count -gt 0) {
                Save-CollectText -Context $Context -Path (Join-Path $destination 'crashpad-reports.txt') `
                    -Content ($reports | Format-Table -AutoSize | Out-String -Width 4096) -Source $crashpad `
                    -Note 'listing only; pass -IncludeCrashDumps for the dumps themselves' | Out-Null
            }
            Copy-CollectTree -Context $Context -Path $crashpad -DestinationDirectory (Join-Path $destination 'Crashpad') `
                -Include @('*.log', 'settings.dat') -MaxFiles 25 | Out-Null
            if ($Context.IncludeCrashDumps) {
                Copy-CollectTree -Context $Context -Path (Join-Path $crashpad 'reports') `
                    -DestinationDirectory (Join-Path $destination 'Crashpad\reports') -Include @('*.dmp') `
                    -MaxFiles 5 -RespectAgeFilter -Note 'crash dump, may contain process memory' | Out-Null
            }
        }

        foreach ($profileDirectory in $profiles) {
            $profileDestination = New-CollectDirectory -Context $Context `
                -RelativePath (Join-Path (Join-Path $Root ($browser.Name -replace '\s', '-')) ($profileDirectory.Name -replace '\s', '-'))
            Invoke-ChromiumProfileCollection -Context $Context -ProfilePath $profileDirectory.FullName -Destination $profileDestination
        }
    }
}

function Select-FirefoxPreference {
    <#
        .SYNOPSIS
        Filters prefs.js down to settings that are safe to share.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$Line)

    $deny = @(
        '*password*', '*token*', '*secret*', 'services.sync.*', 'identity.*',
        '*.userid', '*.username', '*.account*', 'extensions.webextensions.uuids',
        'browser.urlbar.*history*', 'datareporting.policy.*', '*.clientid', '*.deviceid'
    )

    foreach ($entry in $Line) {
        if ($entry -match '^\s*user_pref\("([^"]+)"') {
            $key = $Matches[1]
            if (Test-NamePattern -Name $key -Pattern $deny) {
                '// removed by LogCollect: {0}' -f $key
                continue
            }
        }
        $entry
    }
}

function Invoke-FirefoxCollection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][string]$Root
    )

    $roaming = Join-Path $env:APPDATA 'Mozilla\Firefox'
    if (-not (Test-Path -LiteralPath $roaming)) { return }

    Write-CollectLog -Message 'Browser: Firefox'
    $destination = New-CollectDirectory -Context $Context -RelativePath (Join-Path $Root 'Firefox')

    foreach ($file in @('profiles.ini', 'installs.ini')) {
        Copy-CollectItem -Context $Context -Path (Join-Path $roaming $file) -DestinationDirectory $destination | Out-Null
    }

    Copy-CollectTree -Context $Context -Path (Join-Path $roaming 'Crash Reports') `
        -DestinationDirectory (Join-Path $destination 'Crash-Reports') `
        -Include @('*.txt', '*.json', 'InstallTime*', 'LastCrash', 'EventsSubmitted*') `
        -Recurse -MaxFiles 100 -Note 'crash report metadata' | Out-Null

    if ($Context.IncludeCrashDumps) {
        Copy-CollectTree -Context $Context -Path (Join-Path $roaming 'Crash Reports\pending') `
            -DestinationDirectory (Join-Path $destination 'Crash-Reports\pending') -Include @('*.dmp', '*.extra') `
            -MaxFiles 5 -RespectAgeFilter -Note 'crash dump, may contain process memory' | Out-Null
    }

    $profileRoots = @(
        (Join-Path $roaming 'Profiles')
        (Join-Path $env:LOCALAPPDATA 'Mozilla\Firefox\Profiles')
    ) | Where-Object { Test-Path -LiteralPath $_ }

    foreach ($profileRoot in $profileRoots) {
        foreach ($profileDirectory in (Get-ChildItem -LiteralPath $profileRoot -Directory -ErrorAction SilentlyContinue)) {
            if ($Context.BrowserProfile -and -not (Test-NamePattern -Name $profileDirectory.Name -Pattern $Context.BrowserProfile)) {
                continue
            }

            $profileDestination = New-CollectDirectory -Context $Context `
                -RelativePath (Join-Path (Join-Path $Root 'Firefox') $profileDirectory.Name)

            foreach ($file in @('addons.json', 'extensions.json', 'compatibility.ini', 'times.json', 'handlers.json', 'extension-preferences.json')) {
                Copy-CollectItem -Context $Context -Path (Join-Path $profileDirectory.FullName $file) -DestinationDirectory $profileDestination | Out-Null
            }

            foreach ($preferenceFile in @('prefs.js', 'user.js')) {
                $source = Join-Path $profileDirectory.FullName $preferenceFile
                if (-not (Test-Path -LiteralPath $source)) { continue }
                try {
                    $filtered = Select-FirefoxPreference -Line (Get-Content -LiteralPath $source -ErrorAction Stop)
                    Save-CollectText -Context $Context -Path (Join-Path $profileDestination $preferenceFile) `
                        -Content ($filtered -join [Environment]::NewLine) -Source $source `
                        -Note 'sync, identity and credential preferences removed' | Out-Null
                }
                catch {
                    Add-CollectIssue -Context $Context -Item $source -Reason $_.Exception.Message
                }
            }

            if ($Context.IncludeBrowsingHistory) {
                Write-CollectLog -Level WARN -Message ('Collecting browsing history from {0} (-IncludeBrowsingHistory).' -f $profileDirectory.FullName)
                Copy-CollectItem -Context $Context -Path (Join-Path $profileDirectory.FullName 'places.sqlite') `
                    -DestinationDirectory $profileDestination -Note 'browsing history, collected on explicit request' | Out-Null
            }
        }
    }
}

function Invoke-BrowserCollector {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $root = 'Browsers'
    $out  = New-CollectDirectory -Context $Context -RelativePath $root

    Save-CollectText -Context $Context -Path (Join-Path $out 'README.txt') -Content @"
Browser diagnostics collected by LogCollect.

Never collected, whatever flags were used:
  cookies, saved passwords, autofill and payment data, the os_crypt key that
  decrypts them, web storage (localStorage / IndexedDB / session storage) and
  Firefox session restore files.

Browsing history in this folder: $(if ($Context.IncludeBrowsingHistory) { 'YES - the operator passed -IncludeBrowsingHistory.' } else { 'no.' })
Crash dumps in this folder:      $(if ($Context.IncludeCrashDumps) { 'YES - the operator passed -IncludeCrashDumps.' } else { 'no, listings only.' })

Configuration files are reproduced as allow-listed subsets rather than copied
whole, so the exact keys present here are the ones LogCollect asked for.
"@ | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'installed-browsers' -As Csv -Script {
        $paths = @(
            'HKLM:\SOFTWARE\Clients\StartMenuInternet'
            'HKLM:\SOFTWARE\WOW6432Node\Clients\StartMenuInternet'
        )
        foreach ($path in $paths) {
            Get-ChildItem -LiteralPath $path -ErrorAction SilentlyContinue | ForEach-Object {
                $command = (Get-ItemProperty -LiteralPath (Join-Path $_.PSPath 'shell\open\command') -ErrorAction SilentlyContinue).'(default)'
                $exe     = if ($command) { $command.Trim('"') -replace '".*$', '' } else { $null }
                [pscustomobject]@{
                    Key       = $_.PSChildName
                    Name      = (Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).'(default)'
                    Path      = $exe
                    Version   = if ($exe -and (Test-Path -LiteralPath $exe)) { (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion } else { $null }
                    Hive      = $path
                }
            }
        }
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'default-browser' -Script {
        $key = 'HKCU:\SOFTWARE\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice'
        $progId = (Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue).ProgId
        'Default handler for https: {0}' -f $progId
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'browser-policies' -As Json -Script {
        $roots = @(
            'HKLM:\SOFTWARE\Policies\Google\Chrome'
            'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
            'HKLM:\SOFTWARE\Policies\Mozilla\Firefox'
            'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave'
            'HKCU:\SOFTWARE\Policies\Google\Chrome'
            'HKCU:\SOFTWARE\Policies\Microsoft\Edge'
        )
        foreach ($root in $roots) {
            if (-not (Test-Path -LiteralPath $root)) { continue }
            Get-ChildItem -LiteralPath $root -Recurse -ErrorAction SilentlyContinue |
                ForEach-Object { $_.PSPath } |
                ForEach-Object { [pscustomobject]@{ Key = $_; Values = (Get-ItemProperty -LiteralPath $_ -ErrorAction SilentlyContinue) } }
            [pscustomobject]@{ Key = $root; Values = (Get-ItemProperty -LiteralPath $root -ErrorAction SilentlyContinue) }
        }
    } -Note 'managed browser policy, the usual cause of "it works on my machine"' | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'browser-processes' -As Csv -Script {
        Get-Process -ErrorAction SilentlyContinue |
            Where-Object { $_.ProcessName -in @('chrome', 'msedge', 'firefox', 'brave', 'vivaldi', 'opera', 'iexplore', 'msedgewebview2') } |
            Select-Object ProcessName, Id, StartTime, @{ Name = 'WorkingSetMB'; Expression = { [math]::Round($_.WorkingSet64 / 1MB, 1) } },
                          @{ Name = 'CpuSeconds'; Expression = { [math]::Round($_.CPU, 1) } }, Path, Responding
    } | Out-Null

    Invoke-CollectCommand -Context $Context -Directory $out -Name 'browser-crash-events' -As Csv -Script {
        $browserExecutables = 'chrome.exe|msedge.exe|firefox.exe|brave.exe|opera.exe|vivaldi.exe|msedgewebview2.exe'
        Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = @(1000, 1001, 1002); StartTime = $Context.Since } -ErrorAction SilentlyContinue |
            Where-Object { $_.Message -match $browserExecutables } |
            Select-Object TimeCreated, Id, ProviderName,
                          @{ Name = 'Message'; Expression = { ($_.Message -replace '\s+', ' ') } }
    } -Note 'application error and hang events naming a browser executable' | Out-Null

    Invoke-ChromiumCollection -Context $Context -Root $root
    Invoke-FirefoxCollection  -Context $Context -Root $root
}
