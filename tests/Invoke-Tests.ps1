<#
.SYNOPSIS
    Test suite for LogCollect.

.DESCRIPTION
    Deliberately dependency free. LogCollect is often run on locked-down
    machines where installing a module from the gallery is not an option, and
    the tests should be runnable in the same places the tool is.

    The suite covers the platform-independent logic: redaction, filtering,
    configuration subsetting, the size budget and - most importantly - the
    guarantee that credential material never reaches the bundle.

.EXAMPLE
    pwsh -File tests/Invoke-Tests.ps1
#>

[CmdletBinding()]
param([switch]$Detailed)

$ErrorActionPreference = 'Stop'

$script:Passed = 0
$script:Failed = 0
$script:CurrentGroup = ''

function Describe-Group {
    param([string]$Name, [scriptblock]$Body)
    $script:CurrentGroup = $Name
    Write-Host ''
    Write-Host $Name -ForegroundColor Cyan
    Write-Host ('-' * $Name.Length) -ForegroundColor Cyan
    & $Body
}

function Test-Case {
    param([string]$Name, [scriptblock]$Body)
    try {
        & $Body
        $script:Passed++
        Write-Host ('  PASS  {0}' -f $Name) -ForegroundColor Green
    }
    catch {
        $script:Failed++
        Write-Host ('  FAIL  {0}' -f $Name) -ForegroundColor Red
        Write-Host ('        {0}' -f $_.Exception.Message) -ForegroundColor Red
    }
}

function Assert-Equal {
    param($Expected, $Actual, [string]$Because = '')
    if ($Expected -ne $Actual) {
        throw ('expected [{0}] but got [{1}] {2}' -f $Expected, $Actual, $Because)
    }
}

function Assert-True {
    param($Condition, [string]$Because = '')
    if (-not $Condition) { throw ('expected true. {0}' -f $Because) }
}

function Assert-False {
    param($Condition, [string]$Because = '')
    if ($Condition) { throw ('expected false. {0}' -f $Because) }
}

function Assert-Match {
    param([string]$Actual, [string]$Pattern)
    if ($Actual -notmatch $Pattern) { throw ('[{0}] does not match /{1}/' -f $Actual, $Pattern) }
}

function Assert-NotMatch {
    param([string]$Actual, [string]$Pattern)
    if ($Actual -match $Pattern) { throw ('[{0}] unexpectedly matches /{1}/' -f $Actual, $Pattern) }
}

# ---------------------------------------------------------------------------

$repositoryRoot = Split-Path -Parent $PSScriptRoot
$sourceRoot     = Join-Path $repositoryRoot 'src'

foreach ($library in @('Common.ps1', 'Redaction.ps1', 'Archive.ps1')) {
    . (Join-Path $sourceRoot (Join-Path 'Lib' $library))
}
foreach ($collector in (Get-ChildItem -LiteralPath (Join-Path $sourceRoot 'Collectors') -Filter '*.ps1')) {
    . $collector.FullName
}
foreach ($part in (Get-ChildItem -LiteralPath (Join-Path $sourceRoot 'Changes') -Filter '*.ps1')) {
    . $part.FullName
}

$script:TestRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('logcollect-tests-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$null = New-Item -ItemType Directory -Path $script:TestRoot -Force

function New-TestContext {
    param([int]$MaxFileSizeMB = 100, [int]$MaxTotalSizeMB = 2048, [switch]$IncludeBrowsingHistory, [switch]$IncludeCrashDumps)
    $staging = Join-Path $script:TestRoot ('ctx-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    New-CollectContext -StagingPath $staging -Days 7 -MaxFileSizeMB $MaxFileSizeMB -MaxTotalSizeMB $MaxTotalSizeMB `
        -IncludeBrowsingHistory:$IncludeBrowsingHistory -IncludeCrashDumps:$IncludeCrashDumps -Quiet
}

# ---------------------------------------------------------------------------

Describe-Group 'Source files' {
    Test-Case 'every script parses without errors' {
        $files = @(Get-ChildItem -LiteralPath $sourceRoot -Recurse -Filter '*.ps1') +
                 @(Get-ChildItem -LiteralPath (Join-Path $repositoryRoot 'tools') -Filter '*.ps1' -ErrorAction SilentlyContinue)
        foreach ($file in $files) {
            $parseErrors = $null
            $null = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$parseErrors)
            if ($parseErrors) { throw ('{0}: {1}' -f $file.Name, $parseErrors[0].Message) }
        }
    }

    Test-Case 'no bare Out-String, which renders empty on a headless host' {
        $offenders = Get-ChildItem -LiteralPath $sourceRoot -Recurse -Filter '*.ps1' |
            Select-String -Pattern 'Out-String(?!\s+-Width)' |
            Where-Object { $_.Line -notmatch 'Out-String\s+-Width' }
        if ($offenders) { throw ('bare Out-String at: ' + (($offenders | ForEach-Object { '{0}:{1}' -f $_.Filename, $_.LineNumber }) -join ', ')) }
    }
}

Describe-Group 'Get-FriendlySize' {
    Test-Case 'formats bytes without decimals'  { Assert-Equal '512 B' (Get-FriendlySize -Bytes 512) }
    Test-Case 'formats kilobytes'               { Assert-Equal '1.00 KB' (Get-FriendlySize -Bytes 1024) }
    Test-Case 'formats megabytes'               { Assert-Equal '1.50 MB' (Get-FriendlySize -Bytes (1.5 * 1MB)) }
    Test-Case 'formats gigabytes'               { Assert-Equal '2.00 GB' (Get-FriendlySize -Bytes (2 * 1GB)) }
    Test-Case 'handles zero'                    { Assert-Equal '0 B' (Get-FriendlySize -Bytes 0) }
}

Describe-Group 'Test-NamePattern' {
    Test-Case 'matches a wildcard pattern'      { Assert-True  (Test-NamePattern -Name 'CBS.log' -Pattern @('*.log')) }
    Test-Case 'matches any pattern in the set'  { Assert-True  (Test-NamePattern -Name 'setup.xml' -Pattern @('*.log', '*.xml')) }
    Test-Case 'returns false when nothing matches' { Assert-False (Test-NamePattern -Name 'notes.txt' -Pattern @('*.log')) }
    Test-Case 'returns false for an empty pattern set' { Assert-False (Test-NamePattern -Name 'notes.txt' -Pattern @()) }
    Test-Case 'is case insensitive'             { Assert-True  (Test-NamePattern -Name 'CBS.LOG' -Pattern @('*.log')) }
}

Describe-Group 'Redaction' {
    $identity = @{ UserName = 'jsmith'; ComputerName = 'WKSTN-0142'; UserDomain = 'CONTOSO' }
    $rules = New-RedactionRuleSet @identity -IncludeIPAddresses

    Test-Case 'replaces the user segment of a profile path' {
        Assert-Equal 'C:\Users\<USER>\Desktop' (Invoke-Redaction -Text 'C:\Users\jsmith\Desktop' -RuleSet $rules)
    }
    Test-Case 'replaces e-mail addresses' {
        Assert-Equal 'mail <EMAIL> ok' (Invoke-Redaction -Text 'mail bob.smith@example.co.uk ok' -RuleSet $rules)
    }
    Test-Case 'replaces MAC addresses' {
        Assert-Match (Invoke-Redaction -Text 'phys 00:1A:2B:3C:4D:5E' -RuleSet $rules) '<MAC>'
    }
    Test-Case 'replaces a compound password key' {
        Assert-Match (Invoke-Redaction -Text 'proxyPassword:"hunter2"' -RuleSet $rules) '<REDACTED>'
    }
    Test-Case 'replaces bearer tokens' {
        Assert-Match (Invoke-Redaction -Text 'Bearer eyJhbGciOiJIUzI1NiJ9xxxxxxxx' -RuleSet $rules) '<TOKEN>'
    }
    Test-Case 'replaces product keys' {
        Assert-Match (Invoke-Redaction -Text 'key ABCDE-12345-FGHIJ-67890-KLMNO' -RuleSet $rules) '<PRODUCT_KEY>'
    }
    Test-Case 'keeps loopback addresses readable' {
        Assert-Match (Invoke-Redaction -Text 'bound to 127.0.0.1' -RuleSet $rules) '127\.0\.0\.1'
    }
    Test-Case 'replaces other IPv4 addresses when asked' {
        Assert-Match (Invoke-Redaction -Text 'peer 10.20.30.40' -RuleSet $rules) '<IPV4>'
    }
    Test-Case 'leaves IPv4 alone by default' {
        $defaults = New-RedactionRuleSet @identity
        Assert-Match (Invoke-Redaction -Text 'peer 10.20.30.40' -RuleSet $defaults) '10\.20\.30\.40'
    }
    Test-Case 'leaves ordinary text untouched' {
        $text = 'The service started normally at 09:15 and handled 42 requests.'
        Assert-Equal $text (Invoke-Redaction -Text $text -RuleSet $rules)
    }
    Test-Case 'ignores names too short to be distinctive' {
        $shortNames = @{ UserName = 'jo'; ComputerName = 'pc'; UserDomain = 'wg' }
        $short = New-RedactionRuleSet @shortNames
        Assert-False ($short | Where-Object { $_.Name -eq 'user-name' }) 'a two-letter user name would match everywhere'
    }
}

Describe-Group 'Select-JsonPath and Select-JsonSubset' {
    $document = '{"a":{"b":{"c":42}},"top":"value","empty":null}' | ConvertFrom-Json

    Test-Case 'reads a nested path'              { Assert-Equal 42 (Select-JsonPath -InputObject $document -Path 'a.b.c') }
    Test-Case 'reads a top level path'           { Assert-Equal 'value' (Select-JsonPath -InputObject $document -Path 'top') }
    Test-Case 'returns null for a missing path'  { Assert-True ($null -eq (Select-JsonPath -InputObject $document -Path 'a.x.y')) }
    Test-Case 'returns null rather than throwing on a missing root' {
        Assert-True ($null -eq (Select-JsonPath -InputObject $document -Path 'nope.nope.nope'))
    }
    Test-Case 'subset keeps only requested keys' {
        $subset = Select-JsonSubset -InputObject $document -Path @('a.b.c', 'missing.key')
        Assert-Equal 42 $subset.'a.b.c'
        Assert-False ($subset.PSObject.Properties.Name -contains 'missing.key') 'absent keys should not appear'
    }
}

Describe-Group 'Browser extension inventory' {
    $extensionRoot = Join-Path $script:TestRoot 'profile\Extensions\aaaabbbbccccddddeeeeffffgggghhhh\2.0_0'
    $null = New-Item -ItemType Directory -Path (Join-Path $extensionRoot '_locales\en') -Force
    '{"name":"__MSG_appName__","description":"__MSG_appDesc__","version":"2.0","manifest_version":3,"default_locale":"en","permissions":["tabs"]}' |
        Set-Content -LiteralPath (Join-Path $extensionRoot 'manifest.json')
    '{"appName":{"message":"Test Extension"},"appDesc":{"message":"Does testing"}}' |
        Set-Content -LiteralPath (Join-Path $extensionRoot '_locales\en\messages.json')

    $inventory = @(Get-ChromiumExtensionInventory -ProfilePath (Join-Path $script:TestRoot 'profile'))

    Test-Case 'finds the extension'                  { Assert-Equal 1 $inventory.Count }
    Test-Case 'resolves the localised name'          { Assert-Equal 'Test Extension' $inventory[0].Name }
    Test-Case 'resolves the localised description'   { Assert-Equal 'Does testing' $inventory[0].Description }
    Test-Case 'records the permissions requested'    { Assert-Equal 'tabs' $inventory[0].Permissions }
    Test-Case 'returns empty for a profile with no extensions' {
        Assert-Equal 0 (@(Get-ChromiumExtensionInventory -ProfilePath (Join-Path $script:TestRoot 'no-such-profile'))).Count
    }
}

Describe-Group 'Resolve-ExtensionMessage' {
    $catalog = Join-Path $script:TestRoot 'messages.json'
    '{"greeting":{"message":"Hello"}}' | Set-Content -LiteralPath $catalog

    Test-Case 'resolves a placeholder'          { Assert-Equal 'Hello' (Resolve-ExtensionMessage -Value '__MSG_greeting__' -MessageCatalogPath $catalog) }
    Test-Case 'passes plain text through'       { Assert-Equal 'Plain Name' (Resolve-ExtensionMessage -Value 'Plain Name' -MessageCatalogPath $catalog) }
    Test-Case 'keeps the placeholder when the key is absent' {
        Assert-Equal '__MSG_missing__' (Resolve-ExtensionMessage -Value '__MSG_missing__' -MessageCatalogPath $catalog)
    }
    Test-Case 'keeps the placeholder when the catalogue is absent' {
        Assert-Equal '__MSG_greeting__' (Resolve-ExtensionMessage -Value '__MSG_greeting__' -MessageCatalogPath (Join-Path $script:TestRoot 'nope.json'))
    }
}

Describe-Group 'Firefox preference filtering' {
    $lines = @(
        'user_pref("network.proxy.type", 1);'
        'user_pref("services.sync.username", "jsmith@contoso.com");'
        'user_pref("identity.fxaccounts.account.device.name", "LAPTOP");'
        'user_pref("signon.management.page.os-auth.token", "abc");'
        'user_pref("browser.startup.homepage", "https://example.com");'
    )
    $filtered = @(Select-FirefoxPreference -Line $lines) -join "`n"

    Test-Case 'keeps diagnostic preferences'    { Assert-Match $filtered 'network\.proxy\.type' }
    Test-Case 'drops sync account preferences'  { Assert-NotMatch $filtered 'jsmith@contoso\.com' }
    Test-Case 'drops identity preferences'      { Assert-NotMatch $filtered 'LAPTOP' }
    Test-Case 'drops token preferences'         { Assert-NotMatch $filtered '"abc"' }
    Test-Case 'leaves a note where it removed something' { Assert-Match $filtered 'removed by LogCollect' }
    Test-Case 'preserves the line count'        { Assert-Equal $lines.Count (@(Select-FirefoxPreference -Line $lines)).Count }
}

Describe-Group 'Event channel names' {
    Test-Case 'makes a channel name safe for a file name' {
        Assert-Equal 'Microsoft-Windows-WindowsUpdateClient-Operational' `
            (Get-EventChannelName -Channel 'Microsoft-Windows-WindowsUpdateClient/Operational')
    }
    Test-Case 'leaves a simple name alone' { Assert-Equal 'System' (Get-EventChannelName -Channel 'System') }
}

Describe-Group 'Size budget' {
    Test-Case 'allows a file that fits'          {
        $context = New-TestContext
        Assert-True (Test-CollectBudget -Context $context -AdditionalBytes 1024)
    }
    Test-Case 'refuses a file that would exceed the total' {
        $context = New-TestContext -MaxTotalSizeMB 1
        $context.BytesCollected = 1MB
        Assert-False (Test-CollectBudget -Context $context -AdditionalBytes 1)
    }
    Test-Case 'skips a file over the per-file limit and records why' {
        $context = New-TestContext -MaxFileSizeMB 1
        $big = Join-Path $script:TestRoot 'big.bin'
        [System.IO.File]::WriteAllBytes($big, (New-Object byte[] (2MB)))
        $result = Copy-CollectItem -Context $context -Path $big -DestinationDirectory (Join-Path $context.StagingPath 'x')
        Assert-True ($null -eq $result) 'the copy should not happen'
        Assert-Equal 1 $context.Issues.Count
        Assert-Match $context.Issues[0].Reason 'per-file limit'
    }
    Test-Case 'copies a file that fits and records it in the manifest' {
        $context = New-TestContext
        $small = Join-Path $script:TestRoot 'small.txt'
        'hello' | Set-Content -LiteralPath $small
        $result = Copy-CollectItem -Context $context -Path $small -DestinationDirectory (Join-Path $context.StagingPath 'x')
        Assert-True ($null -ne $result)
        Assert-Equal 1 $context.Manifest.Count
    }
    Test-Case 'ignores a file that is not there' {
        $context = New-TestContext
        $result = Copy-CollectItem -Context $context -Path (Join-Path $script:TestRoot 'absent.txt') -DestinationDirectory $context.StagingPath
        Assert-True ($null -eq $result)
        Assert-Equal 0 $context.Issues.Count
    }
}

Describe-Group 'Copy-CollectTree' {
    $treeRoot = Join-Path $script:TestRoot 'tree'
    $null = New-Item -ItemType Directory -Path (Join-Path $treeRoot 'nested') -Force
    'a' | Set-Content -LiteralPath (Join-Path $treeRoot 'one.log')
    'b' | Set-Content -LiteralPath (Join-Path $treeRoot 'two.txt')
    'c' | Set-Content -LiteralPath (Join-Path $treeRoot 'nested\three.log')

    Test-Case 'copies only the included patterns' {
        $context = New-TestContext
        $target  = Join-Path $context.StagingPath 'out'
        $copied  = Copy-CollectTree -Context $context -Path $treeRoot -DestinationDirectory $target -Include @('*.log')
        Assert-Equal 1 $copied
        Assert-True (Test-Path -LiteralPath (Join-Path $target 'one.log'))
        Assert-False (Test-Path -LiteralPath (Join-Path $target 'two.txt'))
    }

    Test-Case 'recurses and preserves the relative layout' {
        $context = New-TestContext
        $target  = Join-Path $context.StagingPath 'out'
        $copied  = Copy-CollectTree -Context $context -Path $treeRoot -DestinationDirectory $target -Include @('*.log') -Recurse
        Assert-Equal 2 $copied
        Assert-True (Test-Path -LiteralPath (Join-Path $target 'nested\three.log'))
    }

    Test-Case 'tolerates a trailing separator on the source path' {
        $context = New-TestContext
        $target  = Join-Path $context.StagingPath 'out'
        $copied  = Copy-CollectTree -Context $context -Path ($treeRoot + [System.IO.Path]::DirectorySeparatorChar) `
            -DestinationDirectory $target -Include @('*.log') -Recurse
        Assert-Equal 2 $copied
    }

    Test-Case 'honours the exclude list' {
        $context = New-TestContext
        $target  = Join-Path $context.StagingPath 'out'
        $copied  = Copy-CollectTree -Context $context -Path $treeRoot -DestinationDirectory $target -Exclude @('*.txt')
        Assert-Equal 1 $copied
    }

    Test-Case 'returns zero for a directory that is not there' {
        $context = New-TestContext
        Assert-Equal 0 (Copy-CollectTree -Context $context -Path (Join-Path $script:TestRoot 'nope') -DestinationDirectory $context.StagingPath)
    }

    Test-Case 'caps the file count and records the cap' {
        $context = New-TestContext
        $target  = Join-Path $context.StagingPath 'out'
        $copied  = Copy-CollectTree -Context $context -Path $treeRoot -DestinationDirectory $target -Include @('*.log') -Recurse -MaxFiles 1
        Assert-Equal 1 $copied
        Assert-Match $context.Issues[0].Reason 'most recent'
    }
}

Describe-Group 'Archive creation' {
    Test-Case 'zips a folder and reports its hash' {
        $source = Join-Path $script:TestRoot 'to-zip'
        $null = New-Item -ItemType Directory -Path $source -Force
        'content' | Set-Content -LiteralPath (Join-Path $source 'file.txt')
        $archive = New-CollectArchive -SourceDirectory $source -DestinationPath (Join-Path $script:TestRoot 'out.zip')
        Assert-True (Test-Path -LiteralPath $archive.Path)
        Assert-True ($archive.Bytes -gt 0)
        Assert-Match $archive.Sha256 '^[0-9A-F]{64}$'
    }
}

# ---------------------------------------------------------------------------
# The reason this tool needs a test suite at all.
# ---------------------------------------------------------------------------

Describe-Group 'Browser collection never captures credential material' {
    $fixture = Join-Path $script:TestRoot 'fixture'
    $userData = Join-Path $fixture 'Local\Google\Chrome\User Data'
    $profile  = Join-Path $userData 'Default'
    $null = New-Item -ItemType Directory -Path $profile -Force

    # Files that must never appear in a bundle, each with a unique marker.
    'COOKIE-MARKER'   | Set-Content -LiteralPath (Join-Path $profile 'Cookies')
    'PASSWORD-MARKER' | Set-Content -LiteralPath (Join-Path $profile 'Login Data')
    'AUTOFILL-MARKER' | Set-Content -LiteralPath (Join-Path $profile 'Web Data')
    'HISTORY-MARKER'  | Set-Content -LiteralPath (Join-Path $profile 'History')
    '{"os_crypt":{"encrypted_key":"CRYPTKEY-MARKER"},"variations_country":"us"}' |
        Set-Content -LiteralPath (Join-Path $userData 'Local State')
    '{"profile":{"name":"Work"},"account_info":[{"email":"ACCOUNT-MARKER@example.com"}]}' |
        Set-Content -LiteralPath (Join-Path $profile 'Preferences')

    # Exactly one extension, the case that Windows PowerShell 5.1 used to drop.
    $extension = Join-Path $profile 'Extensions\aaaabbbbccccddddeeeeffffgggghhhh\1.0_0'
    $null = New-Item -ItemType Directory -Path $extension -Force
    '{"name":"Only Extension","version":"1.0","manifest_version":3}' | Set-Content -LiteralPath (Join-Path $extension 'manifest.json')

    $firefoxProfile = Join-Path $fixture 'Roaming\Mozilla\Firefox\Profiles\test.default'
    $null = New-Item -ItemType Directory -Path $firefoxProfile -Force
    'FFPASSWORD-MARKER' | Set-Content -LiteralPath (Join-Path $firefoxProfile 'logins.json')
    'FFKEY-MARKER'      | Set-Content -LiteralPath (Join-Path $firefoxProfile 'key4.db')
    'FFCOOKIE-MARKER'   | Set-Content -LiteralPath (Join-Path $firefoxProfile 'cookies.sqlite')
    'FFHISTORY-MARKER'  | Set-Content -LiteralPath (Join-Path $firefoxProfile 'places.sqlite')
    'user_pref("network.proxy.type", 1);' | Set-Content -LiteralPath (Join-Path $firefoxProfile 'prefs.js')
    '[Profile0]' | Set-Content -LiteralPath (Join-Path $fixture 'Roaming\Mozilla\Firefox\profiles.ini')

    function Invoke-FixtureCollection {
        param([switch]$IncludeBrowsingHistory)

        $savedLocal   = $env:LOCALAPPDATA
        $savedRoaming = $env:APPDATA
        try {
            $env:LOCALAPPDATA = Join-Path $fixture 'Local'
            $env:APPDATA      = Join-Path $fixture 'Roaming'
            $context = New-TestContext -IncludeBrowsingHistory:$IncludeBrowsingHistory
            Invoke-BrowserCollector -Context $context
            return $context
        }
        finally {
            $env:LOCALAPPDATA = $savedLocal
            $env:APPDATA      = $savedRoaming
        }
    }

    function Get-BundleText {
        param($Context)
        $text = New-Object System.Text.StringBuilder
        foreach ($file in (Get-ChildItem -LiteralPath $Context.StagingPath -Recurse -File -ErrorAction SilentlyContinue)) {
            $null = $text.AppendLine($file.FullName)
            try { $null = $text.AppendLine((Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop)) } catch { }
        }
        return $text.ToString()
    }

    $collected = Invoke-FixtureCollection
    $bundle    = Get-BundleText -Context $collected

    foreach ($marker in @('COOKIE-MARKER', 'PASSWORD-MARKER', 'AUTOFILL-MARKER', 'CRYPTKEY-MARKER',
                          'ACCOUNT-MARKER', 'FFPASSWORD-MARKER', 'FFKEY-MARKER', 'FFCOOKIE-MARKER')) {
        $capture = $marker
        Test-Case ('never collects {0}' -f $capture) { Assert-NotMatch $bundle $capture }
    }

    Test-Case 'does not collect history unless asked'        { Assert-NotMatch $bundle 'HISTORY-MARKER' }
    Test-Case 'does not collect Firefox history unless asked' { Assert-NotMatch $bundle 'FFHISTORY-MARKER' }

    Test-Case 'still collects the useful configuration' {
        Assert-Match $bundle 'variations_country'
        Assert-Match $bundle 'Only Extension'
        Assert-Match $bundle 'network\.proxy\.type'
    }

    Test-Case 'collects history when explicitly asked' {
        $withHistory = Invoke-FixtureCollection -IncludeBrowsingHistory
        $text = Get-BundleText -Context $withHistory
        Assert-Match $text 'HISTORY-MARKER'
        Assert-Match $text 'FFHISTORY-MARKER'
    }

    Test-Case 'the history opt-in does not also unlock credential files' {
        $withHistory = Invoke-FixtureCollection -IncludeBrowsingHistory
        $text = Get-BundleText -Context $withHistory
        Assert-NotMatch $text 'COOKIE-MARKER'
        Assert-NotMatch $text 'PASSWORD-MARKER'
        Assert-NotMatch $text 'FFPASSWORD-MARKER'
    }
}

# ---------------------------------------------------------------------------

. (Join-Path $PSScriptRoot 'WhatChanged.Tests.ps1')

Remove-Item -LiteralPath $script:TestRoot -Recurse -Force -ErrorAction SilentlyContinue

Write-Host ''
Write-Host ('{0} passed, {1} failed' -f $script:Passed, $script:Failed) -ForegroundColor $(if ($script:Failed) { 'Red' } else { 'Green' })
Write-Host ''

if ($script:Failed -gt 0) { exit 1 }
exit 0
