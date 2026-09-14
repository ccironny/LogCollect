<#
    Redaction.ps1 - optional scrubbing pass over the collected text files.

    Redaction is best effort. It is meant to keep obvious identifiers out of a
    bundle that is about to be e-mailed to a vendor; it is not a guarantee that
    the archive is free of sensitive data. Binary artefacts (.evtx, .dmp,
    SQLite databases) are never rewritten, because editing them would corrupt
    them - they are listed in the summary so a reviewer knows what is left.
#>

$script:RedactableExtensions = @(
    '.txt', '.log', '.json', '.csv', '.xml', '.ini', '.js', '.html', '.htm', '.reg', '.md', '.config'
)

function New-RedactionRuleSet {
    <#
        .SYNOPSIS
        Builds the ordered list of replacement rules used by Invoke-Redaction.

        .DESCRIPTION
        Machine specific values (user name, host name, domain) are passed in so
        the rules can be built for the machine being collected from rather than
        relying on generic patterns alone.
    #>
    [CmdletBinding()]
    param(
        [string]$UserName   = $env:USERNAME,
        [string]$ComputerName = $env:COMPUTERNAME,
        [string]$UserDomain = $env:USERDOMAIN,
        [switch]$IncludeIPAddresses
    )

    $rules = New-Object System.Collections.ArrayList

    foreach ($pair in @(
        @{ Name = 'user-profile-path'; Pattern = '(?i)([A-Z]:\\Users\\)[^\\\r\n"'':;,<>|*?]+'; Replacement = '${1}<USER>' }
        @{ Name = 'unc-home-path';     Pattern = '(?i)(\\\\[^\\\r\n]+\\Users\\)[^\\\r\n"'':;,<>|*?]+'; Replacement = '${1}<USER>' }
        @{ Name = 'email';             Pattern = '(?i)[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}'; Replacement = '<EMAIL>' }
        @{ Name = 'mac-address';       Pattern = '(?i)\b(?:[0-9A-F]{2}[:-]){5}[0-9A-F]{2}\b'; Replacement = '<MAC>' }
        @{ Name = 'bearer-token';      Pattern = '(?i)(bearer\s+)[A-Z0-9._~+/=-]{16,}'; Replacement = '${1}<TOKEN>' }
        @{ Name = 'password-assign';   Pattern = '(?i)\b([A-Z0-9_.-]*(?:pass(?:word|wd)?|pwd|secret|api[_-]?key|token))(\s*[:=]\s*)(?:"[^"\r\n]*"|''[^''\r\n]*''|[^\s,;&\r\n]+)'; Replacement = '${1}${2}<REDACTED>' }
        @{ Name = 'aws-access-key';    Pattern = '\b(?:AKIA|ASIA)[0-9A-Z]{16}\b'; Replacement = '<AWS_KEY>' }
        @{ Name = 'product-key';       Pattern = '\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b'; Replacement = '<PRODUCT_KEY>' }
    )) {
        $null = $rules.Add([pscustomobject]@{
            Name        = $pair.Name
            Pattern     = $pair.Pattern
            Replacement = $pair.Replacement
        })
    }

    if ($IncludeIPAddresses) {
        # Loopback and unspecified addresses carry no information about the
        # environment and are far more useful left intact.
        $null = $rules.Add([pscustomobject]@{
            Name        = 'ipv4'
            Pattern     = '\b(?!127\.0\.0\.1\b)(?!0\.0\.0\.0\b)(?:\d{1,3}\.){3}\d{1,3}\b'
            Replacement = '<IPV4>'
        })
    }

    foreach ($literal in @(
        @{ Name = 'user-name';     Value = $UserName;     Token = '<USER>' }
        @{ Name = 'computer-name'; Value = $ComputerName; Token = '<HOSTNAME>' }
        @{ Name = 'user-domain';   Value = $UserDomain;   Token = '<DOMAIN>' }
    )) {
        # Very short names would match far too much unrelated text.
        if ($literal.Value -and $literal.Value.Length -ge 4) {
            $null = $rules.Add([pscustomobject]@{
                Name        = $literal.Name
                Pattern     = '(?i)\b' + [regex]::Escape($literal.Value) + '\b'
                Replacement = $literal.Token
            })
        }
    }

    return $rules
}

function Invoke-Redaction {
    <#
        .SYNOPSIS
        Applies a rule set to a string and returns the scrubbed text.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [AllowEmptyString()]
        [string]$Text,

        [Parameter(Mandatory)]$RuleSet
    )

    process {
        $result = $Text
        foreach ($rule in $RuleSet) {
            $result = [regex]::Replace($result, $rule.Pattern, $rule.Replacement)
        }
        return $result
    }
}

function Invoke-RedactionPass {
    <#
        .SYNOPSIS
        Rewrites every redactable text file under the staging tree in place.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [int]$MaxFileSizeMB = 32
    )

    $Context.CurrentCollector = 'redaction'
    $ruleSet = New-RedactionRuleSet -IncludeIPAddresses:$false
    $limit   = [int64]$MaxFileSizeMB * 1MB
    $changed = 0
    $skipped = 0

    $files = Get-ChildItem -LiteralPath $Context.StagingPath -Recurse -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $script:RedactableExtensions -contains $_.Extension.ToLowerInvariant() }

    foreach ($file in $files) {
        if ($file.Length -gt $limit) {
            $skipped++
            Add-CollectIssue -Context $Context -Kind Skipped -Item $file.Name -Reason 'too large to redact, left as collected'
            continue
        }

        try {
            $original = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop
            if ([string]::IsNullOrEmpty($original)) { continue }

            $scrubbed = Invoke-Redaction -Text $original -RuleSet $ruleSet
            if ($scrubbed -ne $original) {
                Set-Content -LiteralPath $file.FullName -Value $scrubbed -Encoding UTF8 -ErrorAction Stop
                $changed++
            }
        }
        catch {
            $skipped++
            Add-CollectIssue -Context $Context -Item $file.Name -Reason ('redaction failed: {0}' -f $_.Exception.Message)
        }
    }

    Write-CollectLog -Level OK -Message ('Redaction rewrote {0} file(s), skipped {1}.' -f $changed, $skipped)

    [pscustomobject]@{ Changed = $changed; Skipped = $skipped; Rules = $ruleSet.Count }
}
