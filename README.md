# LogCollect

Collect Windows diagnostic logs into a single zip file, choosing what to gather
with flags.

One PowerShell script, no dependencies, nothing uploaded anywhere. Point it at a
machine that is misbehaving, pick the collectors you care about, and hand the
resulting archive to whoever is going to read it.

```powershell
# the default set: system, event logs, network, software, processes, crashes
.\Collect-Logs.ps1

# just the browser, plus three days of event logs
.\Collect-Logs.ps1 -Browser -EventLogs -Days 3

# everything, two weeks back, scrubbed of identifiers, written to a share
.\Collect-Logs.ps1 -All -Days 14 -Redact -OutputPath \\fileserver\support
```

The result is `COMPUTERNAME-20260914-143022.zip` containing the collected data,
a `SUMMARY.txt`, a machine-readable `manifest.json` and the run's own
`collection.log`.

## Collectors

Each collector has its own switch. With no switches, the default set runs.

| Switch | Default | Needs admin | What it collects |
|---|---|---|---|
| `-System` | yes | | OS build, hardware, drivers, firmware, TPM and Secure Boot, reliability history |
| `-EventLogs` | yes | partly | 24 event channels as `.evtx` **and** `.csv`, cross-channel error summaries, unexpected shutdowns |
| `-Network` | yes | partly | Adapters, routing, DNS cache, listening ports, firewall, proxy, wireless profiles, hosts file |
| `-Software` | yes | | Installed programs, store packages, hotfixes, startup entries, scheduled tasks, .NET and PowerShell |
| `-Processes` | yes | | Running processes with command lines, services, logged-on users |
| `-Crash` | yes | | Windows Error Reporting metadata, dump inventory, bugcheck and application crash events |
| `-Browser` | | | Chromium and Firefox diagnostics — see below |
| `-Security` | | yes | Defender status and detections, audit policy, local accounts, BitLocker status, certificate expiry |
| `-WindowsUpdate` | | yes | Update history, CBS/DISM/Panther servicing logs, pending reboot state |
| `-Storage` | | | Disks, volumes, free space, drive reliability counters, disk error events |
| `-Performance` | | | Live counter sample, top processes by CPU and memory, boot performance events |

`-All` runs every collector. `.\Collect-Logs.ps1 -ListCollectors` prints this
table from the script itself.

Collectors never abort the run. If a cmdlet is missing on an older build, or a
source needs elevation you do not have, the item is recorded as skipped or
failed in `SUMMARY.txt` and `manifest.json` and the run continues.

## Browser logs

`-Browser` covers Chrome (stable, beta, dev, canary), Edge, Brave, Vivaldi,
Opera, Opera GX and Firefox, across every profile it finds:

- **Versions and installs** — what is installed, from the registry, and which
  browser handles `https`
- **Extension inventory** — id, name, version, description and the permissions
  each extension requested, per profile. Localised names are resolved through
  the extension's own message catalogue, so you get `Corporate VPN Helper`
  rather than `__MSG_extName__`
- **Managed policy** — the Chrome, Edge, Firefox and Brave policy keys from
  both hives. Usually the answer when a browser behaves differently on one
  machine
- **Configuration** — an allow-listed subset of `Preferences` and `Local State`
  (Chromium) and a filtered `prefs.js` and `user.js` (Firefox)
- **Debug logs** — `chrome_debug.log` and friends
- **Crash data** — Crashpad and Firefox crash report metadata, plus the
  Application-log crash and hang events that name a browser executable
- **Live state** — running browser processes with memory and CPU

### What the browser collector will not take

These are excluded unconditionally, whatever flags you pass:

| Excluded | Why |
|---|---|
| `Cookies`, `Network\Cookies`, `cookies.sqlite` | session tokens — equivalent to being logged in as the user |
| `Login Data`, `logins.json`, `key4.db`, `signons.sqlite` | saved passwords |
| `Web Data` | autofill and payment card data |
| `Local State` → `os_crypt.encrypted_key` | the DPAPI-wrapped key that decrypts all of the above |
| `Secure Preferences` | device identifiers |
| Local Storage, Session Storage, IndexedDB | site authentication tokens |
| `sessionstore*.jsonlz4` | open tabs and their session cookies |

Configuration files are reproduced as allow-listed subsets rather than copied
whole, so a browser adding a new field cannot quietly widen what the bundle
contains. Firefox preferences are filtered against a deny list covering sync,
identity, credential and device-id keys, and every removed line is replaced
with a visible marker.

Browsing history is **off by default**. `-IncludeBrowsingHistory` adds
`History` and `places.sqlite`, logs a warning for each profile as it does so,
and notes it in `SUMMARY.txt`. It unlocks history and nothing else — there is a
test that asserts exactly this.

## Options

| Option | Default | Effect |
|---|---|---|
| `-Days N` | 7 | How far back time-filtered sources reach |
| `-OutputPath` | Desktop, else `%TEMP%` | Where the archive is written |
| `-Name` | `COMPUTER-timestamp` | Archive base name |
| `-Redact` | off | Scrub identifiers from collected text files |
| `-IncludeBrowsingHistory` | off | Include browser history databases |
| `-IncludeCrashDumps` | off | Copy dump files instead of only listing them |
| `-IncludeConnectivityTests` | off | Allow outbound probes during the network collector |
| `-EventChannel` | built-in list | Export these event channels instead |
| `-BrowserProfile` | all | Only profiles matching these wildcards |
| `-MaxFileSizeMB` | 100 | Skip any single file larger than this |
| `-MaxTotalSizeMB` | 2048 | Stop collecting once the bundle reaches this size |
| `-PerfSampleSeconds` | 10 | Length of the performance counter sample |
| `-NoArchive` | off | Leave the folder instead of zipping |
| `-KeepStaging` | off | Keep the staging folder after archiving |
| `-DryRun` | off | Report what would be collected, write nothing |
| `-ListCollectors` | | Print the collector table and exit |

`Get-Help .\Collect-Logs.ps1 -Full` has the same detail with examples.

### Redaction

`-Redact` runs a best-effort pass over collected **text** files, replacing user
profile path segments, the user and host name, e-mail addresses, MAC
addresses, bearer tokens, `password=`-style assignments, AWS access keys and
product keys. Loopback addresses are left readable because they carry no
information; other IPv4 addresses are left alone by default since they are
usually the point of the investigation.

It is a convenience for bundles headed to a third party, not a guarantee.
Binary artefacts — `.evtx`, `.dmp`, SQLite databases — are never rewritten,
because editing them would corrupt them. `SUMMARY.txt` says so in the bundle.

## Running it

Requires Windows PowerShell 5.1 (in the box on Windows 10 and later) or
PowerShell 7+. Run elevated for a complete bundle; unelevated runs succeed but
skip the Security event log, firewall logs, Defender support logs and the
converted Windows Update log, and say so.

```powershell
# from the repository
.\src\Collect-Logs.ps1 -All -Redact

# or build the single-file version and copy just that
.\tools\Build-Standalone.ps1
.\dist\Collect-Logs.ps1 -All -Redact
```

If the script is blocked by execution policy:

```powershell
powershell -ExecutionPolicy Bypass -File .\Collect-Logs.ps1 -All
```

## What changed?

`Find-WhatChanged.ps1` is a **prototype** for the question every support call
starts with. Run it after something has broken. Nothing has to be installed
beforehand: it reads the history Windows already keeps, puts it in order, and
names up to three changes that best explain the problem.

```powershell
# find the most serious recent fault and what came before it
.\src\Find-WhatChanged.ps1 -Open

# you know when it started, and want a copy to send to someone
.\src\Find-WhatChanged.ps1 -When 2026-12-20 -Redact

# one program keeps crashing
.\src\Find-WhatChanged.ps1 -App photoshop
```

The result is one HTML page with the suspects, the evidence for each, what to
try first, and everything else in date order. It is read only, uploads nothing
and works without elevation.

**How it decides.** Fixed rules, no AI. Each change is scored on whether the
crash itself points at it, how soon before the problem it took effect, and
whether that kind of change can cause that kind of problem. An update that sat
waiting for a restart is timed from the restart. Timing alone never earns high
confidence.

**What it cannot see.** Windows keeps no dated record of changed settings, or of
programs that update themselves without an installer. Event logs also roll over,
so the page says how far back each one reaches. It does not open crash dumps, so
a blue screen with a general-purpose code is matched on timing only.

**How far to trust it.** The ranking is tested on ten invented breakages, and CI
breaks one real Windows machine and checks the answer. It has not been measured
on real faults. Treat its suggestions as leads.

`-SaveTimeline file.json` keeps the raw timeline and `-FromTimeline file.json`
analyses it again, which is how to build up real cases to test the rules on.

## Repository layout

```
src/
  Collect-Logs.ps1        entry point: parameters, collector registry, run loop
  Find-WhatChanged.ps1    entry point for "what changed?"
  Lib/
    Common.ps1            context, logging, resilient copy, size budget, manifest
    Redaction.ps1         rule set and the scrubbing pass
    Archive.ps1           manifest.json, SUMMARY.txt, zip creation
  Collectors/             one file per collector
  Changes/
    Records.ps1           turns Windows records into changes and symptoms
    Sources.ps1           reads the logs, saves and loads timelines
    Ranking.ps1           picks the problem and scores the suspects
    Report.ps1            the HTML page and console summary
tools/
  Build-Standalone.ps1    inlines each command into a single file in dist/
tests/
  Invoke-Tests.ps1        the test suite
  WhatChanged.Tests.ps1   its Find-WhatChanged half
  Invoke-StagedBreakage.ps1  breaks a CI machine on purpose, then diagnoses it
docs/
  DATA-HANDLING.md        exactly what does and does not end up in a bundle
```

Adding a collector means dropping a `Invoke-<Name>Collector` function into
`src/Collectors/` and adding one row to the registry in `Collect-Logs.ps1`.

## Tests

```powershell
pwsh -File tests/Invoke-Tests.ps1
```

111 checks, no test framework to install — LogCollect gets run on locked-down
machines, and the tests should run in the same places the tool does. They cover
redaction rules, JSON subsetting, the extension inventory, Firefox preference
filtering, the size budget, archive creation, and an end-to-end browser
collection against a fixture that asserts no credential marker reaches the
bundle.

CI runs them on Linux and on Windows under both PowerShell 7 and Windows
PowerShell 5.1, plus PSScriptAnalyzer, and verifies the standalone bundles
build and parse.

## Handling the output

A bundle describes one machine in detail. Even redacted, event logs and crash
reports contain file names, URLs and account names. Treat it as confidential,
and prefer `-Days` narrow enough to answer the question you actually have.
