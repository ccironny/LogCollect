# Data handling

What ends up in a LogCollect bundle, what never does, and why. If you are
reviewing this tool before letting it run on a fleet, this is the page to read.

## Principles

1. **Nothing leaves the machine.** LogCollect writes a zip file to a local or
   network path. There is no telemetry, no upload, no phone-home. The only
   outbound traffic it can generate is the `-IncludeConnectivityTests` probes,
   which are off by default.
2. **Credential material is excluded by construction, not by filter.**
   Password stores, cookie jars and the keys that decrypt them are never read,
   so no flag combination can include them.
3. **Anything sensitive that is collected requires an explicit flag**, logs a
   warning when it happens, and is recorded in the bundle's own summary.
4. **The bundle describes itself.** `manifest.json` lists every file with its
   source path and size; `SUMMARY.txt` lists what was skipped and why.

## Always collected (per selected collector)

Machine configuration and operational state: OS build, hardware, drivers and
their install history,
installed software, services, scheduled tasks, network configuration, event
logs, error reports. This is ordinary diagnostic data, but it is still a
detailed description of one machine and the person using it — user names, file
paths, URLs in event messages, installed software and browser extensions are
all identifying.

## Never collected

| Category | Files | Why |
|---|---|---|
| Browser cookies | `Cookies`, `Network\Cookies`, `cookies.sqlite` | Session tokens allow impersonating the signed-in user |
| Saved passwords | `Login Data`, `Login Data For Account`, `logins.json`, `key3.db`, `key4.db`, `signons.sqlite` | Credential stores |
| Autofill and payments | `Web Data`, `formhistory.sqlite` | Card numbers, addresses, form history |
| Browser crypto key | `Local State` → `os_crypt.encrypted_key` | The DPAPI-wrapped AES key that decrypts cookies and passwords |
| Device identifiers | `Secure Preferences` | Stable device ids |
| Web storage | Local Storage, Session Storage, IndexedDB | Sites commonly park auth tokens here |
| Session restore | `sessionstore*.jsonlz4` | Open tabs plus their session cookies |
| Full memory dump | `%SystemRoot%\MEMORY.DMP` | Whole-system memory; listed with its size, never copied |
| Wireless keys | — | `netsh wlan` is called without `key=clear` |
| BitLocker recovery keys | — | Only protection status is read |

## Collected only with an explicit flag

| Flag | Adds | Risk |
|---|---|---|
| `-IncludeBrowsingHistory` | `History`, `Top Sites`, `Shortcuts` (Chromium), `places.sqlite` (Firefox) | Full browsing history for the profile |
| `-IncludeCrashDumps` | Up to 5 recent `.dmp` files per location | A dump is a memory snapshot and can contain anything that was in memory, including credentials |
| `-IncludeConnectivityTests` | `Test-NetConnection` probes to three public endpoints | Generates outbound traffic from the machine being diagnosed |

Without these flags, dumps are *listed* (name, size, timestamp) but not copied,
and history databases are not touched.

## Allow-listed rather than copied

Two browser configuration files are reproduced as subsets rather than copied
whole, because they mix useful diagnostics with account data:

- **Chromium `Preferences`** → `preferences-subset.json`. Keys collected
  include profile name and version, exit type, startup and homepage settings,
  download directory, default search provider, Safe Browsing state, hardware
  acceleration and proxy/policy blocks. `account_info`, `autofill` and
  everything else are not read.
- **Chromium `Local State`** → `local-state-subset.json`. Keys collected
  include enabled experiments, crash and launch counts, variations country and
  fetch state. From `profile.info_cache` only the directory layout is taken —
  `user_name` and `gaia_id` are dropped. `os_crypt` is excluded entirely.

Because these are allow lists, a browser adding a new field cannot widen what
the bundle contains without a change to LogCollect.

## Filtered

**Firefox `prefs.js` and `user.js`** are copied with lines removed where the
preference key matches any of: `*password*`, `*token*`, `*secret*`,
`services.sync.*`, `identity.*`, `*.userid`, `*.username`, `*.account*`,
`extensions.webextensions.uuids`, `browser.urlbar.*history*`,
`datareporting.policy.*`, `*.clientid`, `*.deviceid`.

Each removed line is replaced with `// removed by LogCollect: <key>` so the
filtering is visible rather than silent.

## Redaction (`-Redact`)

An optional pass over collected text files (`.txt`, `.log`, `.json`, `.csv`,
`.xml`, `.ini`, `.js`, `.html`, `.reg`, `.md`, `.config`) that replaces:

| Rule | Example |
|---|---|
| User profile path segment | `C:\Users\jsmith\...` → `C:\Users\<USER>\...` |
| E-mail address | → `<EMAIL>` |
| MAC address | → `<MAC>` |
| Bearer token | → `Bearer <TOKEN>` |
| Password-style assignment | `proxyPassword:"x"` → `proxyPassword:<REDACTED>` |
| AWS access key | → `<AWS_KEY>` |
| Product key | → `<PRODUCT_KEY>` |
| User, host and domain name | → `<USER>`, `<HOSTNAME>`, `<DOMAIN>` |

Names shorter than four characters are not used as rules, since they would
match unrelated text everywhere.

**Limits.** Redaction is best effort. It does not rewrite binary artefacts
(`.evtx`, `.dmp`, SQLite databases), so identifiers remain in those; files over
32 MB are skipped and recorded. It cannot recognise a secret that does not look
like one. Use it to reduce obvious identifiers in a bundle headed to a vendor,
not as a sanitisation guarantee.

## Find-WhatChanged

`Find-WhatChanged.ps1` writes one HTML page, plus a JSON timeline if
`-SaveTimeline` is given. Both name programs, drivers, updates, services, crash
records and file paths on the machine. It reads event logs, update history, the
driver install log and the installed programs list. It never opens documents,
browser data or crash dumps, and sends nothing anywhere.

`-Redact` applies the rules above to every value before the analysis runs, so
the page and the saved timeline are both scrubbed. The same limits apply.

## Size limits

`-MaxFileSizeMB` (100 by default) skips oversized individual files and
`-MaxTotalSizeMB` (2048) stops collection once the bundle reaches that size.
Both record what was skipped. Log directories are capped by file count and the
most recent files are kept.

## Verifying the guarantees

`tests/Invoke-Tests.ps1` builds a browser profile fixture containing uniquely
marked fake cookies, passwords, autofill data, encryption key, account e-mail
and history, runs the real browser collector against it, and asserts that no
marker appears anywhere in the resulting bundle — including a case that runs
with `-IncludeBrowsingHistory` to confirm the history opt-in does not unlock
anything else.
