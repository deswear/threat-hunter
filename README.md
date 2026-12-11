# threat-hunter

Security scanners for this Windows PC and a connected Android phone. Scans are read-only unless you pass `-Remediate`.

| Script | Mode | What it checks |
| --- | --- | --- |
| `threat-hunter/ThreatHunt.ps1` | Read-only unless `-Remediate` | Autoruns, services, WMI, processes, network, recent files, Defender posture. Optional `-IncludeScripts` runs ScriptHunt and merges those findings. |
| `threat-hunter/ScriptHunt.ps1` | Read-only unless `-Remediate` | JavaScript, VBScript, HTA, Java (jar/class), Node, and browser-extension indicators. Heuristics and SHA-256 only. The scan never executes a sample and makes no network calls. |
| `threat-hunter/Remediate.ps1` | Opt-in, dry run unless you apply | Quarantine, persistence removal, and optional process stop for High or Critical findings. |
| `threat-hunter/Hardening.ps1` | Read-only | PC security settings check |
| `threat-hunter/Fix-Security.ps1` | Changes after confirmation | Interactive hardening with backups and undo notes |
| `threat-hunter/PhoneHunt.ps1` | Read-only | Android scan over adb |
| `threat-hunter/Restart-UmdfDevices.ps1` | Changes device state | Restarts devices stuck after a UMDF failure |
| `threat-hunter/PenTest.ps1` | Read-only | Local attack-surface and privilege-escalation self-audit (unquoted/writable services, PATH, autoruns, AlwaysInstallElevated, autologon/unattend/Wi-Fi key presence, LLMNR/NetBIOS/WPAD, SMB signing, shares, firewall, account policy) |
| `threat-hunter/Fix-PenTestFindings.ps1` | Dry run unless `-Apply` | Reversible fixes (with JSON backup and `-Restore`) for LLMNR, NetBIOS, SMB signing, and exposed `C:\Users` shares |
| `threat-hunter/PenTestViewer.html` | Offline browser viewer | Hash-CSP local `summary.json` viewer (`connect-src 'none'`, `FileReader` only) |

## Quick start

Run the PC hunt:

```powershell
powershell -ExecutionPolicy Bypass -File threat-hunter\ThreatHunt.ps1
```

Include the JavaScript and Java scan. Findings are written under `script-hunt` in the output directory and merged into the main report:

```powershell
powershell -ExecutionPolicy Bypass -File threat-hunter\ThreatHunt.ps1 -IncludeScripts
```

Or run the script scan on its own:

```powershell
powershell -ExecutionPolicy Bypass -File threat-hunter\ScriptHunt.ps1 -OutDir .\script-scan-results
```

ScriptHunt writes `findings.json`, `findings.txt`, `summary.json`, and `summary.html`. Each finding has a severity (`High`, `Medium`, `Low`, or `Info`). Usernames in paths are redacted. The scan is report-only unless you pass `-Remediate`.

## Detection rules (Sigma and YARA)

Opt in with `-IncludeRules`. The default hunt does not load rules and does not change the system. `RuleHunt.ps1` reads Sigma YAML and YARA rules from `-RulesPath`, or from `threat-hunter/rules` when that path is omitted. Sigma matches are category `Sigma`. YARA matches are category `Yara`. Both stay report-only if you later pass `-Remediate` (they are not quarantine actions).

```powershell
powershell -ExecutionPolicy Bypass -File threat-hunter\ThreatHunt.ps1 -IncludeRules
powershell -ExecutionPolicy Bypass -File threat-hunter\ThreatHunt.ps1 -IncludeRules -RulesPath .\threat-hunter\rules
powershell -ExecutionPolicy Bypass -File threat-hunter\RuleHunt.ps1 -RulesPath .\threat-hunter\rules -OutDir .\scan-results
```

Sigma support covers selections with `contains`, `startswith`, `endswith`, `re`, and equality, conditions with `and` / `or` / `not` / parentheses, and `all of` / `1 of`. Rules are applied to process and service command lines collected on the host. YARA rules run only through a `yara` or `yara64` binary, and only under user Downloads, Desktop, Startup, and a user Temp directory. If that binary is not on PATH, the YARA step is skipped and the report records an Info note. Sigma rules still run, and the hunt still finishes.

## Remediation

**WARNING: `-Remediate` can change this PC.** Leave it off and the hunt only writes a report. With `-Remediate` and no other switch, the run is a dry run: it lists the planned actions and writes `remediation-manifest.json`, and it does not change the system. Nothing is ever deleted.

Apply only when you mean to:

- `-Confirm:$false` applies eligible actions and asks before each one. A non-interactive session cannot answer, so use `-Force` for an unattended apply.
- `-Force` applies every eligible action with no prompts.
- Only `High` and `Critical` findings are eligible. `-MinSeverity Medium` (or `Low` or `Info`) widens that.
- Files are moved to `%ProgramData%\ThreatHunter\Quarantine\<timestamp>\`, renamed with a `.quarantined` suffix, and on Windows the folder is limited to Administrators and SYSTEM. The manifest stores the SHA-256, original path, and ACL.
- A Run key value is exported to a `.reg` file, then the value is removed.
- A scheduled task is exported to XML, then disabled. It is not unregistered.
- A startup shortcut is quarantined.
- A WMI consumer and its bindings are exported, then removed.
- A process is stopped only when you also pass `-KillProcess`, and only after that stop is written to `remediation.log`.
- Browser extensions are report-only. The manifest includes removal instructions. Browser profiles are not edited.
- `allowlist.json` lists SHA-256 hashes and absolute paths that are never touched. Paths may end with `\` to cover a directory, or use `*` and `?`.
- Anything under `C:\Windows`, `C:\Program Files`, or `C:\Program Files (x86)` is refused. A signed Microsoft binary, and any file with a valid Authenticode signature from a trusted publisher, is refused unless you pass `-IncludeSigned`.
- Quarantine, scheduled tasks, WMI, and HKLM Run keys need an elevated PowerShell. Without it those actions are skipped and HKCU Run keys can still be disabled. The hunt does not fail.

Undo a manifest that was actually applied:

```powershell
powershell -ExecutionPolicy Bypass -File threat-hunter\Remediate.ps1 -Restore .\scan-results\remediation-manifest.json
powershell -ExecutionPolicy Bypass -File threat-hunter\Remediate.ps1 -Restore .\scan-results\remediation-manifest.json -Force
```

The first command lists what would be restored. `-Force` puts quarantined files back, imports the `.reg` backup, re-enables the task, and recreates an exported WMI consumer. Stopping a process cannot be undone.

Dry run from a hunt (no changes):

```powershell
powershell -ExecutionPolicy Bypass -File threat-hunter\ThreatHunt.ps1 -Remediate
powershell -ExecutionPolicy Bypass -File threat-hunter\ScriptHunt.ps1 -Remediate -OutDir .\script-scan-results
```

Ask before each High or Critical action:

```powershell
powershell -ExecutionPolicy Bypass -File threat-hunter\ThreatHunt.ps1 -Remediate -Confirm:$false
```

Apply without prompts, including Medium findings, and allow an explicit process stop:

```powershell
powershell -ExecutionPolicy Bypass -File threat-hunter\Remediate.ps1 -FindingsPath .\scan-results\findings.json -Remediate -Force -MinSeverity Medium -KillProcess -AllowListPath .\threat-hunter\allowlist.json
```

Keep the manifest on the machine. It contains local paths so the restore can put files back. Do not publish it.

ScriptHunt covers:

- Standalone `.js`, `.jse`, `.vbs`, `.wsf`, and `.hta` files in Downloads, Desktop, AppData, Temp, Startup, and Public
- Run keys, scheduled tasks, startup shortcuts, and WMI subscriptions that launch `wscript`, `cscript`, `mshta`, `node`, `java`, or `javaw` with a script
- `.jar` and `.class` files in AppData, Temp, Downloads, and Startup, plus `java`/`javaw` autoruns or running processes that use a jar from a user-writable path
- `node.exe` launched from AppData, and recently modified npm global packages that declare install scripts (listed only, not run)
- Chrome, Edge, Brave, and Firefox extension ids with risky permissions (`<all_urls>`, `webRequest`, `cookies`, `clipboardRead`, `nativeMessaging`) and extensions that are unpacked or not from the store (manifests only)
- Read-only content checks, capped at 5 MB: obfuscation, `WScript.Shell` / ActiveX / PowerShell spawning, download-and-exec, Discord or Telegram webhook strings, crypto-wallet clipboard strings, and jar entry names (known RAT class or config names, high-entropy config blobs), plus SHA-256

Known limits: no memory/rootkit analysis, no root access on the phone, no Wi-Fi/cellular
intrusion detection beyond what the phone exposes without root. ScriptHunt is a
heuristic file and persistence check, not an antivirus engine.

## Retrospective event logs

Opt in with `-IncludeEvents`. The default hunt does not query this extra window and does not change the system. `EventHunt.ps1` reads Security, System, `Microsoft-Windows-Sysmon/Operational`, `Microsoft-Windows-PowerShell/Operational`, and `Windows PowerShell` for the last `-EventLookbackHours` (default 24, allowed range 1-2160).

It flags encoded PowerShell, common download LOLBins, Sysmon remote threads, process access to `lsass.exe`, new local users, services created from user-writable paths, and a burst of failed logons (4625). Findings use category `EventHunt`, so a later `-Remediate` leaves them as manual review.

If Sysmon is not installed, that log is skipped and the report records an Info note. The other logs are still queried. A log that this session cannot read is also a skip note, not a failed hunt.

```powershell
powershell -ExecutionPolicy Bypass -File threat-hunter\ThreatHunt.ps1 -IncludeEvents -EventLookbackHours 48
powershell -ExecutionPolicy Bypass -File threat-hunter\EventHunt.ps1 -OutDir .\scan-results -EventLookbackHours 12
```

The adb binary is not stored here (downloaded from Google platform-tools, signature checked).

## VirusTotal hash lookup

Opt in with `-IncludeVirusTotal`. The default hunt does not contact VirusTotal. The API key is read only from the `VT_API_KEY` environment variable. If that variable is unset, the step is skipped and the report gets a short Info note. The key is never printed, logged, or written into a report. Do not put the key on the command line.

Only SHA-256 hashes are sent, with HTTP GET, to the VirusTotal v3 file endpoint. File bytes are not uploaded. Lookups are spaced at least 15 seconds apart. The default cap is 4 lookups, and `-VirusTotalMaxLookups` cannot rise above 20. Findings use category `VirusTotal`, so `-Remediate` leaves them as manual review.

```powershell
powershell -ExecutionPolicy Bypass -File threat-hunter\ThreatHunt.ps1 -IncludeVirusTotal
powershell -ExecutionPolicy Bypass -File threat-hunter\VirusTotalHunt.ps1 -OutDir .\scan-results -Hashes <sha256>
```

## Local attack-surface self-audit (`PenTest.ps1`)

Run a read-only local privilege-escalation and network-poisoning posture check on this PC (no exploits, no system changes, no external target scanning):

```powershell
powershell -ExecutionPolicy Bypass -File threat-hunter\PenTest.ps1
powershell -ExecutionPolicy Bypass -File threat-hunter\Fix-PenTestFindings.ps1
```

Open `threat-hunter/PenTestViewer.html` locally in any browser and pick `pentest-results/summary.json` to inspect findings offline under a strict `connect-src 'none'` + SHA-256 `script-src` Content-Security-Policy.
