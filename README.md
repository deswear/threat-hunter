# threat-hunter

Read-only security scanners for this Windows PC and a connected Android phone.

| Script | Mode | What it checks |
| --- | --- | --- |
| `threat-hunter/ThreatHunt.ps1` | Read-only | Autoruns, services, WMI, processes, network, recent files, Defender posture. Optional `-IncludeScripts` runs ScriptHunt and merges those findings. |
| `threat-hunter/ScriptHunt.ps1` | Read-only | JavaScript, VBScript, HTA, Java (jar/class), Node, and browser-extension indicators. Heuristics and SHA-256 only. Never executes, deletes, quarantines, or uploads a hash. |
| `threat-hunter/Hardening.ps1` | Read-only | PC security settings check |
| `threat-hunter/Fix-Security.ps1` | Changes after confirmation | Interactive hardening with backups and undo notes |
| `threat-hunter/PhoneHunt.ps1` | Read-only | Android scan over adb |
| `threat-hunter/Restart-UmdfDevices.ps1` | Changes device state | Restarts devices stuck after a UMDF failure |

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

ScriptHunt writes `findings.json`, `findings.txt`, `summary.json`, and `summary.html`. Each finding has a severity (`High`, `Medium`, `Low`, or `Info`). Usernames in paths are redacted. The scan is report-only.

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

The adb binary is not stored here (downloaded from Google platform-tools, signature checked).
