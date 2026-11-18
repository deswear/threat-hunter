# threat-hunter

Read-only security scanners for this Windows PC and a connected Android phone.

- `threat-hunter/ThreatHunt.ps1`  PC scan (autoruns, services, WMI, processes, network, recent files, Defender posture)
- `threat-hunter/Hardening.ps1`   PC security settings check (read-only)
- `threat-hunter/Fix-Security.ps1` Interactive hardening with backups and undo notes (asks before every change)
- `threat-hunter/PhoneHunt.ps1`   Android scan over adb (device integrity, packages, sideloading, permissions, VPN, accounts, performance)
- `threat-hunter/Restart-UmdfDevices.ps1` Restarts devices stuck after a UMDF failure

Known limits: no memory/rootkit analysis, no root access on the phone, no Wi-Fi/cellular
intrusion detection beyond what the phone exposes without root.

The adb binary is not stored here (downloaded from Google platform-tools, signature checked).
