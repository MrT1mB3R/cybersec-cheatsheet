# Windows Blue Team Commands

Commands a SOC analyst, incident responder, or system administrator uses to **detect, investigate,
and harden** Windows systems. Most of these are read-only and safe to run.

> Run investigation commands in an elevated (Administrator) PowerShell window so you can read
> the Security log. Record the time you ran each command; you will need it for the report.

---

## 1. Event logs: the core of detection

Windows writes security events to the **Security**, **System**, and **Application** logs.
Key event IDs to remember:

| Event ID | Meaning |
|----------|---------|
| 4624 | Successful logon (check logon type, see below) |
| 4625 | Failed logon (password guessing, spraying) |
| 4648 | Logon using explicit credentials (`runas`, lateral movement) |
| 4672 | Special privileges assigned at logon (admin logon) |
| 4688 | New process created (enable command-line logging for full value) |
| 4720 | User account created |
| 4722 / 4725 | Account enabled / disabled |
| 4726 | User account deleted |
| 4732 / 4756 | Member added to a local / universal security group |
| 4768 / 4769 | Kerberos TGT request / service ticket request (domain) |
| 4698 | Scheduled task created |
| 4702 | Scheduled task updated |
| 7045 | New service installed (System log) |
| 1102 | Security audit log was cleared (very suspicious) |
| 4104 | PowerShell script block logged |

**Logon types** (in event 4624, field `LogonType`): `2` interactive, `3` network (SMB, shares), `4` batch,
`5` service, `7` unlock, `10` RemoteInteractive (RDP), `11` cached interactive.

### Failed logons in the last 24 hours
- **What it does:** Pulls failed-logon events (4625).
- **Use case:** Detect password guessing or spraying.
- **Example:**
  ```powershell
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddHours(-24)} | Select-Object TimeCreated, Message -First 20
  ```
- **Explain:** `FilterHashtable` filters on the server side (fast). `StartTime` limits to 24 hours. Many failures for
  one account = guessing; one password across many accounts = spraying.

### Successful RDP logons (type 10)
- **Example:**
  ```powershell
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} | Where-Object { $_.Message -match 'Logon Type:\s+10' } | Select-Object -First 20 TimeCreated
  ```
- **Explain:** Filters 4624 events for `Logon Type: 10` (RDP). Check the source IP and account for anything unexpected.

### New accounts and group changes
- **Example:**
  ```powershell
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720,4732,4756} | Select-Object TimeCreated, Id, Message -First 30
  ```
- **Explain:** `Id=4720,4732,4756` = multiple event IDs in one filter. New user or new admin membership is high priority.

### New services (common attacker persistence)
- **Example:**
  ```powershell
  Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045} | Select-Object TimeCreated, Message -First 20
  ```
- **Explain:** A service with a random name or a path in `%TEMP%` or `C:\Users\Public` is a strong indicator.

### Scheduled tasks created
- **Example:**
  ```powershell
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4698} | Select-Object TimeCreated, Message -First 20
  ```
- **Explain:** Attackers often create tasks for persistence. Compare the task's command against normal software.

### Process creation with command lines
- **Example:**
  ```powershell
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688} | Select-Object -First 30 TimeCreated, Message
  ```
- **Explain:** Only shows command lines if "Include command line in process creation events" is enabled
  (GPO: Computer Config > Admin Templates > System > Audit Process Creation).

### Check whether the audit log was cleared
- **Example:**
  ```powershell
  Get-WinEvent -FilterHashtable @{LogName='System'; Id=1102} -MaxEvents 5
  ```
- **Explain:** Event 1102 is written when the Security log is cleared. Treat as an incident.

### Quick event search with `wevtutil`
- **Example:**
  ```powershell
  wevtutil qe Security /c:20 /rd:true /f:text
  ```
- **Explain:** `qe` query events, `/c:20` count 20, `/rd:true` newest first, `/f:text` readable output.

### PowerShell script block logging
- **Example:**
  ```powershell
  Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104} -MaxEvents 20
  ```
- **Explain:** Shows the actual script content PowerShell ran, including decoded encoded commands.

---

## 2. Running processes and connections

### Processes with their command lines
- **Example:**
  ```powershell
  Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, CommandLine | Format-Table -AutoSize
  ```
- **Explain:** Look for odd parents: `winword.exe` starting `powershell.exe`, or `svchost.exe` not started by `services.exe`.

### Who owns a suspicious process
- **Example:**
  ```powershell
  Get-Process -Id 4321 | Select-Object Name, Path, Company, StartTime
  ```
- **Explain:** Check the `Path`. Real Windows binaries live in `C:\Windows\System32`. Random paths in `AppData` or `Temp` are suspicious.

### Established outbound connections with process names
- **Example:**
  ```powershell
  Get-NetTCPConnection -State Established | Select-Object LocalPort, RemoteAddress, RemotePort, OwningProcess
  ```
- **Explain:** Then map `OwningProcess` to a name: `Get-Process -Id <PID>`.

### Listening ports (look for unexpected services)
- **Example:**
  ```powershell
  Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess
  ```
- **Explain:** `0.0.0.0` or `::` means listening on all interfaces. Compare against your baseline.

### `netstat -ano` (cmd)
- **Example:**
  ```powershell
  netstat -ano | findstr ESTABLISHED
  ```
- **Explain:** Same info from the classic tool. PID in the last column.

---

## 3. Persistence hunting (where attackers hide)

### Run keys (autostart at logon)
- **Example:**
  ```powershell
  reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run
  reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run
  ```
- **Explain:** Lists programs that start when a user logs in. Verify each path exists and is signed.

### Scheduled tasks (all, with actions)
- **Example:**
  ```powershell
  Get-ScheduledTask | Where-Object {$_.State -ne 'Disabled'} | Select-Object TaskName, TaskPath, @{n='Action';e={$_.Actions.Execute}}
  ```
- **Explain:** Lists enabled tasks and the program each runs. Investigate unknown names or actions in user folders.

### Services (installed, running, with paths)
- **Example:**
  ```powershell
  Get-CimInstance Win32_Service | Select-Object Name, State, StartMode, PathName
  ```
- **Explain:** Services with paths outside `System32` or `Program Files` need checking.

### WMI event subscriptions (stealthy persistence)
- **Example:**
  ```powershell
  Get-WmiObject -Namespace root\subscription -Class __EventFilter; Get-WmiObject -Namespace root\subscription -Class CommandLineEventConsumer
  ```
- **Explain:** Attackers hide payloads in WMI subscriptions. Legitimate use is rare on workstations; investigate any result.

### Autoruns (Sysinternals, best single view)
- **Example:**
  ```powershell
  autorunsc64.exe -accepteula -a * -c -h -s > autoruns.csv
  ```
- **Explain:** `-a *` all locations, `-c` CSV output, `-h` file hashes, `-s` verify digital signatures. Open in Excel
  and filter for "Not verified" or unusual paths.

### Startup folders
- **Example:**
  ```powershell
  dir "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"
  dir "%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp"
  ```
- **Explain:** Anything dropped here runs at logon. Check file names and creation times.

---

## 4. Accounts and privilege

### Members of local Administrators
- **Example:**
  ```powershell
  Get-LocalGroupMember -Group "Administrators"
  ```
- **Explain:** Unexpected names here are a top priority. Compare to your approved list.

### Domain Admins
- **Example:**
  ```powershell
  Get-ADGroupMember -Identity "Domain Admins" | Select-Object Name, SamAccountName
  ```
- **Explain:** Requires the RSAT AD tools. Keep this group small; every member is a high-value target.

### Accounts with passwords that never expire
- **Example:**
  ```powershell
  Search-ADAccount -PasswordNeverExpires | Select-Object Name, SamAccountName
  ```
- **Explain:** Often service accounts. Review and rotate to a managed/gMSA account where possible.

### Recent logons by account
- **Example:**
  ```powershell
  Get-LocalUser | Select-Object Name, Enabled, LastLogon
  ```
- **Explain:** Accounts that have never logged on but are enabled are candidates for disabling.

### Group Policy result (what settings this machine applies)
- **Example:**
  ```powershell
  gpresult /r
  ```
- **Explain:** Shows applied GPOs and group memberships for the current user/computer.

---

## 5. Malware and threat checks

### Microsoft Defender status
- **Example:**
  ```powershell
  Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated
  ```
- **Explain:** Confirms Defender is on and signatures are current. Disabled real-time protection is a major alert.

### Threat detection history
- **Example:**
  ```powershell
  Get-MpThreatDetection | Select-Object InitialDetectionTime, ThreatName, Resources
  ```
- **Explain:** Lists past detections with the affected file path.

### Quick scan (safe, read-only on results)
- **Example:**
  ```powershell
  Start-MpScan -ScanType QuickScan
  ```
- **Explain:** Starts a quick scan. Full scans can take hours and slow the machine; run during quiet time.

### File hash check (VirusTotal-style lookup)
- **Example:**
  ```powershell
  Get-FileHash -Algorithm SHA256 "C:\Users\Public\suspect.exe"
  ```
- **Explain:** Produces a SHA-256 fingerprint. Search the hash in your threat intel tool (for example VirusTotal)
  or your SIEM. Hashing does not run the file.

### Check digital signature
- **Example:**
  ```powershell
  Get-AuthenticodeSignature "C:\Windows\System32\svchost.exe"
  ```
- **Explain:** `Status: Valid` and a Microsoft publisher means the signature is good. `NotSigned` or
  `HashMismatch` on a system file is a serious finding.

### Defender exclusion review
- **What it does:** Lists paths, processes, and extensions excluded from Defender scanning.
- **Example:**
  ```powershell
  Get-MpPreference | Select-Object -ExpandProperty ExclusionPath
  Get-MpPreference | Select-Object -ExpandProperty ExclusionProcess
  ```
- **Explain:** Attackers who gain admin sometimes add an exclusion for their own tooling's folder so Defender never scans it again. Any exclusion you can't tie to a known, approved application (backup agent, EDR, dev tooling) is a finding — check who added it and when via Event ID 5007 (Defender configuration change) if available.

---

## 6. Network triage and firewall

### Firewall profiles
- **Example:**
  ```powershell
  Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction
  ```
- **Explain:** All three profiles (Domain, Private, Public) should be `Enabled: True`.

### Inbound allow rules (what is opened)
- **Example:**
  ```powershell
  Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | Select-Object DisplayName, Profile
  ```
- **Explain:** Review rules that look broad or unknown. Rules named after tools you do not use are suspicious.

### SMB shares and sessions
- **Example:**
  ```powershell
  Get-SmbShare
  Get-SmbSession
  ```
- **Explain:** Shares other than the defaults, and sessions from unknown IPs, deserve investigation.

### Who is connected via SMB to this machine
- **Example:**
  ```powershell
  Get-SmbOpenFile | Select-Object ClientUserName, ClientComputerName, Path
  ```
- **Explain:** Shows which remote users have files open right now.

### DNS cache (recent lookups)
- **Example:**
  ```powershell
  Get-DnsClientCache | Select-Object Entry, Data | Select-Object -First 50
  ```
- **Explain:** Shows recently resolved domains. Look for random-looking domains (DGA-style) or known-bad names.

### Outbound rules and default-deny posture
- **What it does:** `Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True | Select-Object DisplayName, Profile` lists what is explicitly allowed out; the opposite query counts how much outbound blocking actually exists.
- **Example:**
  ```powershell
  Get-NetFirewallRule -Direction Outbound -Action Block -Enabled True | Measure-Object | Select-Object Count
  ```
- **Explain:** Windows Firewall defaults to **allow all outbound** unless changed — most malware command-and-control traffic leaves a host unimpeded by default. A low or zero count of outbound block rules means there is no outbound filtering at all; recommend moving toward default-deny outbound with explicit allow rules for known-good destinations, especially on servers.

---

## 7. Integrity and hardening checks

### System file integrity
- **Example:**
  ```powershell
  sfc /scannow
  ```
- **Explain:** Checks protected system files and repairs them from cache. Run in an elevated shell.

### Component store repair
- **Example:**
  ```powershell
  DISM /Online /Cleanup-Image /RestoreHealth
  ```
- **Explain:** Repairs the Windows component store that `sfc` uses. Run this before `sfc` if `sfc` cannot repair files.

### Audit policy (what events are being logged)
- **Example:**
  ```powershell
  auditpol /get /category:*
  ```
- **Explain:** Shows which success and failure events are enabled. Missing "Logon" or "Process Creation"
  auditing means you will have blind spots.

### Which audit subcategories matter most
- **What it does:** `auditpol /get /category:*` dumps every category; this narrows to the handful that catch most attacker activity.
- **Example:**
  ```powershell
  auditpol /get /subcategory:"Logon","Process Creation","Security System Extension","Other Object Access Events"
  ```
- **Explain:** If you only have budget to fix a few, prioritize **Logon/Logoff** (4624/4625/4634), **Account Logon** (Kerberos, 4768/4769), **Process Creation** (4688, pair with command-line auditing below), **Account Management** (4720/4732), and **Security System Extension** (new SSP/authentication package registration — rare and usually malicious). These five cover most attacker activity.

### Enable command-line process auditing (change, needs admin)
- **Example:**
  ```powershell
  reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
  ```
- **Explain:** Makes event 4688 include command lines. Changes registry; test in a lab first and use Group Policy in production.

### Check SMBv1 is disabled
- **Example:**
  ```powershell
  Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol
  ```
- **Explain:** `False` is the safe value. SMBv1 is the protocol used by WannaCry-style worms.

### Check RDP Network Level Authentication
- **Example:**
  ```powershell
  (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication
  ```
- **Explain:** `1` = NLA required (safer). `0` = RDP accepts connections without pre-authentication.

### Local admin password uniqueness (concept)
- **Explain:** Use Windows LAPS so each machine has a different local admin password. Shared local admin
  passwords let one compromised PC spread to all others.

---

## 8. Incident response checklist (quick)

1. **Isolate** the host (disable NIC or use EDR network containment) - do not reboot yet if you need memory.
2. **Preserve**: export logs (`wevtutil epl Security C:\IR\Security.evtx`), save running process list and network connections.
3. **Triage**: check accounts, persistence (Section 3), network connections (Section 2).
4. **Eradicate**: remove persistence, reset affected accounts, block IOCs.
5. **Recover**: patch, restore from known-good backup, monitor closely.
6. **Document**: timeline, IOCs, and lessons learned.

Export a log for evidence:
- **Example:**
  ```powershell
  wevtutil epl Security C:\IR\Security-2026-12-21.evtx
  ```
- **Explain:** `epl` exports the log to an `.evtx` file you can open later with Event Viewer. Keep an original copy untouched.

### Isolating a host without losing evidence
- **What it does:** Cuts network access while keeping the machine running, so memory and running-process evidence survive.
- **Example:**
  ```powershell
  Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | Disable-NetAdapter -Confirm:$false
  ```
- **Explain:** `Disable-NetAdapter` drops the host off the network at the OS level without a reboot. Prefer EDR-based network containment if it's available — it's faster and reversible from a console — and fall back to this only when EDR isolation isn't an option. **Never power off or reboot** a potentially compromised host before volatile data is collected; that discards memory contents and any in-flight attacker activity.

### Preserving volatile data before anything else
- **What it does:** Captures the state that disappears on reboot: running processes, network connections, logged-on users, and loaded drivers.
- **Example:**
```powershell
Get-Process | Export-Csv C:\IR\processes.csv -NoTypeInformation
Get-NetTCPConnection | Export-Csv C:\IR\netconns.csv -NoTypeInformation
query user > C:\IR\loggedon.txt
Get-CimInstance Win32_SystemDriver | Export-Csv C:\IR\drivers.csv -NoTypeInformation
```
- **Explain:** Capture this **before** disabling network adapters where possible, and always before any shutdown. Copy the exported files off the host (to a share or removable media) rather than leaving the only copy on a machine you are about to remediate.

---

## 9. Sysmon — enhanced process and network visibility

Sysmon (System Monitor, a free Sysinternals tool) is not installed by default, but is one of the highest-value additions a blue team can make — it logs far more detail than native Windows auditing, into its own dedicated event log.

### What Sysmon is and why teams install it
- **What it does:** A lightweight driver and service that logs detailed system activity — process creation with full command line and file hashes, network connections, file creation, registry changes, and more — to `Microsoft-Windows-Sysmon/Operational`.
- **Use case:** Native Windows auditing (Event 4688) often lacks reliable parent-process hashes and network-connection correlation; Sysmon fills that gap and is a near-universal SOC baseline.
- **Example:** `sysmon64.exe -i sysmonconfig.xml` (install with a config) and `sysmon64.exe -c` (show the current config).
- **Explain:** `-i` installs the driver and service; the config XML defines what to log and what to exclude for noise reduction. A minimal config typically includes process creation, network connect, and file/registry rules for common persistence locations — tune it, don't ship the unfiltered default or you will drown in event volume.

### Key Sysmon Event IDs

| Event ID | Meaning |
|---|---|
| 1 | Process creation (full command line, hash, parent) |
| 3 | Network connection |
| 5 | Process terminated |
| 7 | Image/DLL loaded |
| 8 | CreateRemoteThread (cross-process injection indicator) |
| 10 | ProcessAccess (e.g. a handle opened to `lsass.exe` — credential-access indicator) |
| 11 | File created |
| 12 / 13 / 14 | Registry object created/deleted, value set, object renamed |
| 22 | DNS query |

### Querying Sysmon process-creation events
- **Example:**
  ```powershell
  Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -FilterXPath "*[System[EventID=1]]" -MaxEvents 20 | Select-Object TimeCreated, Message
  ```
- **Explain:** `-FilterXPath` is faster than `Where-Object` on large Sysmon logs. Event ID 1 includes a `Hashes` field — pivot a suspicious hash straight into threat intel.

### Querying Sysmon for credential-access indicators
- **Example:**
  ```powershell
  Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -FilterXPath "*[System[EventID=10]] and *[EventData[Data[@Name='TargetImage']='C:\Windows\system32\lsass.exe']]" -MaxEvents 20
  ```
- **Explain:** Filters Event ID 10 (`ProcessAccess`) down to handles opened specifically against `lsass.exe` — the single highest-value Sysmon query for catching credential-dumping attempts (see [Windows Red Team - Section 9](windows-red-team.md) for why this matters from the attacker's side).

---

## 10. PowerShell logging (module and script block logging)

Native PowerShell can log far more than the default — enabling these two settings is usually a quick, high-value win.

### Module logging
- **What it does:** Logs the pipeline execution details of specified (or all, with `*`) PowerShell modules, as Event ID 4103.
- **Example (GPO path, preferred over a raw registry edit):** `Administrative Templates > Windows Components > Windows PowerShell > Turn on Module Logging`, with `Module Names` set to `*`.
- **Explain:** Enable this via Group Policy rather than editing `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging` directly, so the setting survives GPO refresh and stays centrally managed.

### Script block logging
- **What it does:** Logs the full text of PowerShell script blocks as they execute, as Event ID 4104 — including content reconstructed from obfuscated or encoded commands.
- **Example (GPO path):**
  ```powershell
  Administrative Templates > Windows Components > Windows PowerShell > Turn on PowerShell Script Block Logging
  ```
- **Explain:** This is the single most valuable PowerShell logging setting — it defeats most "just base64-encode it" evasion attempts, because PowerShell logs the de-obfuscated content right before it runs.

### Where the logs land and how to search them
- **What it does:** Both log types write to `Microsoft-Windows-PowerShell/Operational` — script block logging as Event ID 4104, module logging as Event ID 4103.
- **Example:**
  ```powershell
  Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -FilterXPath "*[System[(EventID=4104)]]" -MaxEvents 50 | Select-Object TimeCreated, Message
  ```
- **Explain:** Search `Message` for suspicious cmdlets (`Invoke-Expression`, `DownloadString`, `FromBase64String`, `-EncodedCommand`) — these appear in plain text in the logged script block even when the original command line looked obfuscated.

---

## 11. Windows Update and patch compliance

### `Get-HotFix` (quick local check)
- **What it does:** Lists installed updates on the local machine.
- **Example:**
  ```powershell
  Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10
  ```
- **Explain:** A fleet-wide version of this check (via your patch management tool or a scripted sweep) is how you confirm patch compliance after a push, not just on one box.

### WSUS / patch status check
- **What it does:** Reconstructs the readable Windows Update log from ETW traces, showing the Update Agent's detection and installation state.
- **Example:**
  ```powershell
  Get-WindowsUpdateLog -LogPath C:\IR\WindowsUpdate.log
  ```
- **Explain:** Use this when a host seems stuck not receiving patches — look for repeated failures or a stale "last successful scan" time, which often indicates a broken WSUS client registration rather than a genuinely missing patch.

### Checking for pending reboots (patches installed but not active)
- **Example:**
  ```powershell
  Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"
  ```
- **Explain:** `True` means updates are installed but waiting on a restart to take effect — a host can look "patched" in reporting while still running the old, vulnerable binaries in memory.

---

## 12. BitLocker and disk encryption status

### `Get-BitLockerVolume`
- **What it does:** PowerShell-native view of BitLocker protection status for all volumes.
- **Example:**
  ```powershell
  Get-BitLockerVolume | Select-Object MountPoint, VolumeStatus, EncryptionPercentage, ProtectionStatus
  ```
- **Explain:** `ProtectionStatus: Off` on a volume that should be encrypted (especially laptops) is a reportable gap — it is a direct data-exposure risk if the device is lost or stolen.

### `manage-bde -status`
- **What it does:** Legacy command-line equivalent, useful on servers or when the BitLocker PowerShell module isn't loaded.
- **Example:**
  ```powershell
  manage-bde -status C:
  ```
- **Explain:** Shows the same protection status plus the key protector types in use (TPM, TPM+PIN, recovery password). Confirm a recovery key is escrowed (AD or Azure AD) before relying on BitLocker in an incident — without an escrowed key, a locked drive can become unrecoverable.

---

## 13. RDP and WinRM hardening

### Enforcing NLA
- **What it does:** Checks and sets whether RDP requires Network Level Authentication before a session is established.
- **Use case:** NLA is the single highest-value RDP hardening setting — check it on every host that accepts RDP, and fix any that don't enforce it.
- **Example:**
  ```powershell
  Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -Value 1
  ```
- **Explain:** Setting `UserAuthentication` to `1` requires NLA (see the read-only check for this same value in Section 7). Changing this registry value directly works but doesn't survive a GPO refresh if Group Policy manages RDP settings elsewhere — prefer `Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host > Security > Require user authentication for remote connections` in production, and use the direct edit only for a one-off lab/test box.

### Restricting WinRM to specific hosts
- **What it does:** `TrustedHosts` controls which remote hosts a *client* machine is allowed to connect to over WinRM without Kerberos mutual authentication (relevant mainly in workgroup/non-domain scenarios).
- **Use case:** Understanding the caveat here matters because `TrustedHosts` is a client-side setting, not a server-side access control — it does not restrict who can connect *to* this machine's WinRM listener.
- **Example:**
  ```powershell
  Set-Item WSMan:\localhost\Client\TrustedHosts -Value "WS01,WS02" -Force
  ```
- **Explain:** On a domain, Kerberos already provides mutual authentication for WinRM and `TrustedHosts` is rarely needed there. Restricting *inbound* WinRM access instead means Windows Firewall rules scoped to specific source IPs, and/or `Set-Item WSMan:\localhost\Service\IPv4Filter` to limit which addresses the listener accepts connections from.

### Disabling WinRM if unused
- **What it does:** Stops the WinRM service and removes its listener, closing ports 5985/5986.
- **Use case:** If a host has no legitimate need for PowerShell remoting (common on workstations, less so on servers), disabling it removes an entire lateral-movement avenue (see the [red team guide's WinRM section](windows-red-team.md)).
- **Example:**
  ```powershell
  Disable-PSRemoting -Force
  Stop-Service WinRM; Set-Service WinRM -StartupType Disabled
  ```
- **Explain:** `Disable-PSRemoting -Force` removes the listener and tightens remote-access permissions; stopping and disabling the service closes it fully. Confirm nothing in your environment (management tooling, monitoring agents) depends on WinRM before disabling it fleet-wide.

---

## 14. LAPS deployment awareness

### What LAPS fixes
- **What it does (concept):** LAPS (Local Administrator Password Solution) gives every domain-joined machine its own randomized, automatically rotated local Administrator password, stored confidentially in Active Directory.
- **Use case:** Without it, organizations commonly image every machine with the same local admin password — meaning one compromised workstation's local admin credential works everywhere, a classic lateral-movement enabler (see the [red team guide](windows-red-team.md)'s LAPS recon section).
- **Explain:** Both the original "legacy" LAPS and the newer Windows LAPS (built into Windows 11/Server 2022+) work this way; Windows LAPS additionally supports Azure AD-joined devices and can also rotate a managed account's password.

### Checking if LAPS is deployed (concept)
- **What it does (concept):** `Get-AdmPwdPassword` (legacy LAPS cmdlet, from the LAPS PowerShell module) reads the current LAPS-managed local admin password for a computer object — but only for accounts explicitly delegated read access to that attribute.
- **Use case:** Confirming LAPS coverage is a hardening check: run it, if you hold legitimate delegated rights, against a sample of machines to confirm passwords are actually rotating, not just that the module is installed.
- **Example:**
  ```powershell
  Get-AdmPwdPassword -ComputerName WS01
  Get-LapsADPassword -Identity WS01 -AsPlainText
  ```
- **Explain:** A successful result with a recent `ExpirationTimestamp` confirms LAPS is actively managing that machine. Treat the returned password itself as sensitive — don't paste it into notes or tickets in plaintext.

---

## 15. Windows Event Forwarding (WEF) basics

### What WEF is and why it matters at scale
- **What it does:** WEF lets Windows hosts (sources) forward selected event log entries to a central collector host, using the built-in Windows Event Collector service — no third-party agent required.
- **Use case:** Gives small teams or budget-constrained environments a way to centralize logs (failed logons, process creation, PowerShell script blocks) from many machines into one place to search, without buying a full SIEM or installing an agent on every endpoint.
- **Explain:** WEF is not a SIEM replacement — it centralizes raw events, but you still need something (even just `Get-WinEvent` against the collector, or a lightweight log tool) to search and alert on them. It's a strong first step before investing in a full agent-based solution.

### `wecutil` basics
- **What it does:** Command-line management of Windows Event Collector subscriptions — the configuration that tells source machines what to forward and where.
- **Use case:** Setting up or troubleshooting a WEF deployment from the collector side.
- **Example:** `wecutil es` (list existing subscriptions) and `wecutil gs "Security-Events"` (show a subscription's full configuration and status)
- **Explain:** `es` enumerates subscriptions by name; `gs` (get subscription) shows its query, delivery mode, and the list of source computers along with their last-forward status — useful for spotting a host that's stopped forwarding.

### Source-side setup and where forwarded events land
- **What it does:** On each source machine, the Windows Event Collector (`wecsvc`) and Windows Remote Management services must be running, and the machine must be a member of the collector's configured subscription (typically pushed via GPO).
- **Example:** `winrm quickconfig` (source-side, enables the WinRM listener WEF needs) and, on the collector, `Get-WinEvent -LogName "ForwardedEvents"` to check for arrived events.
- **Explain:** Forwarded events land in a dedicated `ForwardedEvents` log on the collector, not mixed into its own `Security` log — query that log specifically when hunting across the fleet.

---

## 16. Credential Guard and Defender Application Control awareness

### `Get-ComputerInfo` (DeviceGuard fields)
- **What it does:** Returns a large object of system information, including the `DeviceGuard*` fields that report Credential Guard and Virtualization-Based Security (VBS) status.
- **Example:**
  ```powershell
  Get-ComputerInfo | Select-Object DeviceGuardSmartStatus, DeviceGuardSecurityServicesConfigured, DeviceGuardSecurityServicesRunning
  ```
- **Explain:** `DeviceGuardSecurityServicesRunning` containing `CredentialGuard` confirms it is actually active, not just configured. A mismatch between `...Configured` and `...Running` (configured but not running) usually means a hardware/firmware requirement (e.g. virtualization not enabled in UEFI) is blocking it.

### What Credential Guard protects against
- **What it does (concept):** Credential Guard uses Virtualization-Based Security to isolate LSASS secrets (NTLM hashes, Kerberos tickets) in a protected, hypervisor-enforced memory region that even an admin-level process on the host can't read directly.
- **Use case:** This is why checking it's enabled is a meaningful hardening win — it directly blocks the LSASS-memory credential-dumping technique described conceptually in the [red team guide](windows-red-team.md) (Section 9), rather than just adding another detection rule for it.
- **Explain:** Credential Guard isn't a silver bullet — it doesn't stop keylogging, phishing, or attacks that don't touch LSASS memory — but on hosts where it's genuinely running, classic LSASS-dumping tooling fails even with local admin rights, which is a strong, verifiable control to confirm during a hardening review.

### Defender Application Control (WDAC) — awareness
- **What it does (concept):** WDAC (formerly Device Guard's code-integrity policy) is an allow-list-based control that blocks any binary, script, or driver not explicitly trusted by policy from running at all — a stronger model than AppLocker's deny-list-friendly defaults.
- **Use case:** Knowing WDAC exists matters when an unusual process-execution failure turns up during testing — it may be policy blocking the binary rather than a bug, and it explains why some LOLBin abuse (Section 8 of the [red team guide](windows-red-team.md)) fails outright on well-hardened estates.
- **Explain:** Checking WDAC policy state: `Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard | Select-Object CodeIntegrityPolicyEnforcementStatus`. A status of `0` means no policy is enforced; `2` means enforced (vs. `1`, audit-only — logs violations without blocking, the same enforced/audit distinction ASR rules use below).

---

## 17. Detecting Kerberoasting and AS-REP Roasting

### Event ID 4769 with RC4 encryption as a red flag
- **What it does:** Event 4769 logs every Kerberos service ticket request. Kerberoasting tools typically request tickets using RC4 encryption (`0x17`) even when the domain supports AES, because RC4 hashes crack dramatically faster offline.
- **Use case:** A spike of 4769 events for many different SPN accounts from a single source, especially with RC4 encryption, is a strong Kerberoasting indicator (see the [red team guide's conceptual Kerberoasting entry](windows-red-team.md) for the attacker-side explanation).
- **Example:**
  ```powershell
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4769; StartTime=(Get-Date).AddHours(-24)} | Where-Object { $_.Message -match 'Ticket Encryption Type:\s+0x17' } | Select-Object TimeCreated, Message -First 30
  ```
- **Explain:** `0x17` is RC4-HMAC; `0x12` is AES256 (the expected modern default). A legitimate service occasionally using RC4 for compatibility is normal in small numbers — many distinct SPNs roasted in a short window from one account is the actual signal, not a single RC4 ticket.

### Detecting AS-REP Roasting via Event ID 4768
- **What it does:** Event 4768 logs TGT requests (the initial authentication). AS-REP Roasting shows up here because the request succeeds without the usual preauthentication data.
- **Example:**
  ```powershell
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4768; StartTime=(Get-Date).AddHours(-24)} | Where-Object { $_.Message -match 'Pre-Authentication Type:\s+0' -or $_.Message -match 'Ticket Encryption Type:\s+0x17' } | Select-Object TimeCreated, Message -First 30
  ```
- **Explain:** Combine this detection with the preventive check from the [red team guide](windows-red-team.md) (finding accounts with preauth disabled) — if your "do not require preauth" account list is empty or tightly controlled, 4768 events matching this pattern should be rare enough to investigate every time.

### Baselining SPN accounts to cut false positives
- **What it does:** Keeps a known-good list of service accounts and their expected ticket-request volume, so alerts fire only on deviation.
- **Example:** Cross-reference `Get-ADUser -Filter {ServicePrincipalName -ne "$null"}` (also used for recon in the red team guide) against your 4769 event volume per account.
- **Explain:** Legitimate services request tickets constantly as part of normal operation — without a baseline, 4769-based detection drowns in noise. Focus tuning effort on *new* SPN accounts or ones suddenly roasted from an unusual source host.

---

## 18. Attack Surface Reduction (ASR) rules

### `Get-MpPreference` (ASR rule status)
- **What it does:** Returns Defender's configuration, including which ASR rules are configured and in what mode (block, audit, warn, or disabled).
- **Example:**
  ```powershell
  Get-MpPreference | Select-Object -ExpandProperty AttackSurfaceReductionRules_Ids
  Get-MpPreference | Select-Object -ExpandProperty AttackSurfaceReductionRules_Actions
  ```
- **Explain:** The two arrays line up by index — a rule GUID in `_Ids` at position N corresponds to the action in `_Actions` at position N (`0`=Disabled, `1`=Block, `2`=Audit, `6`=Warn). Cross-reference GUIDs against Microsoft's published ASR rule list to know which rule is which.

### Why ASR rules block common LOLBin abuse patterns
- **What it does (concept):** ASR rules are pre-built behavioral blocks for specific high-risk patterns — e.g. "Block Office applications from creating child processes," "Block execution of potentially obfuscated scripts," or "Block process creations from PSExec and WMI commands."
- **Use case:** Several ASR rules directly target the living-off-the-land abuse patterns described in the [red team guide](windows-red-team.md) (Section 8) — they don't block `certutil.exe` or `mshta.exe` from existing, but they block the specific *behaviors* attackers use them for (e.g. a child process spawned from a script host, or a signed binary making an outbound connection it doesn't normally make).
- **Explain:** Start new rules in Audit mode (`2`) and review `Microsoft-Windows-Windows Defender/Operational` Event ID 1121 (blocked) / 1122 (audited) for a baseline period before moving to Block mode — turning on every rule in Block mode without auditing first is a common cause of break-fix tickets for legitimate admin scripts.
