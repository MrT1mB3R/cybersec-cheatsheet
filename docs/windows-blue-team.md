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
- **Example:** `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddHours(-24)} | Select-Object TimeCreated, Message -First 20`
- **Explain:** `FilterHashtable` filters on the server side (fast). `StartTime` limits to 24 hours. Many failures for
  one account = guessing; one password across many accounts = spraying.

### Successful RDP logons (type 10)
- **Example:** `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} | Where-Object { $_.Message -match 'Logon Type:\s+10' } | Select-Object -First 20 TimeCreated`
- **Explain:** Filters 4624 events for `Logon Type: 10` (RDP). Check the source IP and account for anything unexpected.

### New accounts and group changes
- **Example:** `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720,4732,4756} | Select-Object TimeCreated, Id, Message -First 30`
- **Explain:** `Id=4720,4732,4756` = multiple event IDs in one filter. New user or new admin membership is high priority.

### New services (common attacker persistence)
- **Example:** `Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045} | Select-Object TimeCreated, Message -First 20`
- **Explain:** A service with a random name or a path in `%TEMP%` or `C:\Users\Public` is a strong indicator.

### Scheduled tasks created
- **Example:** `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4698} | Select-Object TimeCreated, Message -First 20`
- **Explain:** Attackers often create tasks for persistence. Compare the task's command against normal software.

### Process creation with command lines
- **Example:** `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688} | Select-Object -First 30 TimeCreated, Message`
- **Explain:** Only shows command lines if "Include command line in process creation events" is enabled
  (GPO: Computer Config > Admin Templates > System > Audit Process Creation).

### Check whether the audit log was cleared
- **Example:** `Get-WinEvent -FilterHashtable @{LogName='System'; Id=1102} -MaxEvents 5`
- **Explain:** Event 1102 is written when the Security log is cleared. Treat as an incident.

### Quick event search with `wevtutil`
- **Example:** `wevtutil qe Security /c:20 /rd:true /f:text`
- **Explain:** `qe` query events, `/c:20` count 20, `/rd:true` newest first, `/f:text` readable output.

### PowerShell script block logging
- **Example:** `Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104} -MaxEvents 20`
- **Explain:** Shows the actual script content PowerShell ran, including decoded encoded commands.

---

## 2. Running processes and connections

### Processes with their command lines
- **Example:** `Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, CommandLine | Format-Table -AutoSize`
- **Explain:** Look for odd parents: `winword.exe` starting `powershell.exe`, or `svchost.exe` not started by `services.exe`.

### Who owns a suspicious process
- **Example:** `Get-Process -Id 4321 | Select-Object Name, Path, Company, StartTime`
- **Explain:** Check the `Path`. Real Windows binaries live in `C:\Windows\System32`. Random paths in `AppData` or `Temp` are suspicious.

### Established outbound connections with process names
- **Example:** `Get-NetTCPConnection -State Established | Select-Object LocalPort, RemoteAddress, RemotePort, OwningProcess`
- **Explain:** Then map `OwningProcess` to a name: `Get-Process -Id <PID>`.

### Listening ports (look for unexpected services)
- **Example:** `Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess`
- **Explain:** `0.0.0.0` or `::` means listening on all interfaces. Compare against your baseline.

### `netstat -ano` (cmd)
- **Example:** `netstat -ano | findstr ESTABLISHED`
- **Explain:** Same info from the classic tool. PID in the last column.

---

## 3. Persistence hunting (where attackers hide)

### Run keys (autostart at logon)
- **Example:** `reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run` and `reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
- **Explain:** Lists programs that start when a user logs in. Verify each path exists and is signed.

### Scheduled tasks (all, with actions)
- **Example:** `Get-ScheduledTask | Where-Object {$_.State -ne 'Disabled'} | Select-Object TaskName, TaskPath, @{n='Action';e={$_.Actions.Execute}}`
- **Explain:** Lists enabled tasks and the program each runs. Investigate unknown names or actions in user folders.

### Services (installed, running, with paths)
- **Example:** `Get-CimInstance Win32_Service | Select-Object Name, State, StartMode, PathName`
- **Explain:** Services with paths outside `System32` or `Program Files` need checking.

### WMI event subscriptions (stealthy persistence)
- **Example:** `Get-WmiObject -Namespace root\subscription -Class __EventFilter; Get-WmiObject -Namespace root\subscription -Class CommandLineEventConsumer`
- **Explain:** Attackers hide payloads in WMI subscriptions. Legitimate use is rare on workstations; investigate any result.

### Autoruns (Sysinternals, best single view)
- **Example:** `autorunsc64.exe -accepteula -a * -c -h -s > autoruns.csv`
- **Explain:** `-a *` all locations, `-c` CSV output, `-h` file hashes, `-s` verify digital signatures. Open in Excel
  and filter for "Not verified" or unusual paths.

### Startup folders
- **Example:** `dir "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"` and `dir "%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp"`
- **Explain:** Anything dropped here runs at logon. Check file names and creation times.

---

## 4. Accounts and privilege

### Members of local Administrators
- **Example:** `Get-LocalGroupMember -Group "Administrators"`
- **Explain:** Unexpected names here are a top priority. Compare to your approved list.

### Domain Admins
- **Example:** `Get-ADGroupMember -Identity "Domain Admins" | Select-Object Name, SamAccountName`
- **Explain:** Requires the RSAT AD tools. Keep this group small; every member is a high-value target.

### Accounts with passwords that never expire
- **Example:** `Search-ADAccount -PasswordNeverExpires | Select-Object Name, SamAccountName`
- **Explain:** Often service accounts. Review and rotate to a managed/gMSA account where possible.

### Recent logons by account
- **Example:** `Get-LocalUser | Select-Object Name, Enabled, LastLogon`
- **Explain:** Accounts that have never logged on but are enabled are candidates for disabling.

### Group Policy result (what settings this machine applies)
- **Example:** `gpresult /r`
- **Explain:** Shows applied GPOs and group memberships for the current user/computer.

---

## 5. Malware and threat checks

### Microsoft Defender status
- **Example:** `Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated`
- **Explain:** Confirms Defender is on and signatures are current. Disabled real-time protection is a major alert.

### Threat detection history
- **Example:** `Get-MpThreatDetection | Select-Object InitialDetectionTime, ThreatName, Resources`
- **Explain:** Lists past detections with the affected file path.

### Quick scan (safe, read-only on results)
- **Example:** `Start-MpScan -ScanType QuickScan`
- **Explain:** Starts a quick scan. Full scans can take hours and slow the machine; run during quiet time.

### File hash check (VirusTotal-style lookup)
- **Example:** `Get-FileHash -Algorithm SHA256 "C:\Users\Public\suspect.exe"`
- **Explain:** Produces a SHA-256 fingerprint. Search the hash in your threat intel tool (for example VirusTotal)
  or your SIEM. Hashing does not run the file.

### Check digital signature
- **Example:** `Get-AuthenticodeSignature "C:\Windows\System32\svchost.exe"`
- **Explain:** `Status: Valid` and a Microsoft publisher means the signature is good. `NotSigned` or
  `HashMismatch` on a system file is a serious finding.

---

## 6. Network triage and firewall

### Firewall profiles
- **Example:** `Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction`
- **Explain:** All three profiles (Domain, Private, Public) should be `Enabled: True`.

### Inbound allow rules (what is opened)
- **Example:** `Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | Select-Object DisplayName, Profile`
- **Explain:** Review rules that look broad or unknown. Rules named after tools you do not use are suspicious.

### SMB shares and sessions
- **Example:** `Get-SmbShare` and `Get-SmbSession`
- **Explain:** Shares other than the defaults, and sessions from unknown IPs, deserve investigation.

### Who is connected via SMB to this machine
- **Example:** `Get-SmbOpenFile | Select-Object ClientUserName, ClientComputerName, Path`
- **Explain:** Shows which remote users have files open right now.

### DNS cache (recent lookups)
- **Example:** `Get-DnsClientCache | Select-Object Entry, Data | Select-Object -First 50`
- **Explain:** Shows recently resolved domains. Look for random-looking domains (DGA-style) or known-bad names.

---

## 7. Integrity and hardening checks

### System file integrity
- **Example:** `sfc /scannow`
- **Explain:** Checks protected system files and repairs them from cache. Run in an elevated shell.

### Component store repair
- **Example:** `DISM /Online /Cleanup-Image /RestoreHealth`
- **Explain:** Repairs the Windows component store that `sfc` uses. Run this before `sfc` if `sfc` cannot repair files.

### Audit policy (what events are being logged)
- **Example:** `auditpol /get /category:*`
- **Explain:** Shows which success and failure events are enabled. Missing "Logon" or "Process Creation"
  auditing means you will have blind spots.

### Enable command-line process auditing (change, needs admin)
- **Example:** `reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f`
- **Explain:** Makes event 4688 include command lines. Changes registry; test in a lab first and use Group Policy in production.

### Check SMBv1 is disabled
- **Example:** `Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol`
- **Explain:** `False` is the safe value. SMBv1 is the protocol used by WannaCry-style worms.

### Check RDP Network Level Authentication
- **Example:** `(Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication`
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
- **Example:** `wevtutil epl Security C:\IR\Security-2026-12-21.evtx`
- **Explain:** `epl` exports the log to an `.evtx` file you can open later with Event Viewer. Keep an original copy untouched.
