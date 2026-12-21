# MITRE ATT&CK Mapping

[MITRE ATT&CK](https://attack.mitre.org/) is a free, public knowledge base of **real-world adversary
tactics and techniques**, built from actual intrusions and maintained by MITRE. A *tactic* is the
adversary's goal at a given stage (e.g. "gain persistence"); a *technique* (and its *sub-techniques*,
IDs like `T1059.001`) is a specific way to achieve it (e.g. "abuse PowerShell").

ATT&CK matters because it gives red teams, blue teams, and reports a **common language**. Instead of
"the attacker ran a weird PowerShell command," you write "`T1059.001` - Command and Scripting
Interpreter: PowerShell," which every other practitioner, detection engineer, and purple-team
exercise can immediately cross-reference.

> **This page is a cross-reference, not a reproduction.** The official Enterprise matrix has 15
> tactics (as of ATT&CK content v20.1 - MITRE split the former "Defense Evasion" tactic into
> "Stealth" and a new "Defense Impairment" tactic), roughly 200+ techniques, and 600+ sub-techniques.
> This page only lists the ones that
> genuinely map to commands and concepts already documented elsewhere on this site, with a link to
> the exact section. For the complete, authoritative, constantly-updated framework, always go to
> **[attack.mitre.org](https://attack.mitre.org/)**.

Every technique ID below was checked directly against its current page on attack.mitre.org. A
tactic with few or no rows (for example Impact) means this site simply doesn't cover that ground,
not that the tactic is unimportant.

---

## The 15 Enterprise tactics

| # | Tactic | ID | What the adversary is trying to do |
|---|--------|----|----|
| 1 | Reconnaissance | TA0043 | Gather information to plan future operations |
| 2 | Resource Development | TA0042 | Establish resources (infrastructure, accounts, tools) to support operations |
| 3 | Initial Access | TA0001 | Get into your network |
| 4 | Execution | TA0002 | Run malicious code |
| 5 | Persistence | TA0003 | Maintain their foothold across reboots/credential changes |
| 6 | Privilege Escalation | TA0004 | Gain higher-level permissions |
| 7 | Stealth | TA0005 | Hide and conceal their actions, appearing as normal behavior (renamed from "Defense Evasion") |
| 8 | Defense Impairment | TA0112 | Break security mechanisms, pipelines, and tooling so defenders can't see or trust what's happening (split out of the old "Defense Evasion") |
| 9 | Credential Access | TA0006 | Steal account names and passwords |
| 10 | Discovery | TA0007 | Figure out your environment |
| 11 | Lateral Movement | TA0008 | Move through your environment to other systems |
| 12 | Collection | TA0009 | Gather data of interest to their goal |
| 13 | Command and Control | TA0011 | Communicate with compromised systems to control them |
| 14 | Exfiltration | TA0010 | Steal data |
| 15 | Impact | TA0040 | Manipulate, interrupt, or destroy systems and data |

---

## 1. Reconnaissance (TA0043)

| Technique ID | Technique name | How it shows up on this site | Red/Blue |
|---|---|---|---|
| T1595 | Active Scanning | `nmap`/`masscan` host and port scanning ([network-tools.md §5](network-tools.md#5-nmap-deep-dive), [§6](network-tools.md#6-masscan-internet-scale-port-scanning)) | Red |
| T1590 | Gather Victim Network Information | DNS recon and zone-transfer checks with `dig`/`nslookup` ([network-tools.md §11](network-tools.md#11-dns-tools-deep-dive)) | Red |

## 2. Resource Development (TA0042)

| Technique ID | Technique name | How it shows up on this site | Red/Blue |
|---|---|---|---|
| T1588 | Obtain Capabilities | Downloading linPEAS/LinEnum and searching Exploit-DB before use ([linux-red-team.md §7](linux-red-team.md#7-exploit-research)) | Red |

This site is almost entirely about using commands already on a box, not building attacker
infrastructure - expect this tactic to stay thin.

## 3. Initial Access (TA0001)

| Technique ID | Technique name | How it shows up on this site | Red/Blue |
|---|---|---|---|
| T1133 | External Remote Services | RDP/WinRM exposure checks that confirm a remote-service foothold path ([windows-red-team.md §7](windows-red-team.md#7-remote-access-and-lateral-movement-lab-only-unless-authorized), [network-tools.md §2](network-tools.md#2-connections-and-listening-ports)) | Red |
| T1190 | Exploit Public-Facing Application | Vulnerability/web scanning that surfaces exploitable public-facing weaknesses (`nmap --script vuln`, `nikto`) ([network-tools.md §5](network-tools.md#5-nmap-deep-dive), [linux-red-team.md §6](linux-red-team.md#6-web-application-recon-in-scope-only)) | Red |

## 4. Execution (TA0002)

| Technique ID | Technique name | How it shows up on this site | Red/Blue |
|---|---|---|---|
| T1059.001 | Command and Scripting Interpreter: PowerShell | PowerShell cmdlets used throughout post-exploitation ([windows-red-team.md §10](windows-red-team.md#10-powershell-fundamentals-for-offense)) | Red |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell | `cmd.exe` commands throughout (`whoami`, `certutil`, `netstat`, ...) ([windows-red-team.md §1](windows-red-team.md#1-know-where-you-are-situational-awareness)) | Red |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | bash commands and the standard reverse-shell one-liner ([linux-red-team.md §8](linux-red-team.md#8-shells-file-transfer-and-pivoting-lab-only)) | Red |

## 5. Persistence (TA0003)

| Technique ID | Technique name | How it shows up on this site | Red/Blue |
|---|---|---|---|
| T1053.005 | Scheduled Task/Job: Scheduled Task | `schtasks`, `Get-ScheduledTask` ([windows-red-team.md §5](windows-red-team.md#5-scheduled-tasks-and-registry-checks-escalation)); hunted via Event 4698 ([windows-blue-team.md §1](windows-blue-team.md#1-event-logs-the-core-of-detection)/[§3](windows-blue-team.md#3-persistence-hunting-where-attackers-hide)) | Red & Blue |
| T1053.003 | Scheduled Task/Job: Cron | `crontab -l`, `/etc/cron.d` ([linux-red-team.md §3](linux-red-team.md#3-processes-services-and-cron)); hunted in [linux-blue-team.md §6](linux-blue-team.md#6-persistence-hunting) | Red & Blue |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | `reg query ...\Run`/`RunOnce` ([windows-red-team.md §5](windows-red-team.md#5-scheduled-tasks-and-registry-checks-escalation)); hunted in [windows-blue-team.md §3](windows-blue-team.md#3-persistence-hunting-where-attackers-hide) | Red & Blue |
| T1543.003 | Create or Modify System Process: Windows Service | Unquoted/writable service path checks ([windows-red-team.md §4](windows-red-team.md#4-processes-and-services)); hunted in [windows-blue-team.md §3](windows-blue-team.md#3-persistence-hunting-where-attackers-hide) | Red & Blue |
| T1543.002 | Create or Modify System Process: Systemd Service | `systemctl list-timers`/`list-units` ([linux-red-team.md §3](linux-red-team.md#3-processes-services-and-cron)); hunted in [linux-blue-team.md §6](linux-blue-team.md#6-persistence-hunting) | Red & Blue |
| T1546.003 | Event Triggered Execution: Windows Management Instrumentation Event Subscription | WMI event subscription hunting ([windows-blue-team.md §3](windows-blue-team.md#3-persistence-hunting-where-attackers-hide)) | Blue |
| T1574.006 | Hijack Execution Flow: Dynamic Linker Hijacking | `LD_PRELOAD`/`/etc/ld.so.preload` abuse detection ([linux-blue-team.md §6](linux-blue-team.md#6-persistence-hunting)) | Blue |

## 6. Privilege Escalation (TA0004)

| Technique ID | Technique name | How it shows up on this site | Red/Blue |
|---|---|---|---|
| T1574.009 | Hijack Execution Flow: Path Interception by Unquoted Path | Unquoted service path check ([windows-red-team.md §4](windows-red-team.md#4-processes-and-services)) | Red |
| T1548.001 | Abuse Elevation Control Mechanism: Setuid and Setgid | SUID/SGID binary discovery ([linux-red-team.md §4](linux-red-team.md#4-files-and-permissions-escalation-hunting)) | Red |
| T1548.003 | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | `sudo -l` / GTFOBins check ([linux-red-team.md §2](linux-red-team.md#2-users-and-credentials)) | Red |

## 7. Stealth (TA0005)

*Renamed from "Defense Evasion" in recent ATT&CK Enterprise versions (v20.1). MITRE also split
tooling/pipeline-impairment techniques out into the new "Defense Impairment" tactic below.*

| Technique ID | Technique name | How it shows up on this site | Red/Blue |
|---|---|---|---|
| T1070.001 | Indicator Removal: Clear Windows Event Logs | Detecting a cleared Security log via Event 1102 ([windows-blue-team.md §1](windows-blue-team.md#1-event-logs-the-core-of-detection)) | Blue |
| T1070.003 | Indicator Removal: Clear Command History / Shell History | Shell history inspection, treating an unset/redirected `HISTFILE` as a finding rather than a dead end ([linux-red-team.md §1](linux-red-team.md#1-know-where-you-are)) | Red |
| T1036 | Masquerading | Living-off-the-land binaries blending into normal admin activity ([windows-red-team.md §8](windows-red-team.md#8-file-transfer-and-living-off-the-land-binaries-lolbins)) | Red |
| T1218.005 | System Binary Proxy Execution: Mshta | `mshta.exe` LOLBin ([windows-red-team.md §8](windows-red-team.md#8-file-transfer-and-living-off-the-land-binaries-lolbins)) | Red (concept) |
| T1218.010 | System Binary Proxy Execution: Regsvr32 | `regsvr32.exe` LOLBin (same section) | Red (concept) |
| T1218.011 | System Binary Proxy Execution: Rundll32 | `rundll32.exe` LOLBin (same section) | Red (concept) |

## 8. Defense Impairment (TA0112)

*New in ATT&CK v20.1, split out of the old "Defense Evasion" tactic - covers breaking or disabling
security tooling itself, rather than just evading detection.*

| Technique ID | Technique name | How it shows up on this site | Red/Blue |
|---|---|---|---|
| T1562.001 | Impair Defenses: Disable or Modify Tools | Microsoft Defender exclusion review ([windows-blue-team.md §5](windows-blue-team.md#5-malware-and-threat-checks)) | Blue |

## 9. Credential Access (TA0006)

| Technique ID | Technique name | How it shows up on this site | Red/Blue |
|---|---|---|---|
| T1003.001 | OS Credential Dumping: LSASS Memory | Concept-only coverage; deliberately no runnable dumping command ([windows-red-team.md §9](windows-red-team.md#9-credential-and-secrets-hygiene-checks-read-only-recon)) | Red (concept) |
| T1552.001 | Unsecured Credentials: Credentials In Files | `findstr /si password`, `grep -ri password` ([windows-red-team.md §5](windows-red-team.md#5-scheduled-tasks-and-registry-checks-escalation), [linux-red-team.md §2](linux-red-team.md#2-users-and-credentials)) | Red |
| T1552.002 | Unsecured Credentials: Credentials in Registry | Autologon `DefaultPassword` registry check ([windows-red-team.md §9](windows-red-team.md#9-credential-and-secrets-hygiene-checks-read-only-recon)) | Red |
| T1552.003 | Unsecured Credentials: Shell History (formerly "Bash History") | `cat ~/.bash_history` ([linux-red-team.md §2](linux-red-team.md#2-users-and-credentials)) | Red |
| T1110.001 / T1110.003 | Brute Force: Password Guessing / Password Spraying | Failed-logon detection (Event 4625), `lastb`, fail2ban status ([windows-blue-team.md §1](windows-blue-team.md#1-event-logs-the-core-of-detection), [linux-blue-team.md §1](linux-blue-team.md#1-who-is-logged-in-right-now)/[§5](linux-blue-team.md#5-network-and-firewall)) | Blue |
| T1110.002 | Brute Force: Password Cracking | `hashcat`/`john` against legitimately obtained hashes ([linux-red-team.md §9](linux-red-team.md#9-password-cracking-after-legitimately-obtained-hashes)) | Red |
| T1555.004 | Credentials from Password Stores: Windows Credential Manager | `cmdkey /list`, `vaultcmd` ([windows-red-team.md §9](windows-red-team.md#9-credential-and-secrets-hygiene-checks-read-only-recon)) | Red |
| T1558.003 | Steal or Forge Kerberos Tickets: Kerberoasting | SPN account enumeration (concept; no ticket requesting/cracking) ([windows-red-team.md §6](windows-red-team.md#6-active-directory-recon-authorized-domain-environments)) | Red (concept) |
| T1557.001 | Adversary-in-the-Middle: Name Resolution Poisoning and SMB Relay (formerly "LLMNR/NBT-NS Poisoning and SMB Relay") | Responder/LLMNR-NBT-NS poisoning, covered conceptually only ([network-tools.md §14](network-tools.md#14-llmnrnbt-ns-poisoning-and-responder-concept-only)) | Red (concept) |

## 10. Discovery (TA0007)

| Technique ID | Technique name | How it shows up on this site | Red/Blue |
|---|---|---|---|
| T1087.001 | Account Discovery: Local Account | `net user`, `Get-LocalUser` ([windows-red-team.md §2](windows-red-team.md#2-users-and-groups)) | Red |
| T1087.002 | Account Discovery: Domain Account | `net user /domain`, `Get-ADUser` ([windows-red-team.md §2](windows-red-team.md#2-users-and-groups), [§6](windows-red-team.md#6-active-directory-recon-authorized-domain-environments)) | Red |
| T1069.001 | Permission Groups Discovery: Local Groups | `net localgroup administrators` ([windows-red-team.md §2](windows-red-team.md#2-users-and-groups)) | Red |
| T1069.002 | Permission Groups Discovery: Domain Groups | `net group "Domain Admins" /domain`, `Get-ADGroupMember` ([windows-red-team.md §6](windows-red-team.md#6-active-directory-recon-authorized-domain-environments)) | Red |
| T1018 | Remote System Discovery | `nmap -sn`, `arp -a` ([network-tools.md §5](network-tools.md#5-nmap-deep-dive), [§3](network-tools.md#3-arp-and-local-network-discovery)) | Red |
| T1082 | System Information Discovery | `systeminfo`, `uname -a` ([windows-red-team.md §1](windows-red-team.md#1-know-where-you-are-situational-awareness), [linux-red-team.md §1](linux-red-team.md#1-know-where-you-are)) | Red |
| T1016 | System Network Configuration Discovery | `ipconfig /all`, `ip -br a` ([windows-red-team.md §3](windows-red-team.md#3-network-enumeration), [linux-red-team.md §5](linux-red-team.md#5-network-enumeration)) | Red |
| T1083 | File and Directory Discovery | `find / -writable`, SUID/SGID search ([linux-red-team.md §4](linux-red-team.md#4-files-and-permissions-escalation-hunting)) | Red |
| T1046 | Network Service Discovery | `nmap -sV` service/version detection ([network-tools.md §5](network-tools.md#5-nmap-deep-dive)) | Red |
| T1049 | System Network Connections Discovery | `netstat -ano`, `ss -tulpn` ([windows-red-team.md §3](windows-red-team.md#3-network-enumeration), [linux-red-team.md §5](linux-red-team.md#5-network-enumeration)) | Red |
| T1033 | System Owner/User Discovery | `whoami`, `id` ([windows-red-team.md §1](windows-red-team.md#1-know-where-you-are-situational-awareness), [linux-red-team.md §1](linux-red-team.md#1-know-where-you-are)) | Red |
| T1057 | Process Discovery | `tasklist /svc`, `ps auxf` ([windows-red-team.md §4](windows-red-team.md#4-processes-and-services), [linux-red-team.md §3](linux-red-team.md#3-processes-services-and-cron)) | Red |
| T1007 | System Service Discovery | `sc query`, `systemctl list-units` ([windows-red-team.md §5](windows-red-team.md#5-scheduled-tasks-and-registry-checks-escalation), [linux-red-team.md §3](linux-red-team.md#3-processes-services-and-cron)) | Red |
| T1012 | Query Registry | `reg query` against AlwaysInstallElevated/Run keys ([windows-red-team.md §5](windows-red-team.md#5-scheduled-tasks-and-registry-checks-escalation)) | Red |
| T1518.001 | Software Discovery: Security Software Discovery | Defender status check, `Get-MpComputerStatus` ([windows-blue-team.md §5](windows-blue-team.md#5-malware-and-threat-checks)) | Blue |
| T1482 | Domain Trust Discovery | `nltest /domain_trusts` ([windows-red-team.md §6](windows-red-team.md#6-active-directory-recon-authorized-domain-environments)) | Red |
| T1135 | Network Share Discovery | `net view`, `Get-SmbShare` ([windows-red-team.md §3](windows-red-team.md#3-network-enumeration)) | Red |
| T1613 | Container and Resource Discovery | Docker socket check, `docker` group membership ([linux-red-team.md §10](linux-red-team.md#10-docker-and-container-escape-awareness-brief)) | Red |

## 11. Lateral Movement (TA0008)

| Technique ID | Technique name | How it shows up on this site | Red/Blue |
|---|---|---|---|
| T1021.001 | Remote Services: Remote Desktop Protocol | RDP reachability check ([windows-red-team.md §7](windows-red-team.md#7-remote-access-and-lateral-movement-lab-only-unless-authorized)) | Red |
| T1021.002 | Remote Services: SMB/Windows Admin Shares | `PsExec64.exe` over SMB ([windows-red-team.md §7](windows-red-team.md#7-remote-access-and-lateral-movement-lab-only-unless-authorized)) | Red |
| T1021.004 | Remote Services: SSH | SSH connections to lab/pivot hosts ([ssh-remote-access.md §5](ssh-remote-access.md#5-connecting-to-a-vm-by-platform)) | Red |
| T1021.006 | Remote Services: Windows Remote Management | `Enter-PSSession`, `Invoke-Command` over WinRM ([windows-red-team.md §7](windows-red-team.md#7-remote-access-and-lateral-movement-lab-only-unless-authorized)) | Red |
| T1570 | Lateral Tool Transfer | `scp`/`sftp`/`rsync` ([ssh-remote-access.md §7](ssh-remote-access.md#7-file-transfer-over-ssh)), SMB copy ([windows-red-team.md §3](windows-red-team.md#3-network-enumeration)) | Red |

## 12. Collection (TA0009)

| Technique ID | Technique name | How it shows up on this site | Red/Blue |
|---|---|---|---|
| T1005 | Data from Local System | Searching local files for credentials/secrets ([windows-red-team.md §5](windows-red-team.md#5-scheduled-tasks-and-registry-checks-escalation), [linux-red-team.md §2](linux-red-team.md#2-users-and-credentials)) | Red |
| T1557.001 | Adversary-in-the-Middle (also a Collection technique) | Responder capturing in-transit authentication material, concept only ([network-tools.md §14](network-tools.md#14-llmnrnbt-ns-poisoning-and-responder-concept-only)) | Red (concept) |

## 13. Command and Control (TA0011)

| Technique ID | Technique name | How it shows up on this site | Red/Blue |
|---|---|---|---|
| T1572 | Protocol Tunneling | SSH local/remote/dynamic port forwarding, `ProxyJump` ([ssh-remote-access.md §8](ssh-remote-access.md#8-ssh-port-forwarding-and-tunneling-red-team-relevant)) | Red |
| T1090 | Proxy | SSH `-D` SOCKS proxy, `socat` TCP relay ([ssh-remote-access.md §8](ssh-remote-access.md#8-ssh-port-forwarding-and-tunneling-red-team-relevant), [network-tools.md §8](network-tools.md#8-socket-relays-socat)) | Red |
| T1105 | Ingress Tool Transfer | `certutil`/BITS/`Invoke-WebRequest` downloads ([windows-red-team.md §8](windows-red-team.md#8-file-transfer-and-living-off-the-land-binaries-lolbins)), `wget`/`curl`/Python HTTP server ([linux-red-team.md §8](linux-red-team.md#8-shells-file-transfer-and-pivoting-lab-only)) | Red |

## 14. Exfiltration (TA0010)

| Technique ID | Technique name | How it shows up on this site | Red/Blue |
|---|---|---|---|
| T1041 | Exfiltration Over C2 Channel | `nc` file transfer pulling data off a target over the same channel used for access ([linux-red-team.md §8](linux-red-team.md#8-shells-file-transfer-and-pivoting-lab-only)) | Red |

## 15. Impact (TA0040)

This site has **no genuine coverage** of the Impact tactic (data destruction, ransomware-style
encryption, service/system shutdown as an attack goal) - and that's intentional. Impact techniques
like T1485 (Data Destruction) and T1489 (Service Stop) are real, verified ATT&CK entries, but nothing
on this site demonstrates them; adding rows here just to fill the table would mean citing content
that doesn't exist. If you need this tactic, go straight to
[attack.mitre.org/tactics/TA0040](https://attack.mitre.org/tactics/TA0040/).

---

## About this mapping

This page is maintained alongside the rest of the site and reflects **what's covered here**, not
the complete ATT&CK framework. As new pages and sections get added, the mapping above should grow
with them. For the full Enterprise matrix - every tactic, every technique, every sub-technique, with
groups, software, mitigations, and detections - use the official source:
**[attack.mitre.org](https://attack.mitre.org/)**.
