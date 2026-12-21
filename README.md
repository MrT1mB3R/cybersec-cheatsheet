# Cybersecurity Command Notes (Red Team & Blue Team)

A beginner-friendly reference of commands for **Windows** and **Linux**, split into
**Red Team** (attacking / testing, to find weaknesses) and **Blue Team** (defending /
detecting / responding).

Every command has:

- **What it does** - plain-English explanation
- **Use case** - when you would reach for it on the job
- **Example** - a realistic command you can copy
- **Explain** - what each part of the example means

---

## Read this first (important)

> **Only run offensive commands on systems you own or have written permission to test.**
> Unauthorized access is illegal in almost every country. Keep your work inside a lab
> (for example a VM you built), an approved penetration-test scope, or a bug-bounty
> program's rules.

Also:

- Commands marked **LAB ONLY** are for practice environments. Do not run them on production or
  client systems without a signed scope of work.
- Commands can change between OS versions. When in doubt, check `man <command>` (Linux),
  `Get-Help <cmdlet> -Full` (PowerShell), or `<command> /?` (cmd).
- Blue-team commands are read-only unless marked otherwise. Read-only commands are safe to try.

---

## Quick glossary (for beginners)

| Term | Meaning |
|------|---------|
| **Red team** | People who simulate attackers to test defenses (pentesters, bug hunters). |
| **Blue team** | People who defend, monitor, and respond to attacks (SOC analysts, incident responders). |
| **Purple team** | Red and blue working together to improve detection. |
| **Shell** | A text window where you type commands. Windows: PowerShell or cmd. Linux: bash. |
| **Admin / root / sudo** | Highest privilege. On Windows, "Run as administrator". On Linux, `root` or `sudo`. |
| **Port** | A numbered door on a computer (for example 22 = SSH, 80 = HTTP, 443 = HTTPS, 3389 = RDP). |
| **Service** | A program running in the background that listens on a port. |
| **Log** | A record of events (logins, process starts, errors). Most detection is log analysis. |
| **IOC** | Indicator of Compromise: a bad IP, file hash, domain, or username seen in an attack. |
| **Persistence** | How an attacker keeps access after a reboot (scheduled task, service, cron job). |
| **Lateral movement** | Moving from one machine to another inside the network. |
| **Enumeration** | Gathering information about a system: users, shares, services, software. |
| **Hash** | A fingerprint of a file or password. Same file = same hash. Used to verify files and spot known-bad files. |
| **CVE** | A public ID for a known vulnerability, for example CVE-2021-44228 (Log4Shell). |
| **Privilege escalation** | Going from a normal user to admin/root. |
| **Hypervisor** | Software that creates and runs virtual machines (Hyper-V, VirtualBox, VMware, KVM). |
| **Host-only / Internal network** | A virtual network that cannot reach the real LAN or internet - how you safely isolate a lab. |
| **Snapshot / checkpoint** | A saved VM state you can instantly revert to - essential before testing malware or exploits. |
| **Container** | A lightweight, OS-level isolated environment (Docker) - faster than a VM but shares the host kernel, so it's weaker isolation. |

---

## Table of contents

| File | What is inside |
|------|----------------|
| [network-tools.md](docs/network-tools.md) | Cross-platform networking: nmap, masscan, netcat, socat, tcpdump, tshark, DNS, VPN, TLS, fuzzing, Responder concept |
| [osint-threat-intel.md](docs/osint-threat-intel.md) | theHarvester, Shodan, crt.sh, VirusTotal, Have I Been Pwned, recon-ng, Google dorking |
| [ssh-remote-access.md](docs/ssh-remote-access.md) | SSH server setup, keys, connecting to every lab VM type, tunneling/pivoting, hardening |
| [windows-red-team.md](docs/windows-red-team.md) | Windows enumeration, AD recon, Kerberos concepts, credential hygiene, PowerShell offense, LOLBins, WMI (authorized use) |
| [windows-blue-team.md](docs/windows-blue-team.md) | Windows event logs, Sysmon, PowerShell logging, persistence hunting, BitLocker, WEF, Credential Guard, ASR |
| [linux-red-team.md](docs/linux-red-team.md) | Linux enumeration, SUID/SGID/capabilities, sudo -l, SMB/LDAP/SNMP enum, web recon, shells, password cracking |
| [linux-blue-team.md](docs/linux-blue-team.md) | Linux logs, auditd, SELinux/AppArmor, fail2ban, IDS basics, osquery, YARA, incident first response |
| [web-appsec-testing.md](docs/web-appsec-testing.md) | Burp/ZAP workflow, SQLMap, XSS, API/IDOR testing, JWT, CSRF, secrets scanning (gitleaks/trufflehog) |
| [cloud-security.md](docs/cloud-security.md) | AWS/Azure/GCP CLI enumeration, common misconfigurations, ScoutSuite/Prowler, cloud audit logs |
| [wireless-security.md](docs/wireless-security.md) | aircrack-ng suite, WPA handshake capture/cracking, WPS, evil twin concept, wireless IDS |
| [exploitation-frameworks.md](docs/exploitation-frameworks.md) | Metasploit, msfvenom, Impacket, CrackMapExec, Hydra, BloodHound - authorized engagement tooling |
| [digital-forensics.md](docs/digital-forensics.md) | Chain of custody, disk/memory imaging, Volatility 3, timeline analysis, Windows/Linux artifacts |
| [malware-analysis-basics.md](docs/malware-analysis-basics.md) | Static analysis (strings, PE headers), sandboxed dynamic analysis, automated sandboxes, YARA |
| [siem-log-analysis.md](docs/siem-log-analysis.md) | Splunk SPL, ELK/KQL, Sigma rules, log correlation, free home-lab SIEM options |
| [mitre-attack-mapping.md](docs/mitre-attack-mapping.md) | Every command above mapped to its real, verified MITRE ATT&CK tactic/technique ID |
| [hyper-v.md](docs/hyper-v.md) | Microsoft Hyper-V: VM creation, virtual switches, checkpoints, nested virtualization, lab isolation |
| [virtualbox.md](docs/virtualbox.md) | Oracle VirtualBox: VBoxManage CLI, networking modes, snapshots, cloning, OVA import/export |
| [vmware.md](docs/vmware.md) | VMware Workstation/Player and ESXi basics: vmrun, networking modes, snapshots, nested virtualization |
| [docker.md](docs/docker.md) | Docker for security labs: running tool/vulnerable-app containers, networking, Compose, container isolation caveats |
| [other-virtualization.md](docs/other-virtualization.md) | WSL2, QEMU/KVM, and Proxmox VE basics for a home lab |

---

## Beginner workflow

**Red team (pentest), simplified:**

1. **Recon** - find what exists (network scan, DNS, web directories).
2. **Enumerate** - learn details of each service and host (users, versions, shares).
3. **Find weaknesses** - outdated software, weak passwords, misconfigurations.
4. **Exploit (in scope only)** - prove the weakness is real, safely.
5. **Escalate and move** - check what an attacker could reach next.
6. **Report** - write what you found, the evidence, and how to fix it.

**Blue team (SOC / incident response), simplified:**

1. **Detect** - alerts from logs, EDR, or the SIEM.
2. **Triage** - is it real? Who, what, where, when?
3. **Contain** - isolate the host, block the IP, disable the account.
4. **Investigate** - check logins, processes, persistence, network connections.
5. **Eradicate and recover** - remove the attacker's tools and persistence, patch the hole.
6. **Lessons learned** - improve detection and hardening.

---

## Build a lab before you touch anything else

Every command on this site is meant to be practiced in a lab you control, not on a system you
don't own. Pick a hypervisor and build an isolated attacker/victim pair:

| Platform | Guide | Best for |
|----------|-------|----------|
| Hyper-V | [hyper-v.md](docs/hyper-v.md) | Already built into Windows 10/11 Pro - no extra install |
| VirtualBox | [virtualbox.md](docs/virtualbox.md) | Free, cross-platform, easiest networking-mode story |
| VMware | [vmware.md](docs/vmware.md) | Workstation/Player for desktop labs, ESXi for a small server-style lab |
| Docker | [docker.md](docs/docker.md) | Fast, disposable tool/vulnerable-app containers (weaker isolation than a VM) |
| WSL2 / QEMU-KVM / Proxmox | [other-virtualization.md](docs/other-virtualization.md) | Linux-host hypervisors and a centralized multi-VM lab server |

The one setting that matters most across all of them: put your attacker and victim VMs on a
**Host-only / Internal / Private** virtual network, never Bridged, so nothing can reach your real
LAN or the internet by accident. Take a **snapshot** before you run anything offensive so you can
always roll back.

## Tips for learning safely

- Practice in your own lab: VirtualBox, VMware, or Hyper-V with a Kali (attacker) VM, a Windows
  VM, and an Ubuntu VM. Microsoft offers free Windows evaluation VMs.
- Legal practice targets: TryHackMe, Hack The Box, PortSwigger Web Security Academy, OverTheWire
  (Bandit), and DVWA (run locally, ideally in a container - see [docker.md](docs/docker.md)).
- Keep a notes entry for every lab: the command, the output, and what you learned.
- Read the output. A tool only gives you data; the skill is in interpreting it.
