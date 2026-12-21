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

---

## Table of contents

| File | What is inside |
|------|----------------|
| [docs/network-tools.md](docs/network-tools.md) | Cross-platform networking: nmap, netcat, tcpdump, tshark, curl, DNS, TLS checks |
| [docs/windows-red-team.md](docs/windows-red-team.md) | Windows enumeration, AD recon, privilege checks, lateral movement (authorized use) |
| [docs/windows-blue-team.md](docs/windows-blue-team.md) | Windows event logs, persistence hunting, network triage, hardening checks |
| [docs/linux-red-team.md](docs/linux-red-team.md) | Linux enumeration, SUID/sudo checks, web recon, file transfer, shells |
| [docs/linux-blue-team.md](docs/linux-blue-team.md) | Linux logs, auth failures, persistence hunting, integrity checks, firewall |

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

## Tips for learning safely

- Practice in your own lab: VirtualBox or VMware with a Kali (attacker) VM, a Windows VM, and an
  Ubuntu VM. Microsoft offers free Windows evaluation VMs.
- Legal practice targets: TryHackMe, Hack The Box, PortSwigger Web Security Academy, OverTheWire
  (Bandit), and DVWA (run locally).
- Keep a notes entry for every lab: the command, the output, and what you learned.
- Read the output. A tool only gives you data; the skill is in interpreting it.
