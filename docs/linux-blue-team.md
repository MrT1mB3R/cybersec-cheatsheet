# Linux Blue Team Commands

Commands a SOC analyst, sysadmin, or incident responder uses to **detect, investigate, and harden**
Linux servers. Most are read-only. Examples assume Debian/Ubuntu (`/var/log/auth.log`) and note
RHEL/Fedora differences (`/var/log/secure`, journald).

> Use `sudo` for log and system reads. Copy evidence before you change anything, and write down the
> time of each command.

---

## 1. Who is logged in right now

### `w`
- **What it does:** Shows logged-in users, where they logged in from, and what they are running.
- **Use case:** First look during an alert: "Is someone on this box right now?"
- **Example:**
  ```bash
  w
  ```
- **Explain:** The `FROM` column is the source IP. An unknown IP or a user you do not expect is a lead.

### `who` and `last`
- **What it does:** `who` shows current sessions; `last` shows login history from `/var/log/wtmp`.
- **Example:**
  ```bash
  last -i | head -30
  ```
- **Explain:** `-i` shows IP addresses instead of host names. `last` lists reboots too (`reboot` entries).

### Failed logins (`lastb`)
- **Example:**
  ```bash
  sudo lastb -i | head -30
  ```
- **Explain:** Reads `/var/log/btmp`. A burst of failures from one IP = brute force.

### Last login per account
- **Example:**
  ```bash
  sudo lastlog | grep -v "Never logged in"
  ```
- **Explain:** Shows the most recent login for each account. Service accounts that log in interactively are suspicious.

---

## 2. Authentication logs

### Failed SSH passwords (Debian/Ubuntu)
- **Example:**
  ```bash
  sudo grep "Failed password" /var/log/auth.log | tail -50
  ```
- **Explain:** Last 50 failed password attempts. On RHEL use `/var/log/secure`.

### Count failures by source IP (top attackers)
- **Example:**
  ```bash
  sudo grep "Failed password" /var/log/auth.log | grep -oE "from [0-9.]+" | sort | uniq -c | sort -rn | head
  ```
- **Explain:** `grep -oE` prints only the matched IP text, `sort | uniq -c` counts each one, `sort -rn` sorts by count.

### Successful SSH logins
- **Example:**
  ```bash
  sudo grep "Accepted" /var/log/auth.log | tail -30
  ```
- **Explain:** `Accepted publickey` vs `Accepted password` - password logins to servers should be rare or disabled.

### Sudo usage
- **Example:**
  ```bash
  sudo grep "sudo:" /var/log/auth.log | tail -30
  ```
- **Explain:** Shows who ran `sudo`, what command, and as which user. Look for commands run as root you cannot explain.

### `/var/log/auth.log` vs `/var/log/secure`
- **What it does:** Both files hold authentication-related events (SSH, sudo, PAM) but under different names depending on distro family.
- **Use case:** Knowing which file your distro uses avoids wasted time grepping an empty or nonexistent path during an incident.
- **Example:**
  ```bash
  test -f /var/log/auth.log && echo "Debian/Ubuntu: auth.log"; test -f /var/log/secure && echo "RHEL/Fedora: secure"
  ```
- **Explain:** Debian/Ubuntu write authentication events to `/var/log/auth.log`; RHEL/Fedora/CentOS write the same category of events to `/var/log/secure`. The grep patterns in this doc are otherwise identical between the two — just swap the path.

### Journald (systemd) - same data, any distro
- **Example:**
  ```bash
  sudo journalctl -u ssh --since "2 hours ago" --no-pager
  ```
- **Explain:** `-u ssh` shows the SSH unit; `--since` limits time; `--no-pager` prints straight to the terminal.
  On Ubuntu the service may be named `ssh`; on RHEL it is `sshd`.

### Journald by time range and priority
- **What it does:** Narrows journald output to a specific window and filters by severity, instead of scrolling through everything.
- **Use case:** During an incident you usually know roughly when something happened; combining `--since`/`--until` with a priority filter cuts a huge log down to the handful of lines that matter.
- **Example:**
  ```bash
  sudo journalctl --since "2026-12-20 14:00" --until "2026-12-20 15:00" -p err --no-pager
  ```
- **Explain:** `--since`/`--until` take a date/time string (or relative terms like `"1 hour ago"`). `-p err` shows only `err` priority and above (i.e. `err`, `crit`, `alert`, `emerg`) — use `-p warning` to widen the net.

### Following logs live
- **What it does:** Streams new journal entries as they are written, like `tail -f` for the whole system log.
- **Use case:** Watching what happens in real time while reproducing a suspicious event, or while another analyst/tester performs an action, so you can see exactly what gets logged.
- **Example:**
  ```bash
  sudo journalctl -f -u ssh
  ```
- **Explain:** `-f` follows new entries. Combine with `-u <unit>` to watch just one service instead of the entire firehose of system logs.

### Failed sudo and su attempts
- **Example:**
  ```bash
  sudo grep -E "authentication failure|incorrect password" /var/log/auth.log | tail -30
  ```
- **Explain:** `-E` extended regex with `|` as OR. Repeated failures for a normal user can mean privilege-escalation attempts.

---

## 3. Users and privileges

### UID 0 accounts (only root should have UID 0)
- **Example:**
  ```bash
  awk -F: '($3 == 0) {print $1}' /etc/passwd
  ```
- **Explain:** Any extra name here is a backdoor account. Investigate immediately.

### Accounts added or changed recently
- **Example:**
  ```bash
  sudo grep -E "useradd|usermod|passwd|groupadd" /var/log/auth.log | tail -30
  ```
- **Explain:** Shows account creation and password changes.

### Members of sudo / wheel groups
- **Example:**
  ```bash
  getent group sudo wheel
  ```
- **Explain:** Lists users who can get root. Keep this list short and known.

### Sudoers configuration review
- **Example:**
  ```bash
  sudo grep -rv "^#" /etc/sudoers /etc/sudoers.d/ | grep -v "^\s*$"
  ```
- **Explain:** Prints sudoers rules without comments and blank lines. Look for `NOPASSWD` and `ALL` rules you did not write.

### Accounts with empty password fields
- **Example:**
  ```bash
  sudo awk -F: '($2 == "") {print $1}' /etc/shadow
  ```
- **Explain:** An empty second field means no password is required for that account. Critical if it can log in.

---

## 4. Processes and open files

### Process tree (who started what)
- **Example:**
  ```bash
  ps -ef --forest
  ```
- **Explain:** Shows parent-child relationships. A web server (`apache2`, `nginx`) spawning `sh` or `bash` is a classic web shell sign.

### `ps aux --forest` (equivalent tree view)
- **What it does:** Same parent-child tree as `ps -ef --forest`, but with the BSD-style `aux` columns (percent CPU/mem shown by default).
- **Use case:** Some analysts and most online guides use the `aux` form out of habit — useful to recognize both forms mean the same thing, and `aux` surfaces CPU/mem usage in the same view.
- **Example:**
  ```bash
  ps aux --forest | less
  ```
- **Explain:** `a` all users, `u` user-oriented columns (shows `%CPU`/`%MEM`), `x` include processes with no controlling terminal, `--forest` draws the ASCII tree of parent/child relationships.

### Processes running from odd locations
- **Example:**
  ```bash
  sudo ls -l /proc/*/exe 2>/dev/null | grep -E "tmp|dev/shm|deleted"
  ```
- **Explain:** Lists processes whose executable is in `/tmp`, `/dev/shm`, or was deleted from disk (`(deleted)`).
  Attackers often run payloads from RAM or delete the file after starting it.

### Top CPU and memory consumers
- **Example:**
  ```bash
  ps -eo pid,user,%cpu,%mem,cmd --sort=-%cpu | head -15
  ```
- **Explain:** Cryptominers often show up as a single process using ~100% CPU under an unexpected user.

### Open files and sockets per process
- **Example:**
  ```bash
  sudo lsof -p 1234
  ```
- **Explain:** Shows files and network sockets used by PID 1234. Replace the number with the PID you are investigating.

### Every process with an open network connection
- **What it does:** Lists network sockets system-wide, each tagged with the owning process — a different view from checking one PID at a time.
- **Use case:** Fast way to answer "what, across the whole box, is talking to the network right now" without already knowing which PID to look at.
- **Example:**
  ```bash
  sudo lsof -i
  ```
- **Explain:** `-i` without an argument lists all Internet sockets (TCP and UDP). Each line shows the command, PID, user, and the local/remote address — scan for processes you don't recognize with an established remote connection.

### Who is connected right now (TCP)
- **Example:**
  ```bash
  sudo ss -tupn state established
  ```
- **Explain:** `-p` shows the process; `-n` numeric. Compare the remote IPs with what you expect.

---

## 5. Network and firewall

### Listening ports with the program that owns them
- **Example:**
  ```bash
  sudo ss -tulpn
  ```
- **Explain:** Any listener you cannot explain is a finding. Check `-p` output for the program path.

### `netstat -tulpn` (older equivalent of `ss`)
- **What it does:** The legacy tool for the same job as `ss -tulpn` — listening TCP/UDP ports and their owning process.
- **Use case:** `netstat` isn't installed by default on many modern minimal images (it's been superseded by `ss`), but it still appears in older runbooks, other people's notes, and some still-maintained systems — recognizing the equivalent command matters when you inherit someone else's checklist.
- **Example:**
  ```bash
  sudo netstat -tulpn
  ```
- **Explain:** Same flag meanings as `ss`: `-t` TCP, `-u` UDP, `-l` listening only, `-p` show owning process, `-n` numeric addresses/ports. If it's not installed: `sudo apt install net-tools` / `sudo dnf install net-tools`.

### Firewall rules (iptables)
- **Example:**
  ```bash
  sudo iptables -L -n -v --line-numbers
  ```
- **Explain:** `-n` numeric, `-v` packet and byte counters (counters show which rules are being used), `--line-numbers` for editing.

### Firewall rules (nftables, newer distros)
- **Example:**
  ```bash
  sudo nft list ruleset
  ```
- **Explain:** Shows the full rule set. Check default policies are `drop` for inbound.

### UFW status (Ubuntu)
- **Example:**
  ```bash
  sudo ufw status verbose
  ```
- **Explain:** Shows if the firewall is active and which ports are allowed. Default incoming should be `deny`.

### fail2ban status (brute-force mitigation)
- **What it does:** fail2ban watches logs (SSH, web auth, etc.) for repeated failures and temporarily firewalls off the offending IP. This command shows what it is currently doing.
- **Use case:** Confirms fail2ban is actually running and actively banning, and shows you which IPs are currently blocked — useful both to verify your brute-force protection is working and to see recent attacker IPs.
- **Example:**
  ```bash
  sudo fail2ban-client status sshd
  ```
- **Explain:** `status` alone lists configured "jails" (one per protected service); `status sshd` drills into the SSH jail specifically, showing currently banned IPs and total ban counts.

### Live traffic to a suspicious IP
- **Example:**
  ```bash
  sudo tcpdump -i any -nn host 203.0.113.50 -c 100
  ```
- **Explain:** `-c 100` stops after 100 packets so the capture does not run forever. Confirms current contact.

### DNS resolver configuration
- **Example:**
  ```bash
  cat /etc/resolv.conf
  ```
- **Explain:** A changed DNS server (pointing to an unknown IP) can mean an attacker is redirecting lookups.

---

## 6. Persistence hunting

### Cron jobs (all users and system)
- **Example:**
  ```bash
  sudo ls -la /var/spool/cron/crontabs/ /etc/cron.* ; sudo cat /etc/crontab
  ```
- **Explain:** Lists per-user crontabs and system cron folders. Look for jobs that download and run scripts (`curl`, `wget`, `bash -i`).

### `at` jobs (one-time scheduled tasks)
- **What it does:** Lists one-shot scheduled jobs created with `at`, a less commonly audited sibling of cron.
- **Use case:** Attackers sometimes prefer `at` over cron for persistence or delayed execution precisely because defenders check cron far more often. A job scheduled to run once, days from now, is easy to miss.
- **Example:**
  ```bash
  atq; for j in $(atq | awk '{print $1}'); do echo "--- job $j ---"; at -c "$j"; done
  ```
- **Explain:** `atq` lists queued job IDs. The loop prints the actual command each queued job will run (`at -c <job id>`) so you can review the content, not just the fact that a job exists.

### Systemd timers and unit files
- **Example:**
  ```bash
  systemctl list-timers --all
  systemctl list-unit-files --state=enabled | head -80
  ```
- **Explain:** Malicious services often sit in `/etc/systemd/system/` with a random name. Check `ExecStart` paths.

### SSH authorized keys for every user
- **Example:**
  ```bash
  sudo find /home /root -name authorized_keys -exec ls -l {} \; -exec cat {} \;
  ```
- **Explain:** Attackers add their own public key to keep access. Every key must map to a known person.

### Shell startup files (run at every login)
- **Example:**
  ```bash
  sudo grep -rE "curl|wget|nc |bash -i|/dev/tcp" /home/*/.bashrc /home/*/.profile /root/.bashrc /etc/profile* 2>/dev/null
  ```
- **Explain:** Finds download and reverse-shell patterns in login scripts.

### Preload and dynamic linker hijacks
- **Example:**
  ```bash
  cat /etc/ld.so.preload 2>/dev/null; ls -l /etc/ld.so.conf.d/
  ```
- **Explain:** A file in `ld.so.preload` injects code into every program. It should normally be empty or missing.

### `LD_PRELOAD` abuse (environment-variable form)
- **What it does:** Checks for the same preload-hijack technique, but set per-process or per-session via the `LD_PRELOAD` environment variable rather than the system-wide `/etc/ld.so.preload` file.
- **Use case:** `LD_PRELOAD` forces the dynamic linker to load an attacker's shared library before any other, letting it override standard library functions (e.g. a trojanized `read()` that hides certain output). Because it's an environment variable, it can persist quietly in a shell profile, a systemd service's `Environment=` line, or a cron job's environment rather than a single global file.
- **Example:**
  ```bash
  grep -r "LD_PRELOAD" /etc/environment /etc/profile* /home/*/.bashrc /home/*/.bash_profile /etc/systemd/system/*.service 2>/dev/null
  ```
- **Explain:** Searches the common places an `LD_PRELOAD=` assignment could be hiding. Any hit pointing to a `.so` file outside normal library paths (`/lib`, `/usr/lib`) deserves a close look — inspect it with `file` and, if available, submit its hash to a malware-analysis service.

---

## 7. Files, hashes, and integrity

### Hash a suspicious file
- **Example:**
  ```bash
  sha256sum /tmp/suspect.bin
  ```
- **Explain:** Produces a SHA-256 fingerprint to search in threat intel (for example VirusTotal).

### Check package-managed files were not changed (Debian/Ubuntu)
- **Example:**
  ```bash
  sudo debsums -c
  ```
- **Explain:** Compares installed files with the package's original checksums. Install with `sudo apt install debsums`.

### Check package-managed files were not changed (RHEL/Fedora)
- **Example:**
  ```bash
  sudo rpm -Va | head -50
  ```
- **Explain:** Lines starting with `5` mean the file's checksum changed. Review each one.

### Find SUID and SGID files and compare to a baseline
- **Example:**
  ```bash
  sudo find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null > suid-now.txt
  ```
- **Explain:** Saves the list. Diff it against an earlier list (`diff suid-before.txt suid-now.txt`) to spot new SUID files.

### File integrity monitoring (AIDE)
- **Example:**
  ```bash
  sudo aide --init
  sudo aide --check
  ```
- **Explain:** `--init` builds a baseline database; `--check` compares current files to it. Run the baseline on a clean system.

### Manual baseline comparison with `sha256sum`
- **What it does:** A lightweight, no-install alternative to AIDE: hash a set of important files now, and compare again later.
- **Use case:** On a box where you can't install AIDE (or just need a quick, scriptable check of a handful of files like binaries in `/usr/bin` or config files), this gives the same "did this change" answer with tools already on every Linux system.
- **Example:** `sha256sum /usr/bin/* /etc/passwd /etc/shadow /etc/ssh/sshd_config > baseline.sha256` (now, on a known-good system), then later: `sha256sum -c baseline.sha256 --quiet`
- **Explain:** The first run writes a `path  hash` line per file. `-c` later re-hashes each listed file and reports only (`--quiet`) the ones that no longer match — those are the files that changed.

### Rootkit scan (rkhunter)
- **Example:**
  ```bash
  sudo rkhunter --check --sk
  ```
- **Explain:** Checks for known rootkits and suspicious file properties. `--sk` skips key press prompts (useful for scripts).
  Results are hints, not proof; investigate each warning.

### Rootkit scan (chkrootkit)
- **What it does:** A second, independently-maintained rootkit scanner that checks for different known signatures and techniques than rkhunter.
- **Use case:** Running both rkhunter and chkrootkit catches more than either alone, since they maintain separate detection signatures; a hit on one with a miss on the other is still worth investigating manually.
- **Example:**
  ```bash
  sudo chkrootkit
  ```
- **Explain:** No flags needed for a standard run. Read every `INFECTED` or `Warning` line carefully — like rkhunter, some are known false positives on specific distros (check chkrootkit's own documentation for your distro's quirks).

### Checking for hidden processes
- **What it does:** Compares what `/proc` (the kernel's own process list) shows against what userspace tools like `ps` report, to catch a process hidden by a rootkit that hooks `ps`/`ls`.
- **Use case:** A kernel-level rootkit can make a malicious process invisible to `ps`, `top`, and even `ls /proc` in sophisticated cases — comparing process counts from different angles can reveal the discrepancy.
- **Example:**
  ```bash
  ps -ef | wc -l; ls -d /proc/[0-9]* | wc -l
  ```
- **Explain:** The first command counts processes as `ps` sees them; the second counts numeric directories directly under `/proc` (one per running process) without going through `ps` at all. A meaningful mismatch is a strong rootkit indicator and justifies booting a trusted rescue/live image to investigate further.

### Malware scan (ClamAV)
- **Example:**
  ```bash
  sudo clamscan -r --infected /home /tmp /var/www
  ```
- **Explain:** `-r` recursive, `--infected` prints only infected files. Update signatures first with `freshclam`.

---

## 8. Audit logs (auditd)

### Watch a critical file for changes
- **Example:**
  ```bash
  sudo auditctl -w /etc/passwd -p wa -k passwd_changes
  ```
- **Explain:** `-w` path to watch, `-p wa` log writes and attribute changes, `-k` a tag to search later.

### Search audit events by tag
- **Example:**
  ```bash
  sudo ausearch -k passwd_changes --interpret
  ```
- **Explain:** `--interpret` converts numbers (UIDs, syscalls) into readable names.

### Current audit rules
- **What it does:** Lists every rule currently loaded into the kernel's audit subsystem.
- **Use case:** Before adding new watches, check what's already being audited — duplicate or conflicting rules waste effort, and you may find useful existing watches you didn't know about.
- **Example:**
  ```bash
  sudo auditctl -l
  ```
- **Explain:** `-l` lists all active rules in the same syntax used to create them (`-w`, `-a`, etc.), so you can see exactly what's being watched and how.

### Searching login events specifically
- **What it does:** Filters audit events down to the `USER_LOGIN` record type, which auditd generates specifically for authentication attempts.
- **Use case:** A more structured alternative to grepping `/var/log/auth.log` text — audit records are field-tagged, so you get consistent, parseable output (UID, source, success/fail) regardless of the PAM module wording.
- **Example:**
  ```bash
  sudo ausearch -m USER_LOGIN --start today
  ```
- **Explain:** `-m USER_LOGIN` selects the message type. `--start today` limits results to the current day; other accepted values include `recent`, `boot`, or an explicit timestamp.

### Watch command execution by root (very useful)
- **Example:**
  ```bash
  sudo auditctl -a always,exit -F arch=b64 -S execve -F euid=0 -k root_exec
  ```
- **Explain:** Logs every program executed as root. Noisy on busy systems; tune with filters.

---

## 9. Mandatory access control: SELinux and AppArmor

### SELinux status
- **What it does:** `getenforce` shows the current SELinux mode in one word; `sestatus` gives a full status report (mode, policy loaded, mount point).
- **Use case:** SELinux (RHEL/Fedora/CentOS family) confines what a compromised process can do even with root privileges, by enforcing a mandatory policy on top of normal Unix permissions. Confirming it's actually in `Enforcing` mode (not `Permissive` or disabled) is a baseline containment check during any assessment or incident.
- **Example:**
  ```bash
  getenforce; sestatus
  ```
- **Explain:** `Enforcing` means the policy is actively blocking violations; `Permissive` means violations are only logged, not blocked (common on systems being tuned, but weak in production); `Disabled` means no protection at all.

### Temporarily changing SELinux mode (LAB / controlled change only)
- **Example:** `sudo setenforce 1` (Enforcing) or `sudo setenforce 0` (Permissive)
- **Explain:** Changes the running mode until next reboot only (edit `/etc/selinux/config` for a persistent change). Never flip a production system to `Permissive` outside a planned, approved change window — it removes a real protection layer.

### AppArmor status
- **What it does:** Shows which AppArmor profiles are loaded and whether each is in `enforce` or `complain` mode.
- **Use case:** AppArmor (Debian/Ubuntu's equivalent of SELinux) confines individual applications (e.g. `nginx`, `mysqld`) to a profile of allowed file/network/capability access. `aa-status` tells you which services actually have a profile loaded and enforced versus running unconfined.
- **Example:**
  ```bash
  sudo aa-status
  ```
- **Explain:** Profiles listed under "profiles are in enforce mode" are actively restricting that binary; under "complain mode" they only log violations; anything security-sensitive running with no profile at all ("processes with no AppArmor profile loaded") has no MAC confinement.

### Why containment matters, and turning denials into policy (`audit2allow`)
- **What it does:** `audit2allow` reads SELinux denial log entries and generates the policy rule(s) needed to permit that exact behavior.
- **Use case:** When a legitimate application is being blocked by SELinux (visible as `AVC denied` messages in the audit log), `audit2allow` helps build a precise, minimal policy exception instead of disabling SELinux entirely to "make the error go away" — which is a common but harmful shortcut that removes containment system-wide.
- **Example:**
  ```bash
  sudo ausearch -m avc -ts recent | audit2allow -M mypolicy
  ```
- **Explain:** `ausearch -m avc` pulls recent SELinux denial events; piping into `audit2allow -M mypolicy` generates a loadable policy module named `mypolicy` (apply it with `semodule -i mypolicy.pp` after reviewing exactly what it permits — never load a generated policy blindly).

---

## 10. Incident first-response steps on Linux

> The goal of first response is to stop ongoing damage **without destroying evidence**. Decide your
> approach before touching the keyboard further, and document every action with a timestamp.

### Deciding whether to isolate at the network or power level
- **What it does:** Weighs two containment options: taking the network interface down (keeps the machine running, process memory intact, but immediately cuts the attacker's access) versus a full shutdown (freezes disk state perfectly, but destroys volatile evidence like RAM contents and live network state, and alerts a sufficiently aware attacker).
- **Use case:** For most incidents on a server you can still control, taking the interface down (or isolating it at the switch/firewall level) is preferable: it stops the bleeding while preserving memory for forensic capture. A full power-off is reserved for cases where you believe disk-wiping malware is actively running, or when a live network connection to the attacker is actively worsening the incident and you have no other way to cut it.
- **Example (soft isolation — preferred default):**
  ```bash
  sudo ip link set eth0 down
  ```
- **Explain:** This drops network connectivity on `eth0` only; the OS, running processes, and RAM contents remain exactly as they were, so you can still collect volatile evidence locally (console/out-of-band access permitting). Prefer isolating at a firewall or switch port when possible, since it's reversible without touching the host at all.

### Preserving volatile evidence before you do anything destructive
- **What it does:** Captures the state of things that disappear the moment the machine is rebooted or powered off: running processes, open network connections, and logged-in users.
- **Use case:** This is the step people skip when they panic and reboot first — once you do, the process list, open sockets, and in-memory-only artifacts (a fileless payload, decrypted strings, an attacker's still-open shell) are gone for good.
- **Example:**
  ```bash
  mkdir -p /root/ir-$(date +%F) && cd /root/ir-$(date +%F)
  ps -ef --forest > processes.txt
  sudo ss -tupn > connections.txt
  w > logged_in.txt
  sudo lsof > open_files.txt 2>/dev/null
  ```
- **Explain:** Each command's output is redirected to its own file in a dated folder so nothing is lost before you decide the next step. Capture this **before** running `setenforce`, restarting services, or rebooting — any of those can change or lose this state.

### A note on memory acquisition
- **What it does:** A full RAM capture (e.g. with `avml` or `LiME`) preserves far more than the snapshots above — including malware that only ever exists in memory and never touches disk.
- **Use case:** For anything beyond a routine incident — suspected APT activity, fileless malware, or when the finding may support legal action — a full memory dump is worth the extra effort and should be done before any reboot.
- **Example:**
  ```bash
  sudo ./avml /root/ir-capture/memory.lime
  ```
- **Explain:** This is conceptual guidance, not a full walkthrough: memory acquisition tools must be chosen and tested against your specific kernel version in advance (ideally pre-staged on critical hosts), since a tool that doesn't match the running kernel can fail or, worse, crash the host.

---

## 11. Hardening checks (read-only first)

### SSH configuration
- **Example:**
  ```bash
  sudo sshd -T | grep -E "permitrootlogin|passwordauthentication|port"
  ```
- **Explain:** `sshd -T` prints the effective config. Want `permitrootlogin no` and `passwordauthentication no` on servers with keys.

### Password policy
- **Example:**
  ```bash
  grep -E "^PASS_(MAX|MIN)_DAYS" /etc/login.defs
  ```
- **Explain:** Shows password aging defaults. Adjust to your organization's standard.

### Pending updates (Debian/Ubuntu)
- **Example:**
  ```bash
  apt list --upgradable 2>/dev/null | grep -i security
  ```
- **Explain:** Lists pending security updates. Patch these first.

### Pending updates (RHEL/CentOS vs Fedora)
- **What it does:** The equivalent "what needs patching" check on the RPM-based side — `yum` on older RHEL/CentOS, `dnf` on Fedora and newer RHEL.
- **Use case:** Knowing both commands (and that they report the same kind of information as `apt list --upgradable`) avoids confusion when managing a mixed Debian/RHEL fleet.
- **Example:** `sudo yum check-update` (or, on newer systems: `sudo dnf check-update`)
- **Explain:** Lists packages with available updates without installing anything. Exit code `100` (not an error) specifically means "updates are available" — useful to know when scripting around this command.

### Unattended/automatic security updates
- **What it does:** `unattended-upgrades` (Debian/Ubuntu) and `dnf-automatic` (RHEL/Fedora) are services that apply security patches automatically on a schedule, without a human running `apt upgrade` by hand.
- **Use case:** Checking whether automatic patching is enabled tells you whether a host's current patch level reflects "nobody's patched this in months" risk or an actively maintained baseline — a key piece of context before concluding a missing patch is a process failure versus a one-off gap.
- **Example:**
  ```bash
  cat /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null; systemctl is-enabled unattended-upgrades 2>/dev/null
  ```
- **Explain:** The config file shows whether the feature is turned on (`APT::Periodic::Unattended-Upgrade "1";`); `systemctl is-enabled` confirms the underlying service/timer is actually active. Automatic patching is a good default for security updates, but should still be paired with monitoring — it can silently fail (e.g. a broken mirror) without anyone noticing.

### Open kernel-level protections
- **Example:**
  ```bash
  sysctl net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects kernel.randomize_va_space
  ```
- **Explain:** `ip_forward=0` unless the box is a router; `accept_redirects=0` on servers; `randomize_va_space=2` (ASLR on).

---

## 12. Quick triage playbook (suspicious server)

1. `w` and `last -i | head` - who is in or was in?
2. `sudo ss -tupn` - what is connected out?
3. `ps -ef --forest` - what is running and from where?
4. Section 6 - check cron, `at` jobs, timers, and authorized_keys.
5. `sudo find /etc /usr/bin -mtime -7 -type f` - what changed?
6. Section 9 - confirm SELinux/AppArmor is still enforcing, not quietly disabled.
7. Collect evidence before reboot (see Section 10 for the reasoning behind this order):
   ```bash
   mkdir -p /root/ir && cd /root/ir
   sudo cp /var/log/auth.log* . 2>/dev/null
   sudo ss -tupn > ss.txt; sudo ps -ef --forest > ps.txt
   sudo tar czf evidence-$(hostname)-$(date +%F).tgz /root/ir
   ```
   - `mkdir -p` makes the folder; `$(date +%F)` puts today's date in the file name.
   - Copy the `.tgz` off the box and hash it with `sha256sum`.

---

## 13. Intrusion detection basics

> This section is conceptual, to let a beginner recognize and read these tools when they encounter
> them — not a full deployment or rule-writing guide.

### What a network IDS does, conceptually (Suricata / Snort)
- **What it does:** A network intrusion detection system (NIDS) like Suricata or Snort sits somewhere it can see network traffic — typically on a SPAN/mirror port on a switch, a network tap, or inline on a gateway — and compares that traffic against a set of rules (signatures) describing known-bad patterns. When traffic matches a rule, it generates an alert (IDS mode) or, if deployed inline, can drop the packet (IPS mode).
- **Use case:** Catching known attack patterns — exploit payloads, scanning behavior, malware command-and-control traffic, policy violations (e.g. plaintext Telnet) — as they cross the wire, independent of what any single host's own logs show.
- **Example (checking Suricata is running and alerting):**
  ```bash
  sudo systemctl status suricata
  sudo tail -f /var/log/suricata/fast.log
  ```
- **Explain:** `fast.log` is Suricata's simple one-line-per-alert log; `eve.json` (in the same directory) holds the same alerts as structured JSON, which is what you'd feed into a SIEM.

### Reading a sample rule format (not a full ruleset)
- **What it does:** Both Suricata and Snort use the same core rule syntax. A single rule describes one pattern to match and what to do about it.
- **Use case:** Being able to read one rule line by line is enough to understand what any given alert actually detected, even without writing your own rules.
- **Example:**
  ```
  alert tcp any any -> $HOME_NET 22 (msg:"SSH brute force attempt"; flow:to_server; threshold:type threshold, track by_src, count 5, seconds 60; sid:1000001; rev:1;)
  ```
- **Explain, piece by piece:**
  - `alert` — the action: generate an alert (an IPS rule might use `drop` instead).
  - `tcp any any -> $HOME_NET 22` — the traffic to match: TCP, from any address/port, to the protected network (`$HOME_NET`, defined elsewhere in the config) on port 22 (SSH).
  - `msg:"..."` — the human-readable description shown in the alert.
  - `threshold:...` — fires only after 5 matches from the same source within 60 seconds, so a single connection attempt doesn't trigger noise.
  - `sid:1000001; rev:1;` — a unique rule ID and revision number, required on every rule.

---

## 14. osquery concept

### What osquery is, and one example query
- **What it does:** osquery exposes a running system's state — processes, open sockets, installed packages, scheduled tasks, logged-in users, and much more — as queryable SQL tables, instead of you having to remember a different command and output format for each kind of state.
- **Use case:** Especially valuable for fleet-wide triage: the same SQL query can run against one laptop or against thousands of enrolled hosts through a fleet manager (e.g. Fleet, osquery's own `osqueryd` with a TLS/remote config), giving a consistent, structured answer across the whole estate instead of SSHing into each box individually.
- **Example:**
  ```bash
  osqueryi "SELECT pid, port, address, protocol FROM listening_ports;"
  ```
- **Explain:** `osqueryi` is the interactive shell (good for ad hoc checks on one box); `osqueryd` is the long-running daemon used for fleet deployment and scheduled queries. The `listening_ports` table answers the same question as `ss -tulpn`, but as structured rows you can filter, join against other tables (like `processes`), or ship off-box for aggregation.

---

## 15. PAM hardening

### `pam_faillock` lockout concept
- **What it does:** `pam_faillock` is a PAM module that tracks consecutive failed authentication attempts per user and temporarily locks the account out after a configured threshold, independent of any network-level tool.
- **Use case:** A complement to `fail2ban`: `fail2ban` blocks an **IP address** after too many failures (useful against a remote brute-forcer), while `pam_faillock` locks the **account** itself regardless of source IP or which service (SSH, console login, `su`) the attempt came through — covering local and distributed brute-force attempts that `fail2ban`'s IP-based view would miss.
- **Example (checking current config):**
  ```bash
  sudo grep -r "pam_faillock" /etc/pam.d/
  ```
- **Explain:** PAM (Pluggable Authentication Modules) configuration files live in `/etc/pam.d/`, one file per service (e.g. `/etc/pam.d/sshd`, `/etc/pam.d/system-auth` or `/etc/pam.d/common-auth` depending on distro). A typical hardening change adds `pam_faillock` lines with `deny=5 unlock_time=900` (lock after 5 failures, auto-unlock after 900 seconds) to the relevant file — review distro-specific documentation before editing, since getting PAM config wrong can lock out all logins, including your own.

---

## 16. Centralized logging

### rsyslog forwarding basics
- **What it does:** `rsyslog` (the syslog daemon on most Linux distros) can be configured to forward log messages to a remote syslog server in addition to, or instead of, writing them only locally.
- **Use case:** Local logs can be tampered with or deleted outright by an attacker who gains root — once that happens, the local copy of `/var/log/auth.log` or the journal is no longer trustworthy evidence. Forwarding a copy to a remote, access-controlled log server as events happen means an attacker would need to compromise that second system too in order to erase the trail.
- **Example (minimal forwarding rule):**
  ```bash
  echo "*.* @@logserver.internal:514" | sudo tee -a /etc/rsyslog.d/50-forward.conf && sudo systemctl restart rsyslog
  ```
- **Explain:** `*.*` matches all facilities and severities. A single `@` prefix sends over UDP; `@@` (as used here) sends over TCP, which is more reliable for a security-relevant log stream. `514` is the conventional syslog port — confirm the actual port and whether TLS is expected on your receiving log server before using this in production.

---

## 17. YARA basics

### What YARA is
- **What it does:** YARA is a pattern-matching tool built specifically for identifying and classifying files — most often malware — by writing rules that describe characteristics of a file (text strings, byte sequences, file size, combinations of conditions) rather than relying on a single hash.
- **Use case:** A hash match only catches a file you've seen byte-for-byte before; a YARA rule can catch an entire malware family or a reused technique even across variants with different hashes, which is why threat-intel feeds and EDR products ship YARA rules alongside IOC hash lists.

### A tiny example rule, explained line by line
- **Example:**
  ```
  rule Suspicious_Base64_Shell
  {
      strings:
          $a = "bash -i >& /dev/tcp"
          $b = { 2F 62 69 6E 2F 73 68 }
      condition:
          any of them
  }
  ```
- **Explain, piece by piece:**
  - `rule Suspicious_Base64_Shell` — names the rule; this name is what shows up when it matches.
  - `strings:` — begins the list of patterns to look for.
  - `$a = "..."` — a plain text string pattern (here, the reverse-shell one-liner from the red-team reference's shells section).
  - `$b = { 2F 62 69 6E 2F 73 68 }` — a raw hex byte pattern (this particular sequence decodes to the ASCII text `/bin/sh`), useful for matching binary content that isn't a clean text string.
  - `condition:` — the logic that decides whether the rule matches.
  - `any of them` — matches if either `$a` or `$b` is found anywhere in the scanned file; conditions can be far more elaborate (counts, offsets, boolean combinations, file size checks).

### Running YARA from the command line
- **Example:**
  ```bash
  yara suspicious.yar /tmp/suspect.bin
  ```
- **Explain:** The first argument is the rule file, the second is the file (or directory, with `-r` for recursive) to scan. YARA prints the matching rule name followed by the file path for each hit; no output means no rule matched.

---

## 18. Kubernetes and container blue-team awareness (brief)

> This is a short pointer for when an in-scope environment includes containers or a Kubernetes
> cluster — it complements the equivalent brief red-team Kubernetes awareness notes in
> `linux-red-team.md`, not a full container security guide.

### Checking for privileged pods
- **What it does:** Queries the Kubernetes API for pods running with `privileged: true` in their security context — a setting that gives the container most of the same access to the host as a process running directly on it.
- **Use case:** A privileged pod (or one with a sensitive `hostPath` mount) is one of the most common ways a single compromised container turns into full node or cluster compromise. Auditing for these should be a routine part of hardening any cluster you are responsible for defending.
- **Example:**
  ```bash
  kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.spec.containers[*].securityContext.privileged}{"\n"}{end}'
  ```
- **Explain:** `-A` checks every namespace. The `jsonpath` expression walks each pod's containers and prints the pod name alongside each container's `privileged` flag, so you can scan the output for `true` without reading full pod specs one at a time.

### Why `--privileged` and `hostPath` mounts are risks to audit
- **What it does (conceptually):** `--privileged` (or the equivalent `securityContext.privileged: true`) disables most of the container isolation a container runtime normally provides, including most capability restrictions and device access controls. A `hostPath` volume mount gives a container direct read/write access to a path on the underlying node's filesystem.
- **Use case:** Either setting, on its own, can let a compromised container escape to the host — a privileged container can typically access host devices and kernel interfaces directly, while a writable `hostPath` mount of something like `/` or `/etc` lets a container modify the host filesystem it's supposed to be isolated from. Neither should be present without a specific, documented operational reason, and both are standard checks in a cluster hardening review.
