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
- **Example:** `w`
- **Explain:** The `FROM` column is the source IP. An unknown IP or a user you do not expect is a lead.

### `who` and `last`
- **What it does:** `who` shows current sessions; `last` shows login history from `/var/log/wtmp`.
- **Example:** `last -i | head -30`
- **Explain:** `-i` shows IP addresses instead of host names. `last` lists reboots too (`reboot` entries).

### Failed logins (`lastb`)
- **Example:** `sudo lastb -i | head -30`
- **Explain:** Reads `/var/log/btmp`. A burst of failures from one IP = brute force.

### Last login per account
- **Example:** `sudo lastlog | grep -v "Never logged in"`
- **Explain:** Shows the most recent login for each account. Service accounts that log in interactively are suspicious.

---

## 2. Authentication logs

### Failed SSH passwords (Debian/Ubuntu)
- **Example:** `sudo grep "Failed password" /var/log/auth.log | tail -50`
- **Explain:** Last 50 failed password attempts. On RHEL use `/var/log/secure`.

### Count failures by source IP (top attackers)
- **Example:** `sudo grep "Failed password" /var/log/auth.log | grep -oE "from [0-9.]+" | sort | uniq -c | sort -rn | head`
- **Explain:** `grep -oE` prints only the matched IP text, `sort | uniq -c` counts each one, `sort -rn` sorts by count.

### Successful SSH logins
- **Example:** `sudo grep "Accepted" /var/log/auth.log | tail -30`
- **Explain:** `Accepted publickey` vs `Accepted password` - password logins to servers should be rare or disabled.

### Sudo usage
- **Example:** `sudo grep "sudo:" /var/log/auth.log | tail -30`
- **Explain:** Shows who ran `sudo`, what command, and as which user. Look for commands run as root you cannot explain.

### Journald (systemd) - same data, any distro
- **Example:** `sudo journalctl -u ssh --since "2 hours ago" --no-pager`
- **Explain:** `-u ssh` shows the SSH unit; `--since` limits time; `--no-pager` prints straight to the terminal.
  On Ubuntu the service may be named `ssh`; on RHEL it is `sshd`.

### Failed sudo and su attempts
- **Example:** `sudo grep -E "authentication failure|incorrect password" /var/log/auth.log | tail -30`
- **Explain:** `-E` extended regex with `|` as OR. Repeated failures for a normal user can mean privilege-escalation attempts.

---

## 3. Users and privileges

### UID 0 accounts (only root should have UID 0)
- **Example:** `awk -F: '($3 == 0) {print $1}' /etc/passwd`
- **Explain:** Any extra name here is a backdoor account. Investigate immediately.

### Accounts added or changed recently
- **Example:** `sudo grep -E "useradd|usermod|passwd|groupadd" /var/log/auth.log | tail -30`
- **Explain:** Shows account creation and password changes.

### Members of sudo / wheel groups
- **Example:** `getent group sudo wheel`
- **Explain:** Lists users who can get root. Keep this list short and known.

### Sudoers configuration review
- **Example:** `sudo grep -rv "^#" /etc/sudoers /etc/sudoers.d/ | grep -v "^\s*$"`
- **Explain:** Prints sudoers rules without comments and blank lines. Look for `NOPASSWD` and `ALL` rules you did not write.

### Accounts with empty password fields
- **Example:** `sudo awk -F: '($2 == "") {print $1}' /etc/shadow`
- **Explain:** An empty second field means no password is required for that account. Critical if it can log in.

---

## 4. Processes and open files

### Process tree (who started what)
- **Example:** `ps -ef --forest`
- **Explain:** Shows parent-child relationships. A web server (`apache2`, `nginx`) spawning `sh` or `bash` is a classic web shell sign.

### Processes running from odd locations
- **Example:** `sudo ls -l /proc/*/exe 2>/dev/null | grep -E "tmp|dev/shm|deleted"`
- **Explain:** Lists processes whose executable is in `/tmp`, `/dev/shm`, or was deleted from disk (`(deleted)`).
  Attackers often run payloads from RAM or delete the file after starting it.

### Top CPU and memory consumers
- **Example:** `ps -eo pid,user,%cpu,%mem,cmd --sort=-%cpu | head -15`
- **Explain:** Cryptominers often show up as a single process using ~100% CPU under an unexpected user.

### Open files and sockets per process
- **Example:** `sudo lsof -p 1234`
- **Explain:** Shows files and network sockets used by PID 1234. Replace the number with the PID you are investigating.

### Who is connected right now (TCP)
- **Example:** `sudo ss -tupn state established`
- **Explain:** `-p` shows the process; `-n` numeric. Compare the remote IPs with what you expect.

---

## 5. Network and firewall

### Listening ports with the program that owns them
- **Example:** `sudo ss -tulpn`
- **Explain:** Any listener you cannot explain is a finding. Check `-p` output for the program path.

### Firewall rules (iptables)
- **Example:** `sudo iptables -L -n -v --line-numbers`
- **Explain:** `-n` numeric, `-v` packet and byte counters (counters show which rules are being used), `--line-numbers` for editing.

### Firewall rules (nftables, newer distros)
- **Example:** `sudo nft list ruleset`
- **Explain:** Shows the full rule set. Check default policies are `drop` for inbound.

### UFW status (Ubuntu)
- **Example:** `sudo ufw status verbose`
- **Explain:** Shows if the firewall is active and which ports are allowed. Default incoming should be `deny`.

### Live traffic to a suspicious IP
- **Example:** `sudo tcpdump -i any -nn host 203.0.113.50 -c 100`
- **Explain:** `-c 100` stops after 100 packets so the capture does not run forever. Confirms current contact.

### DNS resolver configuration
- **Example:** `cat /etc/resolv.conf`
- **Explain:** A changed DNS server (pointing to an unknown IP) can mean an attacker is redirecting lookups.

---

## 6. Persistence hunting

### Cron jobs (all users and system)
- **Example:** `sudo ls -la /var/spool/cron/crontabs/ /etc/cron.* ; sudo cat /etc/crontab`
- **Explain:** Lists per-user crontabs and system cron folders. Look for jobs that download and run scripts (`curl`, `wget`, `bash -i`).

### Systemd timers and unit files
- **Example:** `systemctl list-timers --all` and `systemctl list-unit-files --state=enabled | head -80`
- **Explain:** Malicious services often sit in `/etc/systemd/system/` with a random name. Check `ExecStart` paths.

### Recently modified system files
- **Example:** `sudo find /etc /usr/local/bin /usr/bin -mtime -7 -type f 2>/dev/null | head -50`
- **Explain:** `-mtime -7` = modified in the last 7 days. Recent changes to `/etc` or `/usr/bin` need explanation.

### SSH authorized keys for every user
- **Example:** `sudo find /home /root -name authorized_keys -exec ls -l {} \; -exec cat {} \;`
- **Explain:** Attackers add their own public key to keep access. Every key must map to a known person.

### Shell startup files (run at every login)
- **Example:** `sudo grep -rE "curl|wget|nc |bash -i|/dev/tcp" /home/*/.bashrc /home/*/.profile /root/.bashrc /etc/profile* 2>/dev/null`
- **Explain:** Finds download and reverse-shell patterns in login scripts.

### Preload and dynamic linker hijacks
- **Example:** `cat /etc/ld.so.preload 2>/dev/null; ls -l /etc/ld.so.conf.d/`
- **Explain:** A file in `ld.so.preload` injects code into every program. It should normally be empty or missing.

---

## 7. Files, hashes, and integrity

### Hash a suspicious file
- **Example:** `sha256sum /tmp/suspect.bin`
- **Explain:** Produces a SHA-256 fingerprint to search in threat intel (for example VirusTotal).

### Check package-managed files were not changed (Debian/Ubuntu)
- **Example:** `sudo debsums -c`
- **Explain:** Compares installed files with the package's original checksums. Install with `sudo apt install debsums`.

### Check package-managed files were not changed (RHEL/Fedora)
- **Example:** `sudo rpm -Va | head -50`
- **Explain:** Lines starting with `5` mean the file's checksum changed. Review each one.

### Find SUID and SGID files and compare to a baseline
- **Example:** `sudo find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null > suid-now.txt`
- **Explain:** Saves the list. Diff it against an earlier list (`diff suid-before.txt suid-now.txt`) to spot new SUID files.

### File integrity monitoring (AIDE)
- **Example:** `sudo aide --init` then `sudo aide --check`
- **Explain:** `--init` builds a baseline database; `--check` compares current files to it. Run the baseline on a clean system.

### Rootkit scan
- **Example:** `sudo rkhunter --check --sk`
- **Explain:** Checks for known rootkits and suspicious file properties. `--sk` skips key press prompts (useful for scripts).
  Results are hints, not proof; investigate each warning.

### Malware scan (ClamAV)
- **Example:** `sudo clamscan -r --infected /home /tmp /var/www`
- **Explain:** `-r` recursive, `--infected` prints only infected files. Update signatures first with `freshclam`.

---

## 8. Audit logs (auditd)

### Watch a critical file for changes
- **Example:** `sudo auditctl -w /etc/passwd -p wa -k passwd_changes`
- **Explain:** `-w` path to watch, `-p wa` log writes and attribute changes, `-k` a tag to search later.

### Search audit events by tag
- **Example:** `sudo ausearch -k passwd_changes --interpret`
- **Explain:** `--interpret` converts numbers (UIDs, syscalls) into readable names.

### Watch command execution by root (very useful)
- **Example:** `sudo auditctl -a always,exit -F arch=b64 -S execve -F euid=0 -k root_exec`
- **Explain:** Logs every program executed as root. Noisy on busy systems; tune with filters.

---

## 9. Hardening checks (read-only first)

### SSH configuration
- **Example:** `sudo sshd -T | grep -E "permitrootlogin|passwordauthentication|port"`
- **Explain:** `sshd -T` prints the effective config. Want `permitrootlogin no` and `passwordauthentication no` on servers with keys.

### Password policy
- **Example:** `grep -E "^PASS_(MAX|MIN)_DAYS" /etc/login.defs`
- **Explain:** Shows password aging defaults. Adjust to your organization's standard.

### Unattended security updates (Ubuntu/Debian)
- **Example:** `apt list --upgradable 2>/dev/null | grep -i security`
- **Explain:** Lists pending security updates. Patch these first.

### Open kernel-level protections
- **Example:** `sysctl net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects kernel.randomize_va_space`
- **Explain:** `ip_forward=0` unless the box is a router; `accept_redirects=0` on servers; `randomize_va_space=2` (ASLR on).

---

## 10. Quick triage playbook (suspicious server)

1. `w` and `last -i | head` - who is in or was in?
2. `sudo ss -tupn` - what is connected out?
3. `ps -ef --forest` - what is running and from where?
4. Section 6 - check cron, timers, and authorized_keys.
5. `sudo find /etc /usr/bin -mtime -7 -type f` - what changed?
6. Collect evidence before reboot:
   ```bash
   mkdir -p /root/ir && cd /root/ir
   sudo cp /var/log/auth.log* . 2>/dev/null
   sudo ss -tupn > ss.txt; sudo ps -ef --forest > ps.txt
   sudo tar czf evidence-$(hostname)-$(date +%F).tgz /root/ir
   ```
   - `mkdir -p` makes the folder; `$(date +%F)` puts today's date in the file name.
   - Copy the `.tgz` off the box and hash it with `sha256sum`.
