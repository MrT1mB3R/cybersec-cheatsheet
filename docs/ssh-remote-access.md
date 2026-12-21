# SSH Remote Access

SSH (Secure Shell) is how you actually reach and work inside your lab VMs day to day - it's the
thing you'll type more than any other command once a VM is up and running. It's also a core
red-team pivoting/tunneling technique (turning one compromised host with SSH access into a
gateway deeper into a network) and a core blue-team hardening target (a misconfigured SSH server
is one of the most common ways into a box).

> Keep lab SSH servers on isolated/host-only networks. Never expose a lab SSH server to the
> internet with password authentication enabled - it will be found and brute-forced within hours.

Shells used below: **bash** (Linux side) and **PowerShell** (`powershell.exe`, Windows side).

---

## 1. Installing/enabling an SSH server on Linux

### `apt install openssh-server`
- **What it does:** Installs the OpenSSH server package on Debian/Ubuntu-based distributions.
- **Use case:** First step to make a fresh Linux lab VM reachable over SSH instead of only through
  the hypervisor's console window.
- **Example:**
  ```bash
  sudo apt update && sudo apt install -y openssh-server
  ```
- **Explain:** `apt update` refreshes the package index first. `-y` auto-confirms the install so it
  can run unattended in a script.

### `dnf install openssh-server`
- **What it does:** Installs the OpenSSH server package on RHEL/Fedora/CentOS-based distributions.
- **Example:**
  ```bash
  sudo dnf install -y openssh-server
  ```
- **Explain:** `dnf` is the modern package manager on RHEL-family distros (replacing `yum`); the
  package name is the same as on Debian-based systems.

### `systemctl enable --now ssh` / `sshd`
- **What it does:** Enables the SSH service to start on boot and starts it immediately.
- **Example:**
  ```bash
  sudo systemctl enable --now ssh
  ssh
  ```
  `sudo systemctl enable --now sshd` (RHEL/Fedora; named `sshd`)
- **Explain:** `--now` combines "enable at boot" and "start right now" into one command. Service
  naming differs by distro family - check with `systemctl status ssh` or `systemctl status sshd`
  if one of them fails with "unit not found."

### `ss -tulpn | grep :22`
- **What it does:** Confirms the SSH daemon is actually listening on its port.
- **Use case:** The quick sanity check after installing/enabling the service, before trying to
  connect from another machine.
- **Example:**
  ```bash
  ss -tulpn | grep :22
  ```
- **Explain:** `-t` TCP, `-u` UDP, `-l` listening sockets only, `-p` show the owning process, `-n`
  show numeric ports instead of names. A line showing `sshd` bound to `0.0.0.0:22` (or `:::22`)
  confirms it's listening on all interfaces.

---

## 2. Installing/enabling an SSH server on Windows

### `Add-WindowsCapability -Online -Name OpenSSH.Server`
- **What it does:** Installs the optional Windows OpenSSH Server feature.
- **Use case:** Making a Windows lab VM reachable over SSH, which is often more convenient than
  RDP for quick command-line work or scripted access.
- **Example:**
  ```bash
  Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
  ```
- **Explain:** `-Online` targets the running OS. The odd-looking `~~~~0.0.1.0` suffix is how
  Windows names optional-feature capability packages - list the exact current name first with
  `Get-WindowsCapability -Online | Where-Object Name -like 'OpenSSH*'` if this fails.

### `Start-Service sshd`
- **What it does:** Starts the SSH daemon service.
- **Example:**
  ```bash
  Start-Service sshd
  ```
- **Explain:** Run this once installation finishes. Pair with `Get-Service sshd` to confirm the
  `Status` shows `Running`.

### `Set-Service -Name sshd -StartupType Automatic`
- **What it does:** Configures the SSH service to start automatically on every boot.
- **Example:**
  ```bash
  Set-Service -Name sshd -StartupType Automatic
  ```
- **Explain:** Without this, `sshd` stays `Manual` start type and won't be listening after the VM
  reboots - a common "it worked yesterday" troubleshooting trap.

### Checking the firewall rule
- **What it does:** Confirms the inbound firewall rule the OpenSSH feature creates is present and
  enabled.
- **Example:**
  ```bash
  Get-NetFirewallRule -Name *ssh* | Select-Object Name, DisplayName, Enabled, Direction
  ```
- **Explain:** Installing the OpenSSH Server capability normally creates and enables a rule named
  `OpenSSH-Server-In-TCP` automatically. If it's missing or `Enabled: False`, connections will time
  out even though the service itself is running.

---

## 3. Generating and managing SSH keys

### `ssh-keygen` - choosing a key type
- **What it does:** Generates a new public/private key pair for authentication.
- **Use case:** Setting up key-based login so you stop typing passwords into every lab VM.
- **Example:**
  ```bash
  ssh-keygen -t ed25519 -C "kali-lab-key"
  ```
- **Explain:** `-t ed25519` picks the modern Ed25519 algorithm - shorter keys, faster, and
  considered at least as secure as RSA at a fraction of the key size. Use `-t rsa -b 4096` instead
  only when a target system is old enough to lack Ed25519 support. `-C` sets a comment (shown when
  listing keys) to help you tell multiple keys apart later.

### Where keys live and their permissions
- **What it does:** By default, keys are written to `~/.ssh/id_ed25519` (private) and
  `~/.ssh/id_ed25519.pub` (public).
- **Example:**
  ```bash
  chmod 600 ~/.ssh/id_ed25519
  chmod 644 ~/.ssh/id_ed25519.pub
  ```
- **Explain:** OpenSSH refuses to use a private key with permissions looser than `600` (owner
  read/write only) and will error out with "UNPROTECTED PRIVATE KEY FILE" instead of silently
  failing. The public key's permissions don't matter for security but `644` is conventional.

### Passphrases
- **What it does:** `ssh-keygen` prompts for an optional passphrase to encrypt the private key at
  rest.
- **Use case:** A passphrase means a stolen key file alone isn't enough to use it - worth setting
  on any key that will live on a laptop or shared lab host.
- **Example:** Leave it blank for a fully automated lab script, or set one and use `ssh-agent`
  (below) so you only type it once per session.
- **Explain:** An empty passphrase is convenient for throwaway lab VMs but means anyone who copies
  the private key file can use it immediately with no further challenge.

### `ssh-agent` and `ssh-add`
- **What it does:** `ssh-agent` holds decrypted private keys in memory for the life of a session;
  `ssh-add` loads a key into it.
- **Use case:** Avoids re-typing a key's passphrase on every single connection.
- **Example:**
  ```bash
  eval "$(ssh-agent -s)"
  ssh-add ~/.ssh/id_ed25519
  ```
- **Explain:** `eval "$(ssh-agent -s)"` starts the agent and exports the environment variables
  (`SSH_AUTH_SOCK`, `SSH_AGENT_PID`) your shell needs to talk to it. `ssh-add -l` lists currently
  loaded keys.

---

## 4. Copying your public key to a VM

### `ssh-copy-id`
- **What it does:** Appends your public key to a remote user's `~/.ssh/authorized_keys` file over
  an existing password-based SSH connection.
- **Use case:** The fastest way to switch a Linux lab VM from password login to key-based login.
- **Example:**
  ```bash
  ssh-copy-id user@192.168.56.10
  ```
- **Explain:** It prompts once for the account's current password, then handles creating `~/.ssh`
  with correct permissions and appending the key - that's the whole point of the tool versus doing
  it by hand.

### The manual equivalent
- **What it does:** Achieves the same result without `ssh-copy-id`, useful when it isn't installed
  or the target is Windows (which has no `ssh-copy-id` by default).
- **Example:**
  ```bash
  cat ~/.ssh/id_ed25519.pub | ssh user@192.168.56.10 "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
  ```
- **Explain:** Pipes your public key over an existing SSH session and appends it server-side.
  `mkdir -p ~/.ssh` creates the directory if it doesn't exist yet; the `chmod` calls set the
  permissions OpenSSH requires (`700` on the directory, `600` on the file) or it will ignore the
  key entirely.

### Windows targets
- **What it does:** On Windows OpenSSH Server, a non-administrator user's key goes in
  `C:\Users\<user>\.ssh\authorized_keys`; an administrator's key goes in the special, shared
  `C:\ProgramData\ssh\administrators_authorized_keys` file instead.
- **Example:**
  ```bash
  type $env:USERPROFILE\.ssh\id_ed25519.pub >> C:\ProgramData\ssh\administrators_authorized_keys
  ```
  (run elevated, on the Windows target itself or via an existing session)
- **Explain:** Windows OpenSSH Server treats admin accounts specially for security reasons - it
  will not honor a per-user `authorized_keys` file for an account in the Administrators group.
  After editing `administrators_authorized_keys`, the ACL must restrict it to Administrators and
  SYSTEM only, or `sshd` will reject it; see Microsoft's OpenSSH documentation for the exact
  `icacls` commands if you hit a permissions error.

---

## 5. Connecting to a VM by platform

### Hypervisor lab network (Hyper-V / VirtualBox / VMware, Internal/Private/Host-only switch)
- **What it does:** Connects straight to a VM's IP address on an isolated lab network.
- **Use case:** The normal day-to-day way to reach any lab VM once its network is set up per
  [hyper-v.md](hyper-v.md), [virtualbox.md](virtualbox.md), or [vmware.md](vmware.md).
- **Example:** Find the VM's IP from inside the guest first - `ip a` (Linux) or `ipconfig`
  (Windows) - then: `ssh user@192.168.56.10`
- **Explain:** This only works when the VM is on a switch type that reaches your host (Hyper-V's
  Internal/Private, VirtualBox's Host-only/Internal Network, or VMware's Host-only/Custom vmnet) -
  not a switch that's isolated from the host entirely without a route you've set up.

### VirtualBox NAT with port forwarding
- **What it does:** Reaches a VM that's on VirtualBox's default NAT mode (no direct host route) via
  a forwarded port on `127.0.0.1` instead.
- **Use case:** When a lab VM is intentionally left on NAT for simplicity and you've set up a
  forwarding rule rather than switching it to Host-only - see the networking modes section of
  [virtualbox.md](virtualbox.md).
- **Example:**
  ```bash
  VBoxManage modifyvm "Victim-Win10" --natpf1 "ssh,tcp,127.0.0.1,2222,,22"
  ssh -p 2222 user@127.0.0.1
  ```
- **Explain:** The forwarding rule maps host port `2222` to guest port `22`. `-p 2222` tells the
  SSH client to use that port instead of the default `22` when connecting to `127.0.0.1` (the
  host, which VirtualBox transparently forwards from).

### Docker container
- **What it does:** Reaches a shell inside a running container.
- **Use case:** For almost every lab scenario, `docker exec -it <container> bash` (see
  [docker.md](docker.md)) is the better tool - it needs no SSH server, no keys, and no exposed
  port, and it's how containers are meant to be administered.
- **Example:** `docker exec -it labapp bash` is usually all you need. If a lab specifically
  requires SSH-to-container (for example, practicing a technique that assumes SSH access), install
  and start `openssh-server` inside the image per Section 1, expose the port, then connect
  normally: `docker run -d -p 2222:22 ssh-lab-image` followed by `ssh -p 2222 user@127.0.0.1`.
- **Explain:** Running an SSH daemon inside a container adds an extra process, an extra attack
  surface, and a credential to manage, for a problem `docker exec` already solves - only reach for
  it when the lab's goal is specifically to practice SSH itself.

### WSL2
- **What it does:** Connects to a WSL2 distribution's own SSH server from Windows or from another
  machine on the LAN.
- **Example:** From the Windows host itself: `ssh user@localhost` (after installing/enabling
  `openssh-server` inside the WSL2 distro per Section 1). From another machine, see the
  networking caveat below.
- **Explain:** WSL2 sits behind its own NAT'd virtual network adapter (see
  [other-virtualization.md](other-virtualization.md)), so `localhost` from the Windows host usually
  reaches it automatically, but reaching it from a *different* physical machine on your LAN
  requires a Windows port-forward rule (`netsh interface portproxy`) because WSL2's internal IP
  changes on every reboot and isn't directly routable from outside the host.

---

## 6. The SSH client config file (~/.ssh/config)

### Host aliases
- **What it does:** Lets you define short, memorable aliases for full connection details (hostname,
  user, port, key) in `~/.ssh/config`, so you type `ssh victim-ubuntu` instead of the full command
  every time.
- **Use case:** Any lab with more than one or two VMs - this file turns a growing pile of
  easily-mistyped IPs and usernames into names you'll actually remember.
- **Example:**
  ```
  Host attacker-kali
      HostName 192.168.56.5
      User kali
      IdentityFile ~/.ssh/id_ed25519

  Host victim-win
      HostName 192.168.56.10
      User labadmin
      Port 22

  Host victim-ubuntu
      HostName 192.168.56.20
      User ubuntu
      IdentityFile ~/.ssh/id_ed25519_lab
  ```
  Then just run: `ssh victim-ubuntu`
- **Explain:** `Host` is the alias you type. `HostName` is the real address. `User` sets the
  default login name so you don't need `user@` every time. `Port` only needs stating when it isn't
  the default `22` (for example, a VirtualBox NAT forward on `2222`). `IdentityFile` pins a
  specific private key per host, useful when different lab VMs trust different keys.

---

## 7. File transfer over SSH

### `scp` (single file and recursive)
- **What it does:** Copies files to or from a remote host over an encrypted SSH connection.
- **Example:** `scp tool.sh user@victim-ubuntu:/tmp/` (single file) and
  `scp -r loot/ user@victim-ubuntu:/tmp/loot/` (recursive directory copy)
- **Explain:** `-r` is required to copy a directory and its contents; without it `scp` will refuse
  with "not a regular file." The destination path follows the same `host:path` syntax either way.

### `sftp` (interactive)
- **What it does:** Opens an interactive file-transfer session over SSH, with `ls`/`cd`/`get`/`put`
  commands similar to classic FTP.
- **Use case:** Browsing a remote directory structure before deciding what to pull down, rather
  than guessing exact paths for `scp`.
- **Example:** `sftp user@victim-ubuntu` then, inside the session, `ls`, `cd /var/www`, `get index.php`
- **Explain:** `get` downloads a remote file to your local machine; `put` uploads a local file to
  the remote host. Type `exit` or `bye` to close the session.

### `rsync -e ssh`
- **What it does:** Synchronizes files/directories over SSH, transferring only the parts that
  changed.
- **Use case:** The more robust choice for repeated transfers of large directories - resumable,
  and far faster than `scp` on a second run against mostly-unchanged data.
- **Example:**
  ```bash
  rsync -avz -e ssh ./loot/ user@victim-ubuntu:/tmp/loot/
  ```
- **Explain:** `-a` archive mode (preserves permissions, timestamps, symlinks). `-v` verbose. `-z`
  compresses data in transit. `-e ssh` tells `rsync` to tunnel over SSH rather than its own
  unencrypted daemon protocol - almost always what you want.

---

## 8. SSH port forwarding and tunneling (red-team relevant)

### Local forwarding (`-L`)
- **What it does:** Makes a port on your local machine forward into a port on (or reachable from)
  the remote host.
- **Use case:** Reaching an internal service that's only visible from the remote host - for
  example, a database or admin panel on a victim's internal network that isn't directly routable
  from your attack box.
- **Example:**
  ```bash
  ssh -L 8080:10.10.10.5:3306 user@pivot-host
  ```
- **Explain:** Connections to `localhost:8080` on your machine get forwarded, through the SSH
  connection to `pivot-host`, out to `10.10.10.5:3306` as seen *from that pivot host* - not from
  you. The target never sees your real IP, only the pivot's.

### Remote forwarding (`-R`)
- **What it does:** The reverse of `-L` - makes a port on the remote host forward back to a
  service on your local machine (or reachable from it).
- **Use case:** Giving a remote host access to a listener running on your attack machine, such as
  exposing a local web server or callback listener to a host that can't otherwise reach you
  directly.
- **Example:**
  ```bash
  ssh -R 9001:127.0.0.1:9001 user@pivot-host
  ```
- **Explain:** Connections made to `pivot-host:9001` get forwarded back through the tunnel to
  `127.0.0.1:9001` on your own machine. Requires `GatewayPorts` considerations server-side if you
  need the forwarded port reachable from other hosts, not just from the pivot host itself.

### Dynamic/SOCKS proxy forwarding (`-D`)
- **What it does:** Turns the SSH connection into a general-purpose SOCKS proxy, rather than
  forwarding one fixed port.
- **Use case:** This is the classic pivoting technique in authorized internal pentests: once you
  have SSH access to a compromised/pivot host, `-D` lets you route *any* tool's traffic (a browser,
  `nmap`, `proxychains`-wrapped tools) through that host and out into the network it can reach,
  without setting up a separate forward for every single port or service you want to touch.
- **Example:** `ssh -D 1080 user@pivot-host` then configure tools to use `socks5://127.0.0.1:1080`
  (directly, or via `proxychains` for tools with no native SOCKS support).
- **Explain:** All traffic sent into the SOCKS proxy on `127.0.0.1:1080` gets relayed through the
  SSH connection and out from the pivot host's network vantage point - effectively making you
  "present" on the pivot's network segment for anything you route through it.

### `ProxyJump` (`-J`) / bastion-host pattern
- **What it does:** Chains SSH connections through one or more intermediate hosts automatically,
  without manually nesting `ssh` commands.
- **Use case:** Multi-hop access where you can only reach a target through a bastion/jump host -
  common in both legitimate bastion-host network designs and in a pentest where a pivot host is
  the only path to a deeper network segment.
- **Example:**
  ```bash
  ssh -J user@bastion-host user@10.10.10.5
  ```
- **Explain:** This connects to `bastion-host` first, then tunnels a second SSH connection through
  it to `10.10.10.5` - equivalent to, but far cleaner than, manually running `-L` to forward a port
  and then SSHing into `localhost` on that port. Chain multiple jumps with commas:
  `-J user@bastion1,user@bastion2`.

---

## 9. SSH hardening (blue-team relevant)

### `PermitRootLogin no`
- **What it does:** Disables direct SSH login as the `root` user.
- **Use case:** Standard hardening baseline - forces an attacker (or an admin) to log in as a
  named user and escalate via `sudo`, which is logged and attributable, instead of authenticating
  directly as root.
- **Example:** In `/etc/ssh/sshd_config`: `PermitRootLogin no`, then `sudo systemctl restart sshd`
- **Explain:** Always confirm you have a working non-root account with `sudo` access *before*
  restarting `sshd` with this set, or you can lock yourself out of a remote box.

### `PasswordAuthentication no`
- **What it does:** Disables password-based login entirely, requiring key-based authentication.
- **Use case:** The single highest-impact SSH hardening setting - it eliminates brute-force and
  credential-stuffing attacks against SSH outright, since there's no password to guess.
- **Example:** In `/etc/ssh/sshd_config`: `PasswordAuthentication no`, then `sudo systemctl restart sshd`
- **Explain:** Set this only after you've confirmed key-based login works (Sections 3-4) - test in
  a second terminal/session before closing your current one.

### Disabling weak ciphers and algorithms
- **What it does:** Restricts `sshd` to a modern, vetted set of ciphers, MACs, and key exchange
  algorithms.
- **Example:** In `/etc/ssh/sshd_config`:
  ```
  Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
  MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
  ```
- **Explain:** Modern OpenSSH versions already default to strong algorithms, but explicitly listing
  them removes legacy, weaker options (such as older CBC-mode ciphers) that remain available for
  backward compatibility with very old clients you likely don't need to support in a lab.

### Changing the default port - and its tradeoff
- **What it does:** Moves `sshd` off port 22 onto a non-standard port.
- **Example:** In `/etc/ssh/sshd_config`: `Port 2222`
- **Explain:** This reduces log noise from the constant stream of automated internet-wide scans
  that only check port 22, but it is **security through obscurity** - it does nothing against a
  targeted attacker who simply scans all ports, and it adds friction for your own legitimate
  access (remembering `-p 2222` everywhere, firewall rule updates). Treat it as a minor noise
  filter, never as a substitute for `PasswordAuthentication no` or proper key management.

### fail2ban for SSH
- **What it does:** Watches SSH auth logs for repeated failures and temporarily firewalls off the
  offending IP.
- **Use case:** A safety net against the credential-stuffing/brute-force attempts that
  `PasswordAuthentication no` already mostly eliminates, and against the login attempts that still
  reach you if you haven't disabled passwords yet.
- **Example:** See the `fail2ban-client status sshd` entry in
  [linux-blue-team.md](linux-blue-team.md)'s firewall section for checking it's active and seeing
  currently banned IPs.
- **Explain:** fail2ban is a detection/response layer on top of hardening, not a replacement for
  it - it reacts after failed attempts happen, where `PasswordAuthentication no` prevents the
  attack vector from existing at all.

### Reviewing authorized_keys as part of persistence hunting
- **What it does:** Checks every user's `~/.ssh/authorized_keys` file for keys that shouldn't be
  there.
- **Use case:** A compromised account's `authorized_keys` file is a classic, quiet persistence
  mechanism - an attacker who adds their own public key there keeps access even after a password
  reset.
- **Example:** See [linux-blue-team.md](linux-blue-team.md)'s persistence-hunting section for the
  `find`-based command that lists and prints every user's `authorized_keys` file on a host.
- **Explain:** Every key found must map to a known person and a known reason it's there. An
  unexplained key, especially on a privileged account, is a strong indicator of compromise.

---

## 10. Troubleshooting connection issues

### Verbose output (`-v` / `-vvv`)
- **What it does:** Shows the SSH client's connection and authentication process in increasing
  detail.
- **Use case:** First step for almost any connection failure - the verbose log usually states
  exactly where the handshake stopped.
- **Example:**
  ```bash
  ssh -vvv user@victim-ubuntu
  ```
- **Explain:** `-v` gives basic phase information; stacking it to `-vvv` adds full detail on key
  offers, algorithm negotiation, and authentication attempts - look near the end of the output for
  the actual failure reason.

### "Permission denied (publickey)"
- **What it does/means:** The server rejected every key (or password) offered.
- **Common fixes:** Wrong key permissions (`chmod 600` on the private key, Section 3), the wrong
  username for the target account, or the public key was never actually added to that account's
  `authorized_keys` (Section 4).
- **Example:** `ssh -vvv user@victim-ubuntu 2>&1 | grep -i "identity file\|publickey"` to confirm
  which key(s) the client actually tried.

### "Connection refused"
- **What it does/means:** Something actively rejected the TCP connection - typically, nothing is
  listening on that port.
- **Common fixes:** The SSH service isn't running (recheck Section 1/2's `systemctl`/`Start-Service`
  steps), or a host-based firewall on the target is blocking the port.
- **Example:** On the target: `ss -tulpn | grep :22` (Linux) or
  `Get-NetFirewallRule -Name *ssh*` (Windows) to confirm the service is listening and the firewall
  rule exists.

### "Connection timed out"
- **What it does/means:** Your packets aren't reaching the target at all - no response, no
  rejection, just silence until the client gives up.
- **Common fixes:** Wrong IP address, or the VM is on a network mode that doesn't actually route to
  you (for example, a VirtualBox NAT VM you're trying to reach directly instead of through a
  forwarded port - see Section 5).
- **Example:** Confirm basic reachability first with `ping <ip>` or
  `Test-NetConnection -ComputerName <ip> -Port 22`, then re-check the VM's network switch/adapter
  settings in [hyper-v.md](hyper-v.md), [virtualbox.md](virtualbox.md), or [vmware.md](vmware.md).
