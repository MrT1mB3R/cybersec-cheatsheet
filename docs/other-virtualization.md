# Other Virtualization: WSL2, QEMU/KVM, Proxmox VE

Beyond VMware and Docker, three other platforms show up constantly in security home labs: WSL2 for
running Linux tools directly on Windows, QEMU/KVM for free Linux-native virtualization, and
Proxmox VE for a dedicated bare-metal lab server. Each has its own isolation model worth
understanding before you rely on it.

> Run malware, exploits, or untrusted VMs/containers only on isolated or host-only networks, never
> bridged to a production network, without explicit authorization.

---

## 1. WSL2 (Windows Subsystem for Linux 2)

### `wsl --install`
- **What it does:** Installs WSL2 and a default Linux distribution on Windows.
- **Use case:** Pentesters use WSL2 to run Linux tools (common in security tooling) directly on a
  Windows host, without the overhead of a full VM.
- **Example:**
  ```bash
  wsl --install
  ```
- **Explain:** WSL2 runs a real Linux kernel in a lightweight VM under the hood, but integrates
  tightly with Windows (shared filesystem access, `wsl.exe` launching Linux binaries inline).

### `wsl --list --verbose`
- **What it does:** Lists installed distributions, their state, and WSL version (1 or 2).
- **Example:**
  ```bash
  wsl --list --verbose
  ```
- **Explain:** `VERSION` column matters — WSL1 and WSL2 have different kernel and networking
  behavior; most tooling expects WSL2.

### `wsl --set-version`
- **What it does:** Converts a distribution between WSL1 and WSL2.
- **Example:**
  ```bash
  wsl --set-version Ubuntu 2
  ```
- **Explain:** WSL2 is generally preferred for security tooling due to full Linux kernel
  compatibility (raw sockets, more `nmap`/`tcpdump` features work correctly).

### Installing Kali via WSL
- **What it does:** Installs Kali Linux as a WSL distribution.
- **Example:**
  ```bash
  wsl --install -d kali-linux
  ```
- **Explain:** Gives you most Kali tools without a dedicated VM, convenient for quick lookups or
  lightweight engagements from a Windows laptop.

### Networking caveat
- **What it does:** WSL2 uses its own NAT'd virtual network adapter by default, sitting behind the
  Windows host's network stack.
- **Use case:** Important for lab safety: WSL2's network isolation is *not* equivalent to a real
  VM's Host-only network. By default WSL2 can usually still reach the host's LAN through Windows'
  networking, and port-forwarding behavior has changed across Windows versions.
- **Example:** Check reachability explicitly: from WSL, `curl http://<lan-host>` to confirm what
  it can and can't reach before assuming isolation.
- **Explain:** Don't treat WSL2 as a substitute for an isolated VM when running anything that needs
  real network containment (e.g. malware analysis) — use a proper Host-only VM network for that
  instead.

---

## 2. QEMU/KVM

### Checking KVM support
- **What it does:** Confirms the host CPU and kernel support hardware-accelerated virtualization.
- **Example:**
  ```bash
  kvm-ok                            # Debian/Ubuntu, needs the cpu-checker package
  egrep -c '(vmx|svm)' /proc/cpuinfo   # works everywhere; >0 means supported
  ```
- **Explain:** `vmx` is Intel VT-x, `svm` is AMD-V. A result of `0` means no hardware virtualization
  support (or it's disabled in BIOS/UEFI) — QEMU will fall back to slow software emulation.

### `qemu-img create`
- **What it does:** Creates a virtual disk image for a QEMU VM.
- **Example:**
  ```bash
  qemu-img create -f qcow2 victim.qcow2 40G
  ```
- **Explain:** `-f qcow2` is QEMU's native copy-on-write format (supports snapshots and thin
  provisioning). `40G` is the virtual disk's maximum size.

### `qemu-system-x86_64` — basic launch
- **What it does:** Boots a VM directly from the command line.
- **Example:**
  ```bash
  qemu-system-x86_64 -enable-kvm -m 4096 -cdrom kali.iso -hda victim.qcow2 -boot d
  ```
- **Explain:** `-enable-kvm` uses hardware acceleration. `-m 4096` sets 4GB RAM. `-cdrom` attaches
  an install ISO. `-hda` attaches the disk created above. `-boot d` boots from the CD-ROM first
  for installation.

### `virt-manager` as the GUI frontend
- **What it does:** A graphical libvirt-based manager for creating and controlling QEMU/KVM VMs,
  similar in spirit to Workstation's GUI.
- **Use case:** Most practitioners use `virt-manager` day-to-day rather than hand-typing
  `qemu-system-x86_64` flags, reserving the raw command for scripting or quick one-offs.
- **Example:** `virt-manager` (launches the GUI)

### libvirt networking modes
- **What it does:** libvirt (which backs `virt-manager`) offers NAT (the default `virbr0` network)
  and isolated/host-only networks, similar to VMware's NAT and Host-only.
- **Use case:** Same lab-isolation framing as other platforms: put an attacker/victim VM pair on
  an isolated libvirt network with no outbound route, instead of the default NAT network, when
  running anything untrusted.
- **Example:** `virsh net-list --all` to see configured networks, then create an isolated one via
  `virt-manager > Edit > Connection Details > Virtual Networks > +` with "Isolated network: Yes."
- **Explain:** The default `virbr0` NAT network still reaches the internet — fine for patching a
  fresh VM, wrong for containing malware traffic.

---

## 3. Proxmox VE

### What Proxmox VE is
- **What it does:** A free, Debian-based, bare-metal hypervisor platform combining KVM (for full
  VMs) and LXC (for lightweight containers), managed through a web UI.
- **Use case:** Some home-lab security practitioners run Proxmox instead of a desktop hypervisor
  once their lab grows: it centralizes management of many VMs/containers (AD lab, vulnerable
  targets, attack boxes) on dedicated hardware, accessible remotely from any browser.
- **Example:** Install Proxmox VE from ISO onto a dedicated machine, then manage it at
  `https://<proxmox-ip>:8006`.

### Creating a VM via the web UI
- **What it does:** The Proxmox web UI's "Create VM" wizard builds a new KVM-backed VM.
- **Use case:** The standard, GUI-driven way to add a new lab VM.
- **Example:**
  ```bash
  Datacenter > node > Create VM > set OS/ISO, disk, CPU, memory > Finish
  ```
- **Explain:** Like ESXi, most VM creation here is GUI-driven; CLI tools are used more for
  day-to-day lifecycle management than initial creation.

### `qm` CLI basics (full VMs)
- **What it does:** Manages KVM-based VMs from the command line.
- **Example:** `qm list` and `qm start 101` / `qm stop 101`
- **Explain:** `qm list` shows VM IDs, names, and status. VM IDs (like `101`) are how Proxmox
  references VMs everywhere, including in the web UI.

### `pct` CLI basics (LXC containers)
- **What it does:** Manages LXC containers, Proxmox's lightweight container type (distinct from
  Docker).
- **Example:** `pct list` and `pct start 102` / `pct stop 102`
- **Explain:** LXC containers boot faster and use fewer resources than full VMs, useful for
  lightweight lab services (a DNS server, a lightweight target) where full hardware virtualization
  isn't needed.

### Isolated VLAN/bridge setup for lab segmentation
- **What it does:** Proxmox networking is built on Linux bridges, which can be tagged to VLANs for
  segmentation between lab segments.
- **Use case:** Creating a dedicated bridge (e.g. `vmbr1`) with no uplink to the home network,
  or a VLAN-tagged bridge, so an attacker/victim VM set stays isolated from both the home LAN and
  other lab segments.
- **Example:** `Datacenter > node > System > Network > Create > Linux Bridge` with no bridge port
  (no physical uplink) to create an internal-only `vmbr1`, then attach lab VMs to it.
- **Explain:** A bridge with no physical NIC attached behaves like VMware's Host-only network or
  an isolated vSwitch on ESXi — traffic stays contained among VMs/containers on that bridge.

---

## 4. SSH into WSL2 / QEMU-KVM / Proxmox guests

### One line per platform
- **What it does:** WSL2: `ssh user@localhost` from the Windows host, given its NAT'd networking
  quirks. QEMU/KVM: `ssh user@<guest-ip>` on an isolated libvirt network. Proxmox: `ssh user@<guest-ip>`
  on a guest attached to an internal-only bridge like `vmbr1`.
- **Explain:** See [ssh-remote-access.md](ssh-remote-access.md) for the full setup and the WSL2
  networking caveat in detail.
