# Oracle VirtualBox

Every security practitioner needs a home lab, and VirtualBox is the free, cross-platform option that
runs the same way on Windows, Linux, and macOS. Its `VBoxManage` CLI makes labs scriptable and
reproducible, which matters when you need to spin up disposable attacker/victim pairs, malware
analysis sandboxes, or a VulnHub box over and over.

> Run malware/exploits only in isolated VMs with networking disabled or host-only, never bridged to
> a production network without explicit authorization.

Interface used below: **`VBoxManage`** (cross-platform CLI). VirtualBox Manager GUI equivalents are
noted where useful.

---

## 1. Installing and checking VirtualBox

### Install and verify
- **What it does:** Confirms VirtualBox and its version are installed and working.
- **Use case:** First check after install, and when troubleshooting a feature that depends on a
  specific version.
- **Example:**
  ```bash
  VBoxManage --version
  ```
- **Explain:** Returns the installed VirtualBox version string (e.g. `7.0.18r162988`). Mismatches
  between this and an installed Extension Pack version are a common source of errors.

### Extension Pack
- **What it does:** Adds USB 2.0/3.0 support, RDP, PXE boot for Intel NICs, and disk encryption.
- **Use case:** Needed if a lab VM requires USB passthrough or you want to RDP into a headless VM.
- **Example:**
  ```bash
  VBoxManage list extpacks
  ```
- **Explain:** Lists installed extension packs and their versions. Install with
  `VBoxManage extpack install <file>.vbox-extpack`; the version must match your VirtualBox version
  exactly.

---

## 2. Creating a VM

### `VBoxManage createvm`
- **What it does:** Creates a new VM definition and registers it.
- **Example:**
  ```bash
  VBoxManage createvm --name "Victim-Win10" --ostype "Windows10_64" --register
  ```
- **Explain:** `--ostype` picks sane defaults for the guest OS (run `VBoxManage list ostypes` to see
  valid values). `--register` makes the VM visible in VirtualBox Manager immediately.

### `VBoxManage modifyvm`
- **What it does:** Changes VM settings such as memory and CPU count.
- **Example:**
  ```bash
  VBoxManage modifyvm "Victim-Win10" --memory 4096 --cpus 2 --ioapic on
  ```
- **Explain:** `--memory` is in MB. `--cpus` sets virtual CPU count. `--ioapic on` is required for
  multi-core guests and most 64-bit OSes to boot correctly.

---

## 3. Virtual disks

### `VBoxManage createhd` / `createmedium`
- **What it does:** Creates a new virtual disk image.
- **Example:**
  ```bash
  VBoxManage createmedium disk --filename "D:\Labs\Victim-Win10.vdi" --size 61440 --format VDI
  ```
- **Explain:** `--size` is in MB (61440 MB = 60 GB). `createhd` is the older alias for the same
  operation; `createmedium` is the current, more general command.

### `VBoxManage storagectl` and `storageattach`
- **What it does:** Adds a storage controller to the VM, then attaches a disk or ISO to it.
- **Example:**
  ```
  VBoxManage storagectl "Victim-Win10" --name "SATA Controller" --add sata --controller IntelAhci
  VBoxManage storageattach "Victim-Win10" --storagectl "SATA Controller" --port 0 --device 0 --type hdd --medium "D:\Labs\Victim-Win10.vdi"
  ```
- **Explain:** A VM needs a controller before anything can be attached to it. `--port`/`--device`
  identify the slot on the controller; `--type hdd` attaches a disk versus `--type dvddrive` for optical
  media.

### Attaching an ISO
- **What it does:** Mounts an installer ISO to a virtual optical drive.
- **Example:**
  ```bash
  VBoxManage storageattach "Victim-Win10" --storagectl "SATA Controller" --port 1 --device 0 --type dvddrive --medium "D:\ISOs\Win10_22H2.iso"
  ```
- **Explain:** Use a separate port from the hard disk. Unmount later with `--medium emptydrive`.

---

## 4. Networking modes

This is the most important section for lab isolation — choosing the wrong mode can let malware or
exploit traffic reach your real network.

### `NAT`
- **What it does:** Gives the VM outbound internet access through the host, with no inbound access
  and no visibility to other devices on your LAN.
- **Use case:** A VM that needs to download tools or updates but should not be directly reachable, and
  does not need to talk to another lab VM.
- **Example:**
  ```bash
  VBoxManage modifyvm "Attacker-Kali" --nic1 nat
  ```
- **Explain:** Simple and safe for single-VM internet access, but two VMs each on their own NAT cannot
  see each other — not suitable for an attacker/victim pair that needs to interact.

### `Bridged`
- **What it does:** Puts the VM directly on your physical network as if it were another real device
  with its own IP.
- **Use case:** Rarely appropriate for offensive testing labs. Avoid for anything running malware or
  exploit code.
- **Example:**
  ```bash
  VBoxManage modifyvm "Victim-Win10" --nic1 bridged --bridgeadapter1 "Ethernet"
  ```
- **Explain:** Traffic from the VM is indistinguishable from traffic from your real machine on the
  LAN — this is the mode most likely to cause real-world harm if a lab VM is compromised or hostile.

### `Internal Network`
- **What it does:** Connects VMs to each other on a private virtual network with no path to the host
  or the internet.
- **Use case:** The standard choice for an attacker/victim pair in a malware or exploit lab.
- **Example:**
  ```bash
  VBoxManage modifyvm "Attacker-Kali" --nic1 intnet --intnet1 "lab-net"
  VBoxManage modifyvm "Victim-Win10" --nic1 intnet --intnet1 "lab-net"
  ```
- **Explain:** Both VMs must use the same `--intnet1` name to see each other. Nothing outside the
  named internal network — not the host, not the internet — can reach either VM.

### `Host-only`
- **What it does:** Connects VMs to each other *and* to the host, but not to the internet or physical
  LAN.
- **Use case:** Similar isolation to Internal Network, but useful when you need the host to reach the
  lab (e.g. to serve files, run a listener, or manage VMs via SSH/WinRM from the host).
- **Example:**
  ```bash
  VBoxManage modifyvm "Victim-Win10" --nic1 hostonly --hostonlyadapter1 vboxnet0
  ```
- **Explain:** Create the host-only adapter first with `VBoxManage hostonlyif create`. Remember the
  host now has a path into the lab network, which is a small trade-off against pure isolation.

### `NAT Network`
- **What it does:** Like NAT, but allows multiple VMs on the same NAT network to see each other while
  still sharing one outbound internet path.
- **Use case:** A multi-VM lab that needs both internet access and inter-VM communication — accept
  that this gives every VM an outbound path, which is undesirable for live malware.
- **Example:**
  ```bash
  VBoxManage natnetwork add --netname "LabNatNet" --network "10.10.10.0/24" --enable
  VBoxManage modifyvm "Victim-Win10" --nic1 natnetwork --nat-network1 "LabNatNet"
  ```
- **Explain:** For a safe attacker/victim pair, prefer **Internal Network** or **Host-only** — only
  reach for NAT or NAT Network when the lab genuinely needs internet access, and understand that
  choice removes the air gap.

---

## 5. Snapshots

### `VBoxManage snapshot take`
- **What it does:** Captures a point-in-time snapshot of a VM's disk and state.
- **Use case:** Take a snapshot of a clean victim VM before detonating malware so it can be reverted
  instantly instead of rebuilt.
- **Example:**
  ```bash
  VBoxManage snapshot "Victim-Win10" take "Clean-Baseline"
  ```
- **Explain:** Essential for malware analysis — never trust a VM to be clean after running a sample;
  always revert to a known-good snapshot instead.

### `VBoxManage snapshot restore`
- **What it does:** Reverts the VM to a named snapshot.
- **Example:**
  ```bash
  VBoxManage snapshot "Victim-Win10" restore "Clean-Baseline"
  ```
- **Explain:** The VM must be powered off first. Everything that happened since the snapshot is
  discarded.

### `VBoxManage snapshot delete`
- **What it does:** Removes a snapshot (merging its disk changes into the parent).
- **Example:**
  ```bash
  VBoxManage snapshot "Victim-Win10" delete "Old-Snapshot"
  ```
- **Explain:** Use to clean up old snapshots and reclaim disk space once they're no longer needed.

---

## 6. Starting and stopping VMs headless

### `VBoxManage startvm --type headless`
- **What it does:** Starts a VM without opening a GUI window.
- **Use case:** Running lab VMs on a server or in the background without the VirtualBox display
  console, useful for scripted or automated labs.
- **Example:**
  ```bash
  VBoxManage startvm "Victim-Win10" --type headless
  ```
- **Explain:** Connect later with the VirtualBox Remote Display Protocol (VRDP) if you need a console,
  or manage the VM purely through `VBoxManage` and SSH/RDP into the guest.

### `VBoxManage controlvm poweroff` / `acpipowerbutton`
- **What it does:** Stops a running VM.
- **Example:**
  ```bash
  VBoxManage controlvm "Victim-Win10" poweroff
  VBoxManage controlvm "Victim-Win10" acpipowerbutton
  ```
- **Explain:** `poweroff` is a hard cut (like pulling the plug) — use when malware has hung the guest.
  `acpipowerbutton` sends a graceful shutdown signal the guest OS can respond to, preferable for a
  clean state before taking a snapshot.

---

## 7. Shared folders and clipboard

### Shared folders
- **What it does:** Exposes a folder on the host as a mounted drive inside the guest.
- **Use case:** Convenient for moving tools or samples in and out of a VM during normal lab setup.
- **Example:**
  ```bash
  VBoxManage sharedfolder add "Victim-Win10" --name "LabTools" --hostpath "D:\Labs\Tools" --readonly
  ```
- **Explain:** `--readonly` prevents the guest from writing back to the host folder, which matters when
  the guest may be compromised.

### Why to disable shared folders/clipboard for malware analysis
- **What it does:** Shared folders and clipboard sharing create a data path between a potentially
  hostile guest and the host filesystem/clipboard.
- **Use case:** For a malware analysis VM, disable both to remove an easy escape or exfiltration
  channel.
- **Example:**
  ```
  VBoxManage sharedfolder remove "Victim-Win10" --name "LabTools"
  VBoxManage modifyvm "Victim-Win10" --clipboard-mode disabled --draganddrop disabled
  ```
- **Explain:** Malware or an attacker inside the guest could otherwise write files directly to the
  host's filesystem through a shared folder, or exfiltrate data via clipboard contents. Treat these
  features as conveniences for benign labs only, not for anything running live malicious code.

---

## 8. Cloning VMs

### `VBoxManage clonevm`
- **What it does:** Duplicates an existing VM.
- **Use case:** Fast way to spin up disposable lab machines from a known-good base image.
- **Example:**
  ```bash
  VBoxManage clonevm "Victim-Win10-Base" --name "Victim-Win10-Disposable1" --register
  ```
- **Explain:** By default this is a **full clone** (independent copy of all disks). Add `--options link`
  for a **linked clone**, which reuses the base image's disk and stores only the differences — much
  faster to create and uses far less disk space, ideal for throwaway malware detonation VMs you'll
  discard after one run.

---

## 9. Exporting and importing OVA appliances

### `VBoxManage export`
- **What it does:** Packages a VM into a portable OVA/OVF appliance file.
- **Use case:** Distributing a prebuilt lab VM to teammates or the community.
- **Example:**
  ```bash
  VBoxManage export "Victim-Win10" --output "D:\Labs\Victim-Win10.ova"
  ```
- **Explain:** The resulting `.ova` file bundles the disk and configuration into one archive that any
  VirtualBox (or compatible hypervisor) install can import.

### `VBoxManage import`
- **What it does:** Imports a VM from an OVA/OVF appliance file.
- **Use case:** Standing up a prebuilt vulnerable VM, such as one downloaded from VulnHub, for
  practice.
- **Example:**
  ```bash
  VBoxManage import "D:\Downloads\VulnVM.ova"
  ```
- **Explain:** Always verify the download source and checksum before importing an appliance from the
  internet, and keep it on an Internal or Host-only network until you've assessed it — a vulnerable VM
  from an untrusted source should be treated with the same caution as unknown malware.

---

## 10. Guest Additions

### What they are
- **What it does:** A set of drivers and utilities installed inside the guest OS that improve
  performance (better graphics, mouse integration) and enable shared folders, clipboard, and
  time sync.
- **Use case:** Generally helpful for day-to-day convenience in a lab VM you administer yourself.
- **Example:** Mount with `VBoxManage storageattach "VM" --storagectl "SATA Controller" --port 2 --device 0 --type dvddrive --medium additions`
- **Explain:** `--medium additions` mounts VirtualBox's built-in Guest Additions ISO without needing to
  download it separately.

### Why you might skip them on a victim VM
- **What it does:** Installing Guest Additions adds extra drivers, services, and (if enabled) data
  channels like shared folders and clipboard inside the guest.
- **Use case:** For pure isolation testing — e.g. a victim VM used purely to detonate malware and
  observe behavior — skipping Guest Additions keeps the guest closer to a stock, unmodified system and
  avoids adding any extra software surface or host-interaction channel.
- **Explain:** A real-world victim machine wouldn't have Guest Additions installed either, so omitting
  them also makes the analysis environment more representative of what the malware would encounter in
  the wild.

---

## 11. Resource and display tweaks

### `VBoxManage modifyvm --memory` / `--cpus`
- **What it does:** Sets RAM (MB) and virtual CPU count for a VM.
- **Example:**
  ```bash
  VBoxManage modifyvm "Victim-Win10" --memory 4096 --cpus 2
  ```
- **Explain:** Balance against how many VMs you intend to run simultaneously on the host — a laptop
  running an attacker and victim VM at once should keep both modest.

### `VBoxManage modifyvm --nested-hw-virt`
- **What it does:** Enables nested virtualization, letting the guest run its own hypervisor.
- **Use case:** Running a nested Kali/VirtualBox instance inside a VirtualBox VM, or testing
  hypervisor-aware malware.
- **Example:**
  ```bash
  VBoxManage modifyvm "Attacker-Kali" --nested-hw-virt on
  ```
- **Explain:** Requires a host CPU that supports nested virtualization extensions (most modern Intel
  VT-x/AMD-V CPUs do) and the VM must be powered off to change this setting.

---

## 12. Accessing a VirtualBox VM over SSH

### Host-only IP, or NAT port forwarding
- **What it does:** Reaches the guest directly on a Host-only network, or via a forwarded port when
  the VM is on NAT instead.
- **Example:**
  ```bash
  # Host-only:
  ssh user@192.168.56.10

  # NAT with a forwarded port:
  VBoxManage modifyvm "Victim" --natpf1 "ssh,tcp,127.0.0.1,2222,,22"
  ssh -p 2222 user@127.0.0.1
  ```
- **Explain:** See [ssh-remote-access.md](ssh-remote-access.md) for the full setup, including
  installing an SSH server on the guest and key-based login.
