# Microsoft Hyper-V

Every security practitioner needs a home lab, and most of us already own a Windows machine
capable of running one. Hyper-V is built into Windows 10/11 Pro, Enterprise, and Education (and
every Windows Server edition) at no extra cost, which makes it the fastest path to a disposable
network of attacker and victim VMs for malware analysis, exploit development, and AD practice.

> Run malware/exploits only in isolated VMs with networking disabled or host-only (an Internal or
> Private switch here), never bridged to a production network without explicit authorization.

Interface used below: **PowerShell** (`powershell.exe`, run as Administrator). Hyper-V Manager
(`virtmgmt.msc`) GUI equivalents are noted where useful.

---

## 1. Enabling Hyper-V

### `Enable-WindowsOptionalFeature`
- **What it does:** Turns on the Hyper-V Windows feature and its management tools.
- **Use case:** First step before any VM work; requires a reboot and CPU virtualization support
  (Intel VT-x/AMD-V) enabled in firmware.
- **Example:**
  ```powershell
  Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All
  ```
- **Explain:** `-Online` applies to the running OS (not an offline image). `-All` includes sub-features
  like the management tools and PowerShell module.

### `DISM` equivalent
- **What it does:** Same result via the Deployment Image Servicing and Management tool.
- **Example:**
  ```powershell
  DISM /Online /Enable-Feature /All /FeatureName:Microsoft-Hyper-V
  ```
- **Explain:** Useful in environments or scripts where DISM is preferred over the PowerShell cmdlet.
  GUI path: *Control Panel > Programs > Turn Windows features on or off > Hyper-V*.

### `systeminfo` (Hyper-V Requirements check)
- **What it does:** Reports whether the host's CPU and firmware support the features Hyper-V needs.
- **Use case:** Run before enabling the feature to confirm the host is capable.
- **Example:**
  ```powershell
  systeminfo | findstr /C:"Hyper-V Requirements" /C:"VM Monitor" /C:"Virtualization Enabled"
  ```
- **Explain:** All four requirement lines must read "Yes". If virtualization is disabled, it must be
  turned on in BIOS/UEFI first.

---

## 2. Creating a VM

### `New-VM`
- **What it does:** Creates a new virtual machine definition.
- **Use case:** Standing up an attacker box (e.g. Kali) or a victim box (e.g. a vulnerable Windows/Linux
  image) in a lab.
- **Example:**
  ```powershell
  New-VM -Name "Victim-Win10" -MemoryStartupBytes 4GB -Generation 2 -Path "D:\Labs\VMs"
  ```
- **Explain:** `-Name` is the VM's display name. `-MemoryStartupBytes` sets initial RAM.
  `-Generation 2` uses UEFI and Secure Boot (modern OSes, needed for most current ISOs); `-Generation 1`
  uses legacy BIOS (needed for older OSes or boot media that doesn't support UEFI). `-Path` is where VM
  config and disk files are stored.

---

## 3. Virtual disks

### `New-VHD`
- **What it does:** Creates a new virtual hard disk file.
- **Use case:** Provisioning storage for a VM before attaching it.
- **Example:**
  ```powershell
  New-VHD -Path "D:\Labs\VMs\Victim-Win10.vhdx" -SizeBytes 60GB -Dynamic
  ```
- **Explain:** `-Dynamic` grows the file on demand (saves disk space, slightly slower) versus `-Fixed`
  which pre-allocates the full size (faster I/O, predictable for performance testing). Drop `-Dynamic`
  and add `-Fixed` for the latter.

### `Add-VMHardDiskDrive`
- **What it does:** Attaches an existing VHD/VHDX to a VM.
- **Example:**
  ```powershell
  Add-VMHardDiskDrive -VMName "Victim-Win10" -Path "D:\Labs\VMs\Victim-Win10.vhdx"
  ```
- **Explain:** Must be run after both the VM and the disk exist. GUI: VM Settings > SCSI Controller
  > Add Hard Drive.

### `Set-VMDvdDrive` (mounting an ISO)
- **What it does:** Mounts an installer ISO to the VM's virtual DVD drive.
- **Example:**
  ```powershell
  Set-VMDvdDrive -VMName "Victim-Win10" -Path "D:\ISOs\Win10_22H2.iso"
  ```
- **Explain:** Lets the VM boot the installer on first start. Unmount later by running the same cmdlet
  with `-Path $null`.

---

## 4. Virtual networking

### `New-VMSwitch`
- **What it does:** Creates a virtual switch that VMs connect to for networking.
- **Use case:** Choosing the right switch type is the single most important decision for lab safety.
- **Example:**
  ```powershell
  New-VMSwitch -Name "Lab-Internal" -SwitchType Internal
  ```
- **Explain:** Three switch types:
  - **External** — bridges to a real physical NIC; VMs get real network/internet access. Never use
    this for attacker/victim pairs.
  - **Internal** — VMs *and the Hyper-V host* can talk to each other, but nothing reaches the physical
    network. Good when you need the host to interact with the lab (e.g. serving tools over SMB).
  - **Private** — VMs can talk only to each other, not even the host. The most isolated option, ideal
    for pure malware detonation.

### `Get-VMSwitch`
- **What it does:** Lists existing virtual switches and their types.
- **Example:**
  ```powershell
  Get-VMSwitch | Select Name, SwitchType
  ```
- **Explain:** Confirm a switch is the type you expect before connecting a sensitive VM to it.

### `Connect-VMNetworkAdapter`
- **What it does:** Connects a VM's network adapter to a specific switch.
- **Example:**
  ```powershell
  Connect-VMNetworkAdapter -VMName "Victim-Win10" -SwitchName "Lab-Internal"
  ```
- **Explain:** Run this for both the attacker and victim VM, pointing at the same Internal/Private
  switch, so they can reach each other but not the outside world.

---

## 5. Starting, stopping, and managing VM state

### `Start-VM` / `Stop-VM`
- **What it does:** Powers a VM on or off.
- **Example:**
  ```powershell
  Start-VM -Name "Victim-Win10"
  Stop-VM -Name "Victim-Win10" -Force
  ```
- **Explain:** `-Force` on `Stop-VM` performs a hard power-off (like pulling the plug) instead of a
  graceful OS shutdown; useful when a malware sample has wedged the guest.

### `Save-VM`
- **What it does:** Suspends a running VM to disk (like hibernation), preserving exact memory state.
- **Example:**
  ```powershell
  Save-VM -Name "Victim-Win10"
  ```
- **Explain:** Faster to resume than a full boot; handy for quickly pausing a lab session.

### `Get-VM`
- **What it does:** Lists VMs and their current state.
- **Example:**
  ```powershell
  Get-VM | Select Name, State, CPUUsage, MemoryAssigned
  ```
- **Explain:** Quick dashboard of what's running before starting more VMs or tearing down a lab.

---

## 6. Checkpoints (snapshots)

### `Checkpoint-VM`
- **What it does:** Captures a point-in-time snapshot of a VM's disk and memory state.
- **Use case:** Take a checkpoint of a clean victim VM *before* detonating malware or running an
  exploit, so the VM can be instantly reverted afterward instead of rebuilt from scratch.
- **Example:**
  ```powershell
  Checkpoint-VM -Name "Victim-Win10" -SnapshotName "Clean-Baseline"
  ```
- **Explain:** Checkpoints are the safety net of malware analysis labs — assume the guest is burned
  after any detonation and always revert rather than trusting it to be "clean" again.

### `Get-VMSnapshot`
- **What it does:** Lists checkpoints for a VM.
- **Example:**
  ```powershell
  Get-VMSnapshot -VMName "Victim-Win10"
  ```
- **Explain:** Confirm `Clean-Baseline` exists and note its creation time before relying on it.

### `Restore-VMSnapshot`
- **What it does:** Reverts a VM to a previous checkpoint.
- **Example:**
  ```powershell
  Restore-VMSnapshot -VMName "Victim-Win10" -Name "Clean-Baseline" -Confirm:$false
  ```
- **Explain:** `-Confirm:$false` skips the interactive prompt for use in scripts. The VM's disk and
  memory roll back exactly to that point, discarding anything the malware did.

---

## 7. Isolating a lab network

### Building an air-gapped attacker/victim pair, step by step
- **What it does:** Ensures a victim VM running live malware (or an attacker VM running exploits)
  cannot reach your real network or the internet.
- **Use case:** The baseline safety requirement for any offensive-tooling or malware-analysis lab.
- **Example:**
  ```powershell
  New-VMSwitch -Name "Lab-Private" -SwitchType Private
  Connect-VMNetworkAdapter -VMName "Attacker-Kali" -SwitchName "Lab-Private"
  Connect-VMNetworkAdapter -VMName "Victim-Win10" -SwitchName "Lab-Private"
  ```
- **Explain:** A `Private` switch has no path to the host or the physical NIC, so neither VM can
  exfiltrate data, call out to real C2 infrastructure, or scan your home network. Use `Internal`
  instead only if you specifically need the host to reach the lab (e.g. to copy tooling in over SMB);
  understand that this gives the host a path in, which a VM could theoretically pivot back through.

---

## 8. Nested virtualization

### `Set-VMProcessor -ExposeVirtualizationExtensions $true`
- **What it does:** Exposes the host CPU's virtualization extensions to the guest, letting the guest
  itself run a hypervisor.
- **Use case:** Running Kali's own VirtualBox/VMware instance, or a second Hyper-V, inside a Hyper-V VM
  — useful for nested lab topologies or testing hypervisor-aware malware.
- **Example:**
  ```powershell
  Set-VMProcessor -VMName "Attacker-Kali" -ExposeVirtualizationExtensions $true
  ```
- **Explain:** The VM must be stopped before changing this setting. Without it, a hypervisor installed
  inside the guest will fail to start any VMs of its own.

---

## 9. Importing and exporting VMs

### `Export-VM`
- **What it does:** Packages a VM's configuration and disks into a portable export folder.
- **Use case:** Sharing a prebuilt lab configuration with a teammate, or snapshotting a known-good
  build before making risky changes.
- **Example:**
  ```powershell
  Export-VM -Name "Victim-Win10" -Path "D:\Labs\Exports"
  ```
- **Explain:** Creates a self-contained folder under the target path containing everything needed to
  recreate the VM elsewhere.

### `Import-VM`
- **What it does:** Recreates a VM from a previously exported folder.
- **Example:**
  ```powershell
  Import-VM -Path "D:\Labs\Exports\Victim-Win10\Virtual Machines\<GUID>.vmcx" -Copy -GenerateNewId
  ```
- **Explain:** `-Copy` duplicates the files instead of referencing the originals in place.
  `-GenerateNewId` assigns a fresh VM ID, which avoids conflicts when importing the same export twice
  (e.g. to run two disposable copies in parallel).

---

## 10. Enhanced session mode and integration services

### Enhanced session mode
- **What it does:** Gives a Hyper-V Manager console connection features like shared clipboard,
  drive redirection, and dynamic resolution, similar to RDP.
- **Use case:** Convenience for day-to-day lab administration — copying files or text in and out of a
  VM easily.
- **Example:** Enable via *Hyper-V Manager > Host (right-click) > Hyper-V Settings > Enhanced Session Mode Policy*.
- **Explain:** For a malware analysis VM where you want to prevent any easy data path out of the guest,
  disable enhanced session mode and clipboard/drive redirection so the only interaction is the raw
  console.

### Integration Services
- **What it does:** Guest-side drivers/services (time sync, heartbeat, data exchange, guest shutdown,
  clipboard) that improve VM usability.
- **Example:** Check status with `Get-VMIntegrationService -VMName "Victim-Win10"`.
- **Explain:** For stronger isolation during active malware detonation, consider disabling the
  `Guest Service Interface` and data exchange services so the guest has fewer channels back to the host.

---

## 11. Resource limits

### `Set-VMMemory` (dynamic memory)
- **What it does:** Configures how much RAM a VM can use, optionally allowing it to grow/shrink based
  on demand.
- **Example:**
  ```powershell
  Set-VMMemory -VMName "Victim-Win10" -DynamicMemoryEnabled $true -MinimumBytes 1GB -StartupBytes 2GB -MaximumBytes 4GB
  ```
- **Explain:** Dynamic memory lets several lab VMs share a host's RAM efficiently; `-MaximumBytes` caps
  how much any single VM can consume, which protects the host from a runaway process inside a
  compromised guest.

### `Set-VMProcessor -Count`
- **What it does:** Sets the number of virtual CPUs assigned to a VM.
- **Example:**
  ```powershell
  Set-VMProcessor -VMName "Victim-Win10" -Count 2
  ```
- **Explain:** More vCPUs speed up the guest but take cores away from the host and other VMs. Keep
  this modest on a laptop-class home lab host running several VMs at once.

---

## 12. Accessing a Hyper-V VM over SSH

### Finding the VM's IP and connecting
- **What it does:** Gets the guest's IP on an Internal/Private switch, then connects to it directly.
- **Example:**
  ```bash
  # Inside the guest:
  ip a          # Linux
  ipconfig      # Windows

  # From the host:
  ssh user@<ip>
  ```
- **Explain:** See [ssh-remote-access.md](ssh-remote-access.md) for installing/enabling an SSH
  server on the guest and the full set of connection, key, and hardening details.
