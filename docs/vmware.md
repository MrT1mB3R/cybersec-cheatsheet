# VMware for Security Home Labs

Every security practitioner needs a home lab, and VMware's desktop and bare-metal hypervisors are
the most common way to build one: disposable attacker/victim VMs, isolated networks, and
point-in-time snapshots you can revert in seconds after a test goes wrong.

> Run malware, exploits, or untrusted VMs only on isolated networks (Host-only or an isolated
> Custom vmnet), never Bridged to a production network, without explicit authorization.

Tools used below: **VMware Workstation Pro/Player** (GUI + `vmrun` CLI), **VMware ESXi/vSphere**
(`esxcli`, web client), and **ovftool** for VM import/export.

---

## 1. Workstation vs Player vs ESXi/vSphere

### Choosing a hypervisor tier
- **What it does:** VMware offers three tiers: Workstation Pro (full-featured desktop hypervisor
  with snapshots, cloning, and multiple network editors), Workstation Player (free, simplified,
  single-VM-focused), and ESXi/vSphere (bare-metal, type-1 hypervisor for running many VMs on
  dedicated server hardware).
- **Use case:** A home-lab security practitioner typically starts with Workstation Pro on a laptop
  or desktop for day-to-day testing (snapshots, isolated networks, cloning a vulnerable VM before
  attacking it), then adds ESXi on a dedicated box once the lab grows to multiple persistent VMs
  (a domain controller, several workstations, an attack box) that need to run 24/7 without tying
  up a personal machine.
- **Example:** Workstation Pro for `Kali` + `Metasploitable` on a laptop; ESXi on an old desktop
  repurposed as a dedicated lab server.
- **Explain:** Player lacks snapshots on older versions and the advanced virtual network editor,
  which makes true lab isolation harder — Pro or ESXi are preferred once isolation matters.

---

## 2. Creating and controlling VMs

### New Virtual Machine Wizard (Workstation GUI)
- **What it does:** Walks through creating a VM: guest OS type, disk size, memory, and network
  type.
- **Use case:** The normal way to build a new attacker or victim VM interactively.
- **Example:**
  ```bash
  File > New Virtual Machine > Typical > point to an ISO > set disk to 60GB > Finish
  ```
- **Explain:** Pick **Host-only** or a **Custom** network at creation time, not Bridged, if this VM
  will ever touch untrusted or malicious code.

### `vmrun start` / `vmrun stop`
- **What it does:** Starts or stops a VM from the command line, without opening the GUI.
- **Use case:** Scripting a lab reset: stop every VM, revert snapshots, start them again in order.
- **Example:**
  ```bash
  vmrun -T ws start "C:\VMs\Kali\Kali.vmx" nogui
  ```
- **Explain:** `-T ws` targets Workstation. `nogui` starts the VM headless. `stop` takes the same
  `.vmx` path plus `hard` or `soft` for the shutdown method.

### `vmrun list`
- **What it does:** Lists all currently running VMs.
- **Example:**
  ```bash
  vmrun list
  ```
- **Explain:** Useful in a script to confirm a VM actually started before running the next step.

---

## 3. Virtual disks

### `.vmdk` basics
- **What it does:** A `.vmdk` file is the virtual hard disk VMware presents to the guest OS.
- **Use case:** Understanding this matters when copying, resizing, or mounting a VM's disk outside
  the VM (for forensics or malware analysis).
- **Example:** A VM named `Victim` typically has `Victim.vmdk` (or split `-s001.vmdk` files) next
  to its `.vmx` file.
- **Explain:** Don't edit a `.vmdk` while its VM is running — power it off first.

### `vmware-vdiskmanager` — resizing a disk
- **What it does:** Grows (or shrinks/defragments) a virtual disk from the command line.
- **Use case:** A vulnerable VM download is too small for the tools you want to install.
- **Example:**
  ```bash
  vmware-vdiskmanager -x 80GB "C:\VMs\Victim\Victim.vmdk"
  ```
- **Explain:** `-x 80GB` sets the new maximum size. The guest OS still needs to extend its
  partition/filesystem afterward (e.g. `diskpart` on Windows, `growpart` on Linux) — this only
  resizes the virtual container.

### Thin vs thick provisioning
- **What it does:** Thin provisioning allocates disk space on the host as the guest writes data;
  thick provisioning reserves the full size up front.
- **Use case:** Thin provisioning saves host disk space across many lab VMs; thick provisioning
  gives slightly more consistent I/O performance.
- **Example:** Chosen in the New Virtual Machine Wizard disk screen, or via `-t 0` (thick) / default
  thin in `vmware-vdiskmanager -c`.
- **Explain:** For a lab with many short-lived VMs, thin is almost always the right default.

---

## 4. Networking modes (lab isolation)

### Bridged, NAT, Host-only, and Custom networks
- **What it does:** Determines what network a VM can reach. **Bridged** puts the VM directly on
  the physical LAN with its own IP. **NAT** shares the host's IP and outbound internet access.
  **Host-only** creates a private network between the host and its VMs, with no path to the
  physical LAN. **Custom** lets you create additional isolated `vmnetX` segments.
- **Use case:** This is the single most important setting for lab safety. An attacker VM and a
  victim VM should sit on a **Host-only** network or a dedicated **Custom** vmnet (e.g. `vmnet2`)
  so exploit traffic, malware beaconing, or scanning never reaches the real LAN or internet.
- **Example:** `Edit > Virtual Network Editor > Add Network... > VMnet2 > Host-only` then set both
  `Kali` and `Metasploitable` to use `VMnet2` in their VM settings.
- **Explain:** Never set a malware or exploit-testing VM to **Bridged** — that puts it on the same
  broadcast domain as production devices. Host-only/Custom networks keep traffic contained to the
  host.

---

## 5. Snapshots

### GUI: Take Snapshot / Revert to Snapshot
- **What it does:** Captures the VM's full state (disk, memory, settings) at a point in time, and
  restores it later.
- **Use case:** Snapshot a clean VM before running an exploit, malware sample, or risky config
  change, then revert instantly instead of rebuilding the VM.
- **Example:** `VM > Snapshot > Take Snapshot...` then later `VM > Snapshot > Revert to Snapshot`
- **Explain:** Take a snapshot immediately after a fresh OS install and patching — that becomes
  your reusable "clean slate."

### `vmrun snapshot` / `vmrun revertToSnapshot`
- **What it does:** Same snapshot operations, scriptable from the command line.
- **Example:**
  ```bash
  vmrun -T ws snapshot "C:\VMs\Victim\Victim.vmx" "clean-install"
  vmrun -T ws revertToSnapshot "C:\VMs\Victim\Victim.vmx" "clean-install"
  ```
- **Explain:** The quoted string is the snapshot name you chose. Scripting this lets a lab reset
  itself between CTF attempts or automated test runs.

---

## 6. Shared folders and drag-and-drop

### Disabling shared folders / drag-and-drop
- **What it does:** Workstation can expose a host folder inside the guest, or let files be dragged
  between host and guest.
- **Use case:** Convenient for moving tools into a lab VM — but it is also a direct bridge out of
  an otherwise isolated VM.
- **Example:** `VM > Settings > Options > Shared Folders > Disabled`, and uncheck
  `Enable drag and drop` / `Enable copy and paste` under `Options > Guest Isolation`.
- **Explain:** Disable both before running untrusted code in a VM — they are designed to punch a
  hole through VM isolation, which is exactly what you don't want for a malware sample.

---

## 7. ESXi basics for a more advanced home lab

### What ESXi is
- **What it does:** ESXi is a bare-metal (type-1) hypervisor installed directly on server hardware,
  with no host OS in between — unlike Workstation, which runs as an application on Windows/Linux.
- **Use case:** For a home lab outgrowing a single desktop, ESXi on a dedicated machine hosts many
  VMs (AD lab, vulnerable targets, attack boxes) that persist independently of any personal laptop.
- **Example:** Install ESXi from ISO onto a spare PC or a used enterprise server, then manage it
  from a browser via its web client.

### `esxcli` basics
- **What it does:** A command-line tool for managing an ESXi host directly (networking, storage,
  VM lifecycle) over SSH or the local shell.
- **Example:**
  ```bash
  esxcli network vswitch standard list
  esxcli vm process list
  ```
- **Explain:** `vswitch standard list` shows virtual switches on the host; `vm process list` shows
  running VMs with their World ID, useful for scripted management.

### Creating a VM via the ESXi web client
- **What it does:** The web UI's "Create/Register VM" wizard builds a new VM on the host.
- **Use case:** The normal, GUI-driven way to stand up a lab VM on ESXi.
- **Example:**
  ```bash
  vSphere Web Client > Virtual Machines > Create/Register VM > New VM > select datastore and ISO
  ```
- **Explain:** Since ESXi is managed entirely through its web UI (or vCenter), most day-to-day VM
  creation here is conceptual/GUI-driven rather than scripted, unlike `vmrun` on Workstation.

### Port groups and vSwitches for isolation
- **What it does:** A vSwitch is ESXi's virtual network switch; a port group is a labeled subset of
  a vSwitch that VMs attach to, optionally tagged to a VLAN.
- **Use case:** Same lab-isolation goal as Host-only on Workstation: create a vSwitch with no
  physical uplink, and a port group on it, so attacker/victim VMs on ESXi can't reach the real LAN.
- **Example:** `Networking > Virtual switches > Add standard virtual switch` (no physical NIC
  attached) then `Add port group` on that switch, named `lab-isolated`.
- **Explain:** A vSwitch with zero physical NICs attached is the ESXi equivalent of a Host-only
  network — traffic stays contained to VMs on that port group.

---

## 8. OVF/OVA import and export

### `ovftool` — importing a prebuilt vulnerable VM
- **What it does:** Converts and imports/exports VMs in the OVF/OVA format, which many prebuilt
  vulnerable VMs (VulnHub, some CTF images) ship in.
- **Use case:** Deploying a downloaded vulnerable VM into Workstation or ESXi without manually
  recreating its configuration.
- **Example:**
  ```bash
  ovftool "Metasploitable2.ova" "C:\VMs\Metasploitable2\Metasploitable2.vmx"
  ```
- **Explain:** The first argument is the source `.ova`/`.ovf`, the second is the destination —
  a local `.vmx` path for Workstation, or a `vi://user:pass@esxi-host` URI to deploy straight to
  ESXi.

---

## 9. Nested virtualization

### `vhv.enable = "TRUE"` in the `.vmx` file
- **What it does:** Enables nested virtualization, letting a VM itself run a hypervisor (e.g. Kali
  running VirtualBox, or a nested ESXi for vSphere practice).
- **Use case:** Running a second layer of virtualization inside a lab VM, useful for practicing
  vSphere administration or running Kali with its own VMs without consuming separate host
  resources.
- **Example:** Power off the VM, edit its `.vmx` file, and add or change this line:
  ```text
  vhv.enable = "TRUE"
  ```
- **Explain:** The VM's own CPU must also expose virtualization extensions to its guest, which this
  setting enables; the physical host CPU still needs VT-x/AMD-V support regardless.

---

## 10. Accessing a VMware VM over SSH

### Host-only / Custom network IP
- **What it does:** Reaches the guest directly over a Host-only or isolated Custom `vmnet`.
- **Example:** Inside the guest: `ip a` or `ipconfig`, then from the host: `ssh user@192.168.x.x`
- **Explain:** See [ssh-remote-access.md](ssh-remote-access.md) for installing/enabling an SSH
  server on the guest and the full set of connection, key, and hardening details.
