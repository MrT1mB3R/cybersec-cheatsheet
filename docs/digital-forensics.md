# Digital Forensics and Incident Response (DFIR)

This page picks up where the blue-team incident-first-response sections leave off
(see [Windows Blue Team - Section 8](windows-blue-team.md) and
[Linux Blue Team - Section 10](linux-blue-team.md)): once a host is isolated and volatile
data is noted, this is how you actually **acquire and analyze evidence** - disk images,
memory captures, filesystem artifacts, and timelines - and how to write up what you found.

> Always work on a **copy** of evidence, never the original. Hash everything immediately
> after acquisition, and hash it again before analysis - a mismatch means the evidence is
> compromised. Document every action with timestamps for chain of custody. This page
> assumes a lab/CTF/authorized-IR context.

---

## 1. Chain of custody basics (concept)

### What chain of custody is and why it matters
- **What it does (concept):** Chain of custody is the documented, unbroken record of who
  collected a piece of evidence, where, when, and who has handled or accessed it since -
  proving the evidence presented at the end is the same evidence collected at the start,
  unaltered.
- **Use case:** Without it, a defense attorney (or, in a corporate context, HR/legal) can
  argue the evidence was tampered with or simply isn't the same file, making the finding
  inadmissible or non-actionable. Even outside a legal case, a broken chain of custody
  destroys your own confidence that the "disk image" you're analyzing is actually the disk
  you pulled off the suspect machine.
- **Explain:** This applies even in a CTF or lab exercise - building the habit now means you
  won't have to relearn it under pressure during a real incident.

### What a chain-of-custody form typically records
- **What it does:** A chain-of-custody form is a simple log, usually one row per
  transfer/access, covering five things: **who** (name of the person handling it), **what**
  (description of the evidence - device serial number, image filename, hash), **when**
  (date and time of collection or transfer), **where** (location collected from, and
  storage location afterward), and **hash** (the cryptographic hash computed at each
  handoff, proving nothing changed).
- **Use case:** Fill one out the moment you touch the original evidence, and update it every
  time the evidence (or a verified copy of it) changes hands - handed to another analyst,
  moved to different storage, or pulled out for analysis.
- **Explain:** The hash field is what ties this section to [Section 2](#2-hashing-evidence-for-integrity)
  below - a form with no hash recorded is far weaker, because there's no way to later prove
  the file referenced on the form is unaltered.

---

## 2. Hashing evidence for integrity

### Hash immediately after acquisition (Linux)
- **What it does:** Computes a SHA-256 hash of an acquired disk or memory image right after
  it finishes copying.
- **Use case:** This hash becomes your evidence's fingerprint for the rest of the
  investigation - every later copy, or the original itself before analysis, gets re-hashed
  and compared against this first value.
- **Example:**
  ```bash
  sha256sum evidence.img > evidence.img.sha256
  ```
- **Explain:** Run this the moment acquisition finishes, before the image is copied anywhere
  else or opened by any tool. This is the same `sha256sum` used for general integrity
  checking in [Linux Blue Team - Section 7](linux-blue-team.md), applied here specifically
  to forensic evidence rather than system files.

### Hash immediately after acquisition (Windows)
- **Example:**
  ```bash
  Get-FileHash -Algorithm SHA256 evidence.img | Tee-Object -FilePath evidence.img.sha256.txt
  ```
- **Explain:** `Get-FileHash` is PowerShell's native hashing cmdlet; `Tee-Object` both prints
  the result and saves it to a file in one step, so you have a record without a second
  command.

### Re-hash before analysis
- **What it does:** Computes the hash again, right before you start analyzing the image,
  and compares it to the value recorded at acquisition time.
- **Use case:** Confirms the copy you are about to analyze is bit-for-bit identical to what
  was acquired - whether it sat on a shelf for a week or was copied across three machines to
  reach your analysis workstation.
- **Example:**
  ```bash
  sha256sum -c evidence.img.sha256
  ```
- **Explain:** `-c` reads the saved hash file and reports whether the current file matches.
  A mismatch here means the evidence was altered or corrupted somewhere in transit - **stop
  and investigate the discrepancy before proceeding with analysis**; do not continue working
  from evidence that fails this check.

---

## 3. Disk imaging

### `dd` - basic bit-for-bit image (Linux)
- **What it does:** Copies a disk device byte-for-byte into a single image file, including
  unallocated space, slack space, and deleted-but-not-overwritten data that a normal file
  copy would never capture.
- **Use case:** The fundamental disk acquisition step - everything in [Section 6](#6-diskfilesystem-analysis-basics)
  depends on having an image like this to work from, rather than analyzing a live, changing
  disk.
- **Example:**
  ```bash
  sudo dd if=/dev/sdX of=evidence.img bs=4M status=progress
  ```
- **Explain:** `if=/dev/sdX` the source device (identify it with `lsblk` first - imaging the
  wrong device destroys nothing on the source but wastes time and disk space on the wrong
  target); `of=evidence.img` the output file; `bs=4M` reads in 4MB blocks for reasonable
  speed; `status=progress` shows a running byte count so you can tell it's still working
  during a long image.

### `dcfldd` - the forensics-aware alternative
- **What it does:** A fork of `dd` built specifically for forensic acquisition - it adds
  on-the-fly hashing and cleaner progress reporting that plain `dd` lacks.
- **Use case:** Preferred over plain `dd` when it's available, because it produces the
  integrity hash from [Section 2](#2-hashing-evidence-for-integrity) as part of the same
  acquisition step, rather than as a separate command run afterward.
- **Example:**
  ```bash
  sudo dcfldd if=/dev/sdX of=evidence.img bs=4M hash=sha256 hashlog=evidence.sha256.log
  ```
- **Explain:** `hash=sha256` computes the hash while copying; `hashlog=` writes it to a file.
  This produces the chain-of-custody hash and the image in one pass, so there's no gap where
  an unhashed image exists.

### FTK Imager (concept)
- **What it does (concept):** FTK Imager is a free GUI disk-imaging tool, common on Windows,
  that creates forensic images (raw `.dd`/`.img`, or the `.E01` "Expert Witness" format which
  bundles the image with embedded metadata and a built-in integrity hash) and can also
  preview a drive's contents without altering it.
- **Use case:** The go-to tool when you need to image a Windows machine's drive without a
  Linux boot environment, or when a case specifically calls for the `.E01` format that many
  commercial forensic suites (and courts) expect.
- **Explain:** Its "create disk image" wizard walks through source selection, destination
  format, and automatically computes and stores a hash alongside the image - functionally
  the same integrity guarantee as `dcfldd`, just through a GUI aimed at non-command-line
  analysts.

---

## 4. Memory acquisition

### Why memory must be captured before shutdown
- **What it does (concept):** RAM is volatile - its contents disappear the instant power is
  lost. Anything that exists only in memory (a fileless payload, decrypted strings, an
  attacker's still-open shell, encryption keys) is gone forever after a shutdown or reboot.
- **Use case:** This is the single most common forensics mistake: panicking and powering off
  a compromised host "to be safe." Memory acquisition must happen **before** any shutdown,
  reboot, or even a graceful service restart that might flush relevant process memory.
- **Explain:** This is the same principle covered from the triage side in
  [Windows Blue Team - Section 8](windows-blue-team.md) and
  [Linux Blue Team - Section 10](linux-blue-team.md) - this section covers actually
  performing the full capture, not just the quick triage snapshots those sections describe.

### winpmem (concept, Windows)
- **What it does (concept):** winpmem is a free, open-source memory acquisition tool for
  Windows that dumps the full contents of physical RAM to a file, using a kernel driver to
  read memory that user-mode tools can't access directly.
- **Use case:** The standard free option when DumpIt isn't available or you need a
  scriptable/command-line capture rather than DumpIt's one-click interface.
- **Example:**
  ```bash
  winpmem.exe memory.aff4
  ```
- **Explain:** Run from an elevated command prompt; the output defaults to the AFF4 forensic
  container format, which bundles the raw memory image with metadata. Copy the result
  straight to external storage - writing it to the same disk you're investigating can
  overwrite evidence in unallocated space.

### DumpIt (concept, Windows)
- **What it does (concept):** A simpler, one-click memory acquisition tool for Windows -
  double-click and it dumps RAM to a file in the same folder, with minimal prompts.
- **Use case:** Preferred when a responder needs the simplest possible tool to hand to
  someone less comfortable with the command line, or for quick acquisition on a machine
  where you don't want to risk a command-line typo.
- **Explain:** Like winpmem, run it from external media (USB) and write the output to
  external storage, not the suspect drive itself.

### LiME (concept, Linux)
- **What it does (concept):** LiME (Linux Memory Extractor) is a loadable kernel module that
  dumps RAM on Linux systems, either to a local file or streamed over the network to an
  analysis host.
- **Use case:** The standard Linux equivalent of winpmem/DumpIt - necessary because, unlike
  Windows, there's no single built-in memory-dump utility that works across all Linux
  kernel versions.
- **Explain:** LiME must be compiled against the **exact** kernel version of the target
  machine, which is why experienced teams pre-build and stage LiME modules for their
  critical servers' kernel versions ahead of time, rather than trying to compile one during
  an active incident (the same caution noted for `avml` in
  [Linux Blue Team - Section 10](linux-blue-team.md)).

---

## 5. Memory analysis with Volatility 3

### Process list from a memory image
- **What it does:** Parses the acquired memory image's kernel structures to reconstruct the
  list of processes that were running at the moment of capture.
- **Use case:** The starting point for any memory analysis - get the process list, then
  decide which processes deserve a closer look (unexpected names, odd parent/child
  relationships, processes with no matching entry in the live triage data you captured
  earlier).
- **Example:**
  ```bash
  vol -f memory.img windows.pslist
  ```
- **Explain:** `-f memory.img` points Volatility at the acquired image; `windows.pslist`
  walks the kernel's doubly-linked list of `EPROCESS` structures - the same data structure
  Windows itself uses, so this is a direct read of what the OS believed was running, not a
  guess.

### Network connections from memory
- **Example:**
  ```bash
  vol -f memory.img windows.netscan
  ```
- **Explain:** `netscan` finds network connection structures in memory even after the
  connection has closed, which a live `netstat`/`ss` snapshot can't do - useful for spotting
  a short-lived command-and-control connection that's long gone by the time you're analyzing
  the image.

### Process command lines
- **Example:**
  ```bash
  vol -f memory.img windows.cmdline
  ```
- **Explain:** Recovers the full command line each process was launched with - the same
  value Event ID 4688 captures live (see
  [Windows Blue Team - Section 1](windows-blue-team.md)), but reconstructed after the fact
  from memory, which works even if process-creation auditing was never enabled on the host.

### Why memory analysis reveals things live triage missed
- **What it does (concept):** Memory holds artifacts that never touch disk and that attacker
  anti-forensics techniques specifically target when erasing evidence from logs and disk.
- **Use case:** Two common examples: a process whose code section was modified after launch
  (process injection - the malicious code never existed as a file, only as injected memory),
  and log entries an attacker cleared from disk (Event ID 1102,
  [Windows Blue Team - Section 1](windows-blue-team.md)) that may still be sitting in the
  memory-resident log buffer or cache at capture time.
- **Explain:** This is why a full memory capture is worth the effort beyond the quick
  process/connection snapshots in [Section 4](#4-memory-acquisition) - those snapshots show
  what a live tool *reports*, while a full memory image lets Volatility cross-check that
  report against the raw kernel structures underneath it.

---

## 6. Disk/filesystem analysis basics

### Mounting an image read-only
- **What it does:** Attaches an acquired disk image to the filesystem so its files are
  browsable, without any possibility of writing to it.
- **Use case:** The safest way to casually look through a filesystem's structure before
  reaching for more specialized tools - but only ever mount a **copy** of the evidence, and
  always with the read-only flag.
- **Example:**
  ```bash
  sudo mount -o ro,loop image.img /mnt
  ```
- **Explain:** `ro` forces read-only (never omit this on evidence); `loop` lets a regular
  file be mounted as if it were a block device. Unmount with `sudo umount /mnt` when done.

### The Sleuth Kit - `fls` (file listing)
- **What it does:** Lists files and directories inside a disk image directly from the
  filesystem metadata, without mounting it - including deleted entries still present in the
  metadata.
- **Use case:** Preferred over mounting when you want to see deleted files, or when you don't
  want to mount the image at all (mounting, even read-only, touches some filesystem metadata
  like access times on certain filesystems/configurations).
- **Example:**
  ```bash
  fls -r -m / evidence.img > bodyfile.txt
  ```
- **Explain:** `-r` recurses into subdirectories; `-m /` outputs in "bodyfile" format
  (prefixed with the mount point `/`) - the exact input format
  [log2timeline/plaso](#7-timeline-analysis) expects, which is why this command and the
  timeline tooling in the next section fit together directly.

### The Sleuth Kit - `icat` (file extraction by inode)
- **What it does:** Extracts the raw content of a file from a disk image using its inode
  number, rather than its path - which works even for a deleted file whose directory entry
  is gone but whose inode and data blocks haven't been overwritten yet.
- **Use case:** Recovering a specific deleted file once `fls` has shown you its inode number
  in the listing.
- **Example:**
  ```bash
  icat evidence.img 12345 > recovered_file.bin
  ```
- **Explain:** `12345` is the inode number from the `fls` output. The recovered file may be
  partial or corrupted if some of its data blocks have already been reused by the
  filesystem - this is expected, and the file should still be hashed and documented like any
  other recovered evidence.

### Autopsy (concept)
- **What it does (concept):** A free GUI frontend built on top of The Sleuth Kit, providing
  file browsing, deleted-file recovery, timeline generation, keyword search, and hash
  filtering in one interface rather than a series of separate command-line tools.
- **Use case:** Preferred for a full case review, especially when working through a large
  image or when a non-command-line analyst needs to review the same evidence - it wraps
  `fls`/`icat`-equivalent functionality and the timeline capability from
  [Section 7](#7-timeline-analysis) into a single project.
- **Explain:** Autopsy organizes work into "cases," each pointing at one or more acquired
  images, and keeps its own analysis notes separate from the original evidence files - so
  your working notes never risk modifying the evidence itself.

---

## 7. Timeline analysis

### What super-timelines are and why they matter
- **What it does (concept):** A super-timeline merges timestamps from many different sources
  on one system - filesystem metadata (created/modified/accessed times), log entries
  (auth logs, event logs), registry key last-write times, browser history, and more - into
  a single, chronologically sorted view.
- **Use case:** Attacker activity rarely shows up clearly in any single source alone, but
  correlating *across* sources often does: a file created, immediately followed by a
  registry Run-key write, immediately followed by a new scheduled task
  ([Windows Blue Team - Section 3](windows-blue-team.md)) in the same few seconds is a much
  stronger signal together than any one event is alone.
- **Explain:** Building one by hand from separate tools is tedious and easy to get wrong
  (different tools format timestamps differently, use different time zones) - which is
  exactly the gap log2timeline/plaso fills.

### log2timeline/plaso (concept)
- **What it does (concept):** plaso (the engine) and its `log2timeline.py` front end
  automatically parse dozens of artifact types - filesystem metadata, Windows Event Logs,
  registry hives, browser history, and more - out of a disk image and normalize every
  timestamp into one unified timeline format.
- **Use case:** The standard tool for building a super-timeline without manually
  writing parsers for each artifact type; its output feeds into `psort.py` to filter, sort,
  and export the final timeline (e.g. to CSV) for review.
- **Example:**
  ```bash
  log2timeline.py timeline.plaso evidence.img
  psort.py -o l2tcsv -w timeline.csv timeline.plaso
  ```
- **Explain:** The first command scans the image and writes every parsed event into a
  `.plaso` storage file (this step can take a long time on a large image); the second
  (`psort.py`) reads that storage file and exports it to a human-reviewable CSV, sorted
  chronologically.

### A simpler manual alternative: `find -newer`
- **What it does:** Lists files modified more recently than a given reference file's
  timestamp, using tools already present on any Linux system.
- **Use case:** When a full plaso run is overkill - for example, you already have a rough
  idea of when the incident started (from a log entry or alert time) and just want a quick
  list of what changed on disk since then.
- **Example:**
  ```bash
  touch -t 202612200900 /tmp/reference && sudo find / -newer /tmp/reference -type f 2>/dev/null
  ```
- **Explain:** `touch -t` creates a reference file stamped with the time you care about
  (here, 2026-12-20 09:00); `find -newer` then lists every file modified after that
  reference's timestamp. Fast and dependency-free, but far less complete than a proper
  timeline - it only sees filesystem mtimes, missing log-based and registry-based events
  entirely.

---

## 8. Windows-specific artifacts

### Prefetch files
- **What it does (concept):** Windows creates a `.pf` file in `C:\Windows\Prefetch` the
  first time (and updates it every subsequent time) a program runs, recording the program's
  name, run count, and last-run timestamps, to speed up future launches.
- **Use case:** Strong evidence a specific executable ran on this machine, even if the
  executable itself has since been deleted - the Prefetch entry often outlives the malware
  that created it.
- **Explain:** Extract and parse Prefetch files with a tool like `PECmd` (Eric Zimmerman's
  tools) to get a readable run count and timestamp list per program - raw `.pf` files are
  binary and not directly readable.

### Amcache and Shimcache (concept)
- **What it does (concept):** Both are Windows artifacts that record evidence of program
  execution from a different angle than Prefetch: **Amcache** (`Amcache.hve`, a registry
  hive) records file metadata (path, hash, first-seen time) for executables that have run;
  **Shimcache** (`AppCompatCache`, inside the `SYSTEM` hive) was designed for application
  compatibility but incidentally records a list of executed file paths and modification
  times.
- **Use case:** Cross-referencing Prefetch, Amcache, and Shimcache together is a standard
  "did this program ever run on this machine" check - each has slightly different blind
  spots (Shimcache records a path even for programs that didn't successfully launch in some
  Windows versions; Amcache's accuracy varies by Windows version), so agreement across
  multiple sources is stronger evidence than any one alone.
- **Explain:** Extract with `RegRipper` (see below) or dedicated parsers like
  `AmcacheParser`/`AppCompatCacheParser` (also Eric Zimmerman's tools).

### Registry hives as forensic artifacts
- **What it does (concept):** The Windows registry is stored on disk as several binary
  files ("hives") that persist system and per-user configuration - the most forensically
  valuable are `NTUSER.DAT` (per-user settings, one per user profile, in that user's
  profile root), `SYSTEM` (hardware, services, and the Shimcache mentioned above), and
  `SOFTWARE` (installed software, including Amcache-adjacent data and the Run keys from
  [Windows Blue Team - Section 3](windows-blue-team.md)).
- **Use case:** Because these are files on disk, they can be pulled directly from an
  acquired disk image and analyzed offline - you don't need the machine running, and you
  can analyze a hive from a point-in-time image rather than only the registry's current
  live state.
- **Explain:** On a live system these paths are locked by the OS; from an offline image
  (mounted read-only per [Section 6](#6-diskfilesystem-analysis-basics)) they're just
  ordinary files you can copy out and parse.

### `$MFT` and the USN Journal (concept)
- **What it does (concept):** On NTFS, the `$MFT` (Master File Table) is the filesystem's
  own master record of every file and directory, including deleted entries not yet
  overwritten; the **USN Journal** (`$Extend\$UsnJrnl`) is a separate running log of every
  change made to the filesystem - file created, renamed, deleted, overwritten - each with a
  timestamp.
- **Use case:** The USN Journal in particular is extremely valuable for timeline work,
  because it records file-system activity history directly, independent of whether the
  files involved still exist - it can show a file was created and deleted within seconds,
  something the current filesystem state alone would never reveal.
- **Explain:** Parse `$MFT` with a tool like `MFTECmd` and the USN Journal with
  `MFTECmd`'s journal mode or a dedicated USN parser; both only work against an offline
  image or a raw extracted copy of these files, since they're normally locked on a live
  system.

### RegRipper (concept)
- **What it does (concept):** A free, plugin-based tool that extracts and interprets
  specific, known-useful keys out of registry hives, producing readable reports instead of
  requiring manual navigation of raw binary registry data.
- **Use case:** The standard way to pull Run keys, Shimcache, recently-used file lists, USB
  device history, and dozens of other artifacts out of `SYSTEM`/`SOFTWARE`/`NTUSER.DAT`
  hives extracted from an image, without hand-parsing registry binary structures.
- **Example:**
  ```bash
  rip.pl -r SYSTEM -p shimcache
  ```
- **Explain:** `-r` points at the extracted hive file; `-p` selects which plugin (artifact
  type) to extract. Run multiple plugins against the same hive to pull different artifact
  categories from one file.

---

## 9. Linux-specific artifacts

> Bash history files are already covered as a red-team-relevant artifact in
> [Linux Red Team](linux-red-team.md) - this section adds the artifacts that matter
> specifically for forensic reconstruction after the fact.

### `/var/log` persistence across reboots
- **What it does (concept):** Most Linux log files under `/var/log` (auth logs, application
  logs, cron logs) are written to disk and persist across a reboot by default, unlike purely
  in-memory state.
- **Use case:** This is why, even after a host has been rebooted (losing the memory-only
  evidence described in [Section 4](#4-memory-acquisition)), the on-disk log history under
  `/var/log` is often still intact and worth pulling into your timeline - don't assume a
  reboot erased everything.
- **Explain:** Rotated/compressed older logs (`auth.log.1`, `auth.log.2.gz`) commonly sit
  alongside the active log file - check for and decompress these too; an attacker's activity
  may have been pushed into a rotated file by the time you look.

### systemd journal persistence
- **What it does:** Checks whether the systemd journal is configured to persist to disk
  (`/var/log/journal`) across reboots, versus the default volatile-only (`/run/log/journal`,
  lost on reboot) configuration on some distributions.
- **Use case:** Knowing which mode a host was in tells you whether journal data from before
  a reboot is recoverable at all - critical to check early, since it changes whether
  `journalctl` history survives the containment/reboot decision discussed in the blue-team
  incident-response sections.
- **Example:**
  ```bash
  journalctl --list-boots
  ```
- **Explain:** Lists every boot session the journal has records for, each with its boot ID
  and the time range covered. If only the current boot appears, the journal is likely
  volatile-only (or was only recently made persistent); multiple prior boots listed confirms
  persistent storage has been capturing journal data across reboots.

### Deleted-but-open file recovery with `lsof`
- **What it does:** `lsof` can show a file marked `(deleted)` that a running process still
  holds an open file handle to - the file's directory entry is gone, but its data blocks
  are still allocated as long as that process keeps the handle open.
- **Use case:** A common cleanup mistake by attackers (or legitimate log rotation gone
  wrong): a process deletes its own log or payload file to hide it, while continuing to
  write to or read from the now-unlinked file - the data is still fully recoverable while
  that process stays running.
- **Example:**
  ```bash
  sudo lsof +L1
  ```
- **Explain:** `+L1` lists open files with a link count of 1 or less that have been
  unlinked (deleted) while still held open - exactly the "deleted but still open" case. This
  overlaps with the odd-process-location check in
  [Linux Blue Team - Section 4](linux-blue-team.md), but specifically surfaces files, not
  just process executable paths.

### Recovering a deleted-but-open file via `/proc/PID/fd`
- **What it does:** Once `lsof +L1` identifies the PID and file descriptor number holding a
  deleted file open, the live data can be copied straight out of `/proc` before the process
  exits (which releases the data for real).
- **Example:**
  ```bash
  sudo cp /proc/1234/fd/7 recovered_log.txt
  ```
- **Explain:** `1234` is the PID from the `lsof` output, `7` is the file descriptor number
  shown in the same output. Copy it off immediately - if that process exits or closes the
  descriptor, the data is gone for good, since nothing else was holding it.

---

## 10. Reporting an incident timeline

### Template structure
- **What it does:** A simple, consistent structure for writing up an incident after the
  technical work (acquisition, analysis, timeline-building) is done, so findings are usable
  by people who weren't doing the hands-on analysis - management, legal, other responders.
- **Use case:** Use this as the skeleton for every incident report, filling in only what you
  actually established with evidence - leave a section brief rather than speculating to fill
  space.
- **Example structure:**
  ```
  Detection time:      When and how the incident was first noticed (alert, user report, etc.)
  Scope:               Which hosts, accounts, and data were affected
  Root cause:           How the attacker got in / what caused the incident
  Actions taken:        Containment, eradication, and recovery steps performed, with timestamps
  Evidence references:  Pointers to acquired images, hashes, and extracted artifacts (Sections 2-9)
  Remediation:          Fixes applied and still outstanding, to prevent recurrence
  ```
- **Explain:** **Detection time** and **Scope** set the frame; **Root cause** is usually the
  hardest section to fill with confidence and should cite the specific evidence (a
  Sysmon event, a Prefetch entry, a timeline correlation) that supports the conclusion
  rather than asserting it. **Evidence references** should point to the hashes recorded
  in [Section 2](#2-hashing-evidence-for-integrity) so anyone reviewing the report later can
  verify the underlying evidence hasn't changed.

### Tying back to "lessons learned"
- **What it does (concept):** Both blue-team guides end their incident-response sections
  with a "document: timeline, IOCs, and lessons learned" step
  ([Windows Blue Team - Section 8](windows-blue-team.md)) - this report *is* that
  documentation, formalized.
- **Use case:** The **Remediation** field is where the "lessons learned" framing lives in
  this template: what specific control gap let this happen, and what's being done about it
  (a missing ASR rule, a weak sudoers entry, a LAPS gap) - framed as concrete follow-up
  items, not just a narrative of what happened.
- **Explain:** A report that stops at "here's what the attacker did" without a Remediation
  section misses the entire point of writing it - the value of DFIR work is in preventing
  a repeat, and that only happens if the gap gets fixed, tracked, and verified closed.
