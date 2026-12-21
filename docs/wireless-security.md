# Wireless Security

Commands and concepts for testing Wi-Fi security on **your own isolated test access point** or
during a **signed, explicitly wireless-scoped** penetration test engagement.

> **Wireless signals don't respect property lines the way wired networks do.** Capturing traffic,
> deauthenticating clients, or attacking a network you don't own — even "just to test" — is
> illegal in virtually every country, and it is immediately obvious once someone checks a spectrum
> analyzer, a nearby IDS sensor, or their router's own logs. A packet you inject or a client you
> deauth travels over open air to every device in range, not just the one you intended.
> Everything on this page requires either **your own isolated test AP** (easiest: a cheap router
> flashed for lab use, or a `hostapd`-based virtual AP on hardware you control) or a **signed
> pentest engagement whose scope explicitly includes wireless testing**. Do not point any tool on
> this page at an SSID you do not own or have written authorization to test.

Shell used: **bash**, with the `aircrack-ng` suite, `hashcat`, and (optionally) `reaver`/`bully`
and `kismet` installed. Most of this assumes a Linux attack host (Kali or similar).

---

## 1. Requirements: monitor-mode-capable hardware

### Why not every adapter works
- **What it does:** Packet capture and injection on Wi-Fi requires the wireless adapter's driver and firmware to support **monitor mode** (receiving all frames on a channel, not just those addressed to you) and **packet injection** (sending crafted frames, needed for deauth).
- **Use case:** Most laptop-built-in Wi-Fi chipsets (especially Intel) support monitor mode for *receiving* but block injection, which silently breaks the handshake-capture workflow in section 4. Check this before buying hardware or starting a lab.
- **Example:** `airmon-ng` (no arguments)
- **Explain:** Lists detected wireless interfaces and the driver/chipset behind each one, which you then cross-check against the Aircrack-ng wiki's compatibility list.

### Checking your adapter with `iw list`
- **What it does:** Queries the kernel's `nl80211` wireless subsystem for every mode and feature the adapter's driver reports supporting.
- **Use case:** Confirms monitor mode is listed under "Supported interface modes" before you waste time trying to enable it on hardware that can't do it.
- **Example:**
  ```bash
  iw list | grep -A 10 "Supported interface modes"
  ```
- **Explain:** `-A 10` prints the 10 lines after the match, which is enough to see the full mode list (`managed`, `monitor`, `AP`, etc). No `monitor` entry means stop here — that adapter cannot do this.

### Commonly recommended chipsets (generic, lab use)
- **What it does:** Certain Wi-Fi chipset families have long-standing, well-maintained Linux driver support for monitor mode and injection.
- **Use case:** USB adapters built around **Atheros** (e.g. AR9271) or **Ralink/MediaTek** (e.g. RT3070, RT5370) chipsets are commonly recommended in beginner wireless-security labs specifically because their drivers (`ath9k_htc`, `rt2800usb`) have mature injection support upstream in the Linux kernel. This is general chipset guidance, not an endorsement of any specific product — check current driver support before buying anything.
- **Example:** `lsusb` (after plugging in an adapter, to see its reported chipset/vendor ID)
- **Explain:** Cross-reference the vendor:product ID `lsusb` prints against the Aircrack-ng compatibility wiki for that chipset's current injection status.

---

## 2. Putting an adapter into monitor mode

### Killing interfering processes
- **What it does:** `airmon-ng check kill` stops processes (typically `NetworkManager`, `wpa_supplicant`) that can interfere with monitor mode by resetting the interface back to managed mode mid-capture.
- **Use case:** Run this before every capture session — a half-killed capture caused by NetworkManager silently reclaiming the interface is one of the most common beginner frustrations with this workflow.
- **Example:**
  ```bash
  sudo airmon-ng check kill
  ```
- **Explain:** This disables normal Wi-Fi connectivity on the host for the duration of the test (you'll lose any existing Wi-Fi internet connection on that adapter) — expected and reversible with a reboot or by restarting `NetworkManager` afterward.

### Enabling monitor mode
- **Example:**
  ```bash
  sudo airmon-ng start wlan0
  ```
- **Explain:** Creates a new monitor-mode interface, typically named `wlan0mon` (older driver/airmon-ng versions may instead rename `wlan0` in place). The exact name is printed in the command's output — use that name in every later step.

### Confirming the interface is in monitor mode
- **What it does:** Checks the operating mode the kernel currently has set for the interface.
- **Use case:** A quick sanity check before moving on — if this still reports `Mode:Managed`, the earlier steps didn't take and nothing downstream will work.
- **Example:**
  ```bash
  iwconfig wlan0mon
  iw dev
  ```
- **Explain:** `iwconfig` prints `Mode:Monitor` on success. `iw dev` (newer, `iwconfig`-independent) lists all wireless interfaces along with their current type; look for `type monitor` under the interface you created.

---

## 3. Discovering nearby networks

### Scanning with `airodump-ng`
- **Example:**
  ```bash
  sudo airodump-ng wlan0mon
  ```
- **Explain:** Puts the adapter in a channel-hopping scan and lists every access point and client it hears, refreshing continuously until you press `Ctrl+C`.

### Reading the output columns
- **What it does:** Each row in `airodump-ng`'s live output describes one detected access point (top table) or client (bottom table, associated to a BSSID above it).
- **Use case:** You need to read this correctly before targeting anything — picking the wrong BSSID means attacking the wrong network.
- **Explain:**
  - `BSSID` — the access point's MAC address, the unique identifier you'll target in section 4.
  - `PWR` — signal strength (less negative is stronger; `-30` is very close, `-80` is far/weak).
  - `CH` — the Wi-Fi channel the AP is broadcasting on.
  - `ENC` — encryption in use (`OPN` open/none, `WEP`, `WPA`/`WPA2`, `WPA3`).
  - `ESSID` — the human-readable network name (SSID). This can be spoofed or blank/hidden, so always confirm by BSSID, not name.

### Identifying your own test AP before doing anything else
- **What it does:** Matches the `BSSID` column against the MAC address printed on your own test router's label or admin page.
- **Use case:** This is the mandatory checkpoint before any attack command in this document. A busy apartment building or office can show dozens of APs with similar or identical ESSIDs (`NETGEAR`, `TP-Link_XXXX`) — ESSID alone is not enough to confirm you have the right, authorized target.
- **Example:**
  ```bash
  sudo airodump-ng --bssid AA:BB:CC:DD:EE:FF wlan0mon
  ```
- **Explain:** `--bssid` filters the scan to show only the one network you specify, confirming you can see it and what channel it's currently on before you move to targeted capture.

---

## 4. Capturing a WPA/WPA2 handshake

> **Deauth only ever against your own test AP and your own test client.** Forcing a reconnect on
> a device or network you don't control and haven't been authorized to test is both illegal and
> immediately disruptive to whoever is using that network.

### Targeted capture with `airodump-ng`
- **Example:**
  ```bash
  sudo airodump-ng --bssid AA:BB:CC:DD:EE:FF -c 6 -w handshake wlan0mon
  ```
- **Explain:** `--bssid` locks the capture to your target AP, `-c 6` locks it to that AP's channel (no channel-hopping, so you don't miss frames), and `-w handshake` writes the capture to files prefixed `handshake` (e.g. `handshake-01.cap`) in the current directory.

### Forcing a reconnect with `aireplay-ng --deauth`
- **Example:**
  ```bash
  sudo aireplay-ng --deauth 10 -a AA:BB:CC:DD:EE:FF -c 11:22:33:44:55:66 wlan0mon
  ```
- **Explain:** `--deauth 10` sends 10 deauthentication frames. `-a` is the target AP's BSSID. `-c` is the target client's MAC (omit `-c` to deauth all clients on that AP, which is noisier and affects every connected device — prefer targeting your own single lab client). The client, following normal Wi-Fi behavior, automatically reconnects and re-performs the WPA 4-way handshake, which the `airodump-ng` capture running in section 4's first step records.

### What a successful capture looks like
- **What it does:** `airodump-ng` prints a status indicator in its top-right corner once it has captured a complete 4-way handshake for the AP it's watching.
- **Use case:** Confirms you have what you need before stopping the capture — no point cracking a `.cap` file that never actually got the handshake.
- **Example:** look for `WPA handshake: AA:BB:CC:DD:EE:FF` in the running `airodump-ng` window
- **Explain:** This line only appears once all four EAPOL frames of the handshake have been seen. If a deauth round doesn't produce it, repeat the `aireplay-ng --deauth` step — some clients take a couple of tries to reconnect.

---

## 5. Cracking a captured handshake

> This only works against **weak, dictionary-guessable passphrases**. A strong WPA2 passphrase
> (long, random, not based on a word) is not practically crackable this way — see
> `linux-red-team.md` section 9 for the general password-cracking background (`hashcat`/`john`
> fundamentals) this section builds on.

### Cracking with `aircrack-ng` and a wordlist
- **Example:**
  ```bash
  aircrack-ng -w /usr/share/wordlists/rockyou.txt -b AA:BB:CC:DD:EE:FF handshake-01.cap
  ```
- **Explain:** `-w` points to a wordlist, `-b` filters to the specific BSSID inside the capture file (a `.cap` may contain data for multiple networks). Each candidate password is hashed and checked against the captured handshake until one matches or the wordlist is exhausted.

### Faster cracking with hashcat (GPU-accelerated)
- **What it does:** `hashcat` mode `22000` is the modern, unified WPA/WPA2 mode that converts a `.cap`/`.pcapng` capture directly and cracks it using GPU compute, which is dramatically faster than `aircrack-ng`'s CPU-only approach for large wordlists.
- **Use case:** The practical choice once you have more than a small wordlist to try, or want to add rule-based mutations (`-r`) on top of a base wordlist.
- **Example:**
  ```bash
  hashcat -m 22000 -a 0 handshake.hc22000 /usr/share/wordlists/rockyou.txt
  ```
- **Explain:** `-m 22000` selects the WPA-PBKDF2-PMKID+EAPOL mode. `-a 0` is straight wordlist-attack mode. The capture needs converting first with `hcxpcapngtool -o handshake.hc22000 handshake-01.cap` (from the `hcxtools` package) before this command will accept it.

### Why this only works on weak passwords
- **What it does:** Both tools are performing an **offline dictionary/brute-force attack**: they're testing guesses against a cryptographic value derived from the passphrase, with no rate-limiting since there's no live server to lock them out.
- **Use case:** This explains the scope of the finding when reporting: cracking succeeds in seconds against a password from `rockyou.txt` and is computationally infeasible (effectively forever, even on GPU clusters) against a long, random WPA2 passphrase — the vulnerability being demonstrated is "weak passphrase," not "broken WPA2 protocol."

---

## 6. WPS attacks (concept)

### What WPS PIN brute-forcing is
- **What it does:** Wi-Fi Protected Setup (WPS) offers an 8-digit PIN as an alternative to typing the full WPA2 passphrase. Tools like **reaver** and **bully** exploit the fact that the PIN is effectively validated in two independently-checkable halves, cutting the real search space from 10^8 down to roughly 11,000 combinations.
- **Use case:** Conceptually important for understanding why WPS is considered a legacy weakness — it can let an attacker recover the actual WPA2 passphrase without ever cracking it, purely through the flawed PIN exchange.
- **Example (generic invocation structure only):**
  ```bash
  reaver -i wlan0mon -b AA:BB:CC:DD:EE:FF -vv
  ```
- **Explain:** `-i` names the monitor-mode interface, `-b` the target BSSID, `-vv` verbose output. This is shown for conceptual structure, not as a walkthrough — a real run against your own test AP can take hours and is highly dependent on the AP's lockout behavior described below.

### Why most modern routers have lockout protection
- **What it does:** Because the flawed half-PIN checking made the original attack fast, most router firmware from the last decade adds a lockout (temporary or permanent WPS disable) after a handful of failed PIN attempts.
- **Use case:** This is the main reason WPS brute-forcing is now mostly a historical/legacy-hardware concern rather than a routine finding — a defender's best WPS mitigation is simply confirming it's disabled entirely in the router's admin settings, since even "protected" WPS is extra attack surface for no real benefit.

---

## 7. Evil twin / rogue AP awareness (concept, no walkthrough)

### What an evil twin attack is
- **What it does:** An attacker sets up a rogue access point broadcasting the **same SSID** as a legitimate network (sometimes with a stronger signal to encourage automatic reconnection), then waits for victim devices to connect to the fake AP instead of the real one.
- **Use case:** Once connected, the attacker can present a fake captive-portal login page to harvest credentials, intercept unencrypted traffic, or redirect DNS — making this a **social-engineering-adjacent** attack vector rather than a purely technical exploit of Wi-Fi's cryptography.
- **Why this is listed conceptually only:** Evil twin setups are a common vector against real users who have not consented to testing, so this page covers it purely as **what defenders should know exists**, not a how-to. If this needs to be exercised as part of a signed engagement, that should be scoped and executed under the same explicit, written authorization as any other social-engineering test.

### What makes it effective
- Most devices automatically reconnect to any AP broadcasting a previously-saved SSID, with no cryptographic way (pre-WPA3/PMF) to verify it's the *same* physical AP as before.
- A captive portal cloned to look identical to a hotel, airport, or corporate Wi-Fi login page is often enough on its own — no exploit of Wi-Fi's encryption is needed, just the victim typing credentials into the wrong page.

---

## 8. Wireless IDS/monitoring basics (blue team)

### Passive monitoring with Kismet
- **What it does:** `kismet` is a passive wireless network detector and IDS — it listens on one or more monitor-mode interfaces and logs every AP and client it observes, without transmitting anything itself.
- **Use case:** Running Kismet continuously on a dedicated sensor is the standard way to detect **rogue APs** (an unexpected BSSID broadcasting your corporate SSID), **unexpected SSIDs** appearing in an environment that shouldn't have new Wi-Fi networks, and **deauth floods** (Kismet has built-in alerts for abnormal deauth frame rates, which is exactly the attack pattern described in section 4).
- **Example:**
  ```bash
  sudo kismet -c wlan0mon
  ```
- **Explain:** `-c` specifies the capture source interface. Kismet's web UI (default `http://localhost:2501`) then shows live detected devices and any alerts it has triggered.

### What to look for in router/AP logs
- **What it does:** Most consumer and enterprise APs log authentication and management-frame events that are worth reviewing even without a dedicated IDS like Kismet.
- **Use case:** Three patterns are the strongest signals of active wireless attack attempts against your network:
  - **Repeated deauth frames** in a short window — the signature of the attack described in section 4.
  - **Unknown MAC addresses** attempting association, especially ones that retry rapidly (consistent with an automated tool rather than a person manually connecting).
  - **WPS brute-force attempts** — a burst of failed WPS PIN authentications in quick succession, the signature of the reaver/bully activity described in section 6.

---

## 9. WPA3 and modern protections (concept)

### Why WPA3's SAE handshake resists offline dictionary attacks
- **What it does:** WPA2's 4-way handshake (captured in section 4) exposes enough cryptographic material that an attacker who captures it can test passphrase guesses **offline**, at whatever speed their hardware allows — exactly what section 5 does. WPA3 replaces this with **SAE** (Simultaneous Authentication of Equals, based on the Dragonfly key exchange), which requires an attacker to interact with the AP for *every single guess*.
- **Use case:** This single design change eliminates the entire offline-cracking workflow in section 5 as a viable attack against a properly implemented WPA3 network — guessing is rate-limited by the AP itself rather than only limited by the attacker's own compute budget.

### Protected Management Frames (PMF) against deauth specifically
- **What it does:** PMF (mandatory in WPA3, optional in WPA2) cryptographically signs management frames — including the deauthentication and disassociation frames that section 4's `aireplay-ng --deauth` relies on — so a client rejects forged ones instead of acting on them.
- **Use case:** This is the specific mitigation for the deauth-to-force-reconnect technique in section 4: a network with PMF enabled and enforced cannot be deauthenticated by an attacker who hasn't already authenticated, closing off the most common way of forcing a handshake capture on demand.

---
