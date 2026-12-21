# Network Tools (Windows & Linux)

Networking commands are used by both red and blue teams. Red team uses them to map a network;
blue team uses them to see what is talking to what.

> Scan only hosts you are authorized to test. Scanning someone else's network can be illegal
> even if you do not exploit anything.

---

## 1. Host and network basics

### `ip a` (Linux) / `ipconfig /all` (Windows)
- **What it does:** Shows your IP address, subnet, MAC address, and DNS servers.
- **Use case:** First thing on any box - "Where am I on the network?"
- **Example:** `ip a`
- **Explain:** `ip a` = "ip address show". Look for `inet 10.0.0.5/24` - your IP and subnet.

### `ifconfig` (Linux/macOS, legacy)
- **What it does:** Older equivalent of `ip a` - still present on many systems and in older write-ups.
- **Use case:** Fallback when `ip` is not installed (minimal containers, old BSD-derived systems).
- **Example:** `ifconfig -a`
- **Explain:** `-a` shows all interfaces, including ones that are down.

### `ip route` (Linux) / `route print` (Windows)
- **What it does:** Shows the routing table - where traffic goes (default gateway).
- **Use case:** Find pivot routes (red team) or verify routing after an incident (blue team).
- **Example:** `ip route`
- **Explain:** A `default via 10.0.0.1` line means traffic to unknown networks goes to 10.0.0.1.

### `hostname` (both)
- **What it does:** Prints the machine name.
- **Example:** `hostname`
- **Explain:** Hostnames often reveal purpose (`sql-prod-02`, `dc01`).

### `Get-NetIPConfiguration` (Windows PowerShell)
- **What it does:** PowerShell-native equivalent of `ipconfig /all`, returned as objects instead of text.
- **Use case:** Scripting a network inventory across many Windows hosts.
- **Example:** `Get-NetIPConfiguration | Format-List`
- **Explain:** Returns interface, IPv4/IPv6 address, and DNS server as PowerShell objects you can filter with
  `Where-Object` or export with `Export-Csv`.

---

## 2. Connections and listening ports

### `ss -tulpn` (Linux)
- **What it does:** Lists listening TCP/UDP sockets and the process that owns each one.
- **Use case:** Blue team: "What is listening on this server that should not be?"
- **Example:** `sudo ss -tulpn`
- **Explain:** `-t` TCP, `-u` UDP, `-l` listening only, `-p` show process, `-n` numeric (no name lookup).

### `netstat -ano` (Windows)
- **What it does:** Lists TCP/UDP connections and listeners with the owning Process ID (PID).
- **Use case:** Find which process owns a suspicious port.
- **Example:** `netstat -ano | findstr LISTENING`
- **Explain:** `-a` all, `-n` numeric, `-o` show PID. Then look up the PID with `tasklist /fi "PID eq 1234"`.

### `Get-NetTCPConnection` (Windows PowerShell)
- **What it does:** Object-based equivalent of `netstat`, easy to filter and pipe to `Get-Process`.
- **Use case:** Quickly tie a port back to a process name without manually cross-referencing a PID.
- **Example:** `Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess`
- **Explain:** `-State Listen` filters to listening sockets only; pipe `OwningProcess` into
  `Get-Process -Id` to resolve the process name.

### `lsof -i -P -n` (Linux)
- **What it does:** Lists open network connections per process.
- **Example:** `sudo lsof -i -P -n | grep ESTABLISHED`
- **Explain:** `-P` numeric ports, `-n` numeric IPs. Shows active connections.

---

## 3. ARP and local network discovery

### `arp -a` (both)
- **What it does:** Shows the ARP cache - IP-to-MAC mappings for devices recently seen on the LAN.
- **Use case:** Find other live hosts on the local network; spot ARP spoofing (one MAC claiming many IPs).
- **Example:** `arp -a`
- **Explain:** Two different IPs with the *same* MAC address is a red flag for ARP spoofing.

### `arping` (Linux, and Windows via third-party build)
- **What it does:** Sends ARP request packets to a specific IP on the local subnet, like `ping` but at Layer 2.
- **Use case:** Check if a host is alive on the LAN even when ICMP is firewalled, since ARP usually is not.
- **Example:** `sudo arping -c 4 10.0.0.15`
- **Explain:** `-c 4` sends 4 requests. A reply proves the host is up and gives its MAC address, independent
  of any IP-layer firewall rule.

### netdiscover (concept, Linux)
- **What it does:** Passively listens for, or actively sends, ARP traffic to build a list of live hosts
  and their vendor (from the MAC's OUI) on the local subnet.
- **Use case:** Fast way to inventory an unfamiliar LAN before running a full port scan.
- **Example:** `sudo netdiscover -i eth0 -r 10.0.0.0/24`
- **Explain:** `-i` interface, `-r` range to actively probe. Without `-r` it just listens passively, which is
  quieter but slower to populate.

### Clearing a stale ARP entry (Windows)
- **Example:** `arp -d *`
- **Explain:** `-d *` deletes all cached ARP entries, forcing fresh resolution. Useful after a suspected
  spoofing incident or when a host's MAC address legitimately changed (e.g. new NIC).

---

## 4. Routing and path tools

### `traceroute` (Linux/macOS) / `tracert` (Windows)
- **What it does:** Shows every router hop between you and a destination, with round-trip time per hop.
- **Use case:** Diagnose where traffic is being dropped or slowed; map network topology during recon.
- **Example (Linux):** `traceroute -n 8.8.8.8`
- **Example (Windows):** `tracert -d 8.8.8.8`
- **Explain:** `-n` / `-d` skip reverse DNS lookups (faster, less noisy). Both work by sending packets with
  increasing TTL and reading the "TTL exceeded" replies from each hop - but Linux `traceroute` defaults to
  UDP probes while Windows `tracert` defaults to ICMP, so results can differ when a firewall treats the two
  protocols differently.

### `pathping` (Windows)
- **What it does:** Combines `tracert` and `ping` - traces the path, then sends repeated pings to every
  hop to compute per-hop packet loss.
- **Use case:** Identify exactly which hop is dropping packets, not just that the path is slow.
- **Example:** `pathping -n 8.8.8.8`
- **Explain:** `-n` skips DNS resolution. Takes longer than `tracert` because it samples every hop over time,
  but the loss-percentage column pinpoints the flaky link.

### `mtr` (Linux, "My Traceroute")
- **What it does:** A live, continuously-updating combination of `traceroute` and `ping` in one screen.
- **Use case:** Watch a path in real time while troubleshooting intermittent connectivity.
- **Example:** `mtr -n 8.8.8.8`
- **Explain:** `-n` numeric output. Press `q` to quit; use `mtr -rn -c 100 8.8.8.8` for a one-shot report
  (`-r` report mode, `-c 100` send 100 packets) suitable for pasting into a ticket.

---

## 5. Nmap deep dive

Nmap is the standard tool for host discovery and port/service scanning. The flags below combine; a real
scan usually mixes a scan type, a timing template, and optional scripts.

### Scan types

| Flag | Name | What it does |
|------|------|---------------|
| `-sn` | Ping scan | Host discovery only, no ports scanned |
| `-sS` | SYN scan | Half-open TCP scan; fast, stealthier, needs root/admin |
| `-sT` | Connect scan | Full TCP handshake; works without root but noisier and logged by the target |
| `-sU` | UDP scan | Scans UDP ports; slow because UDP has no handshake to confirm state |
| `-sV` | Version detection | Probes open ports to identify the software and version running |
| `-O` | OS detection | Fingerprints TCP/IP stack behavior to guess the operating system |

### `nmap -sn` - host discovery (ping sweep)
- **What it does:** Finds which hosts are alive without scanning ports.
- **Use case:** First step on a new subnet.
- **Example:** `nmap -sn 10.0.0.0/24`
- **Explain:** `-sn` = no port scan. `/24` = 256 addresses.

### `nmap -sS -p-` - full TCP port scan (SYN scan)
- **What it does:** Checks all 65,535 TCP ports using half-open SYN packets. Needs root/admin.
- **Use case:** Find services on an in-scope host that are on unusual ports.
- **Example:** `sudo nmap -sS -p- --min-rate 5000 10.0.0.15`
- **Explain:** `-p-` all ports, `--min-rate` sends faster (noisier; check scope rules).

### `nmap -sT` - TCP connect scan (no root needed)
- **What it does:** Completes a full TCP three-way handshake per port instead of a half-open SYN.
- **Use case:** Scanning from a host/account without raw-socket privileges (no root, no admin).
- **Example:** `nmap -sT -p 1-1000 10.0.0.15`
- **Explain:** Slower and more visible in logs than `-sS` because every connection fully completes
  and is more likely to be recorded by the target application, not just the firewall.

### `nmap -sU` - UDP port scan
- **What it does:** Scans UDP ports (DNS, SNMP, DHCP, NTP and similar services live here).
- **Use case:** Many real services (DNS 53, SNMP 161) are UDP-only and are invisible to a TCP-only scan.
- **Example:** `sudo nmap -sU --top-ports 50 10.0.0.15`
- **Explain:** `--top-ports 50` limits to the 50 most common UDP ports because a full `-sU -p-` scan is
  extremely slow - UDP has no handshake, so nmap must wait for a timeout or ICMP "port unreachable" to
  conclude a port is closed.

### `nmap -sV -sC -O` - version, scripts, OS
- **What it does:** Detects service versions, runs default safe scripts, guesses the OS.
- **Use case:** Turn open ports into a list of software to research (CVE lookup).
- **Example:** `sudo nmap -sV -sC -O -oN scan.txt 10.0.0.15`
- **Explain:** `-sV` versions, `-sC` default scripts, `-O` OS detection, `-oN` save output to scan.txt.

### Timing templates (`-T0` to `-T5`)

| Template | Speed | When to use |
|----------|-------|-------------|
| `-T0` Paranoid | Extremely slow (seconds between probes) | IDS evasion in a very sensitive environment |
| `-T1` Sneaky | Very slow | Stealth, long engagements |
| `-T2` Polite | Slow, less bandwidth/target load | Scanning production systems carefully |
| `-T3` Normal | Default | Most scans, balanced |
| `-T4` Aggressive | Fast, assumes a reliable fast network | Typical for lab/CTF or internal pentests |
| `-T5` Insane | Fastest, sacrifices accuracy | Time-boxed scans where some misses are acceptable |

- **Example:** `nmap -sS -T4 -p- 10.0.0.15`
- **Explain:** Higher `-T` values send probes faster and wait less for responses, which is faster but more
  likely to trigger IDS/IPS alerts and to miss slow-to-respond hosts.

### NSE scripts (`--script`)
- **What it does:** Runs Nmap Scripting Engine (NSE) Lua scripts for extra detection, from banner grabs to
  vulnerability checks.
- **Use case:** Extend a scan beyond open/closed port state into "is this specific thing misconfigured?"
- **Example:** `nmap -sV --script=default,safe -p 80,443 10.0.0.15`
- **Explain:** `--script=default` runs the scripts tagged `default` (balanced, low risk) with `-sC`
  equivalent behavior; `safe` restricts to scripts that shouldn't crash or disrupt the target.

### `nmap --script vuln` - vulnerability scripts (LAB or authorized only)
- **What it does:** Runs NSE scripts that check for known vulnerabilities.
- **Example:** `nmap --script vuln -p 445 10.0.0.15`
- **Explain:** Some vuln scripts send test payloads. Confirm scope first; avoid on production.

### `nmap -oA` - save output in all formats
- **Example:** `nmap -sV -oA lab-scan 10.0.0.15`
- **Explain:** Creates `lab-scan.nmap`, `lab-scan.gnmap`, and `lab-scan.xml` for reports and tools.

### Common real-world scan recipes

| Goal | Command | Why |
|------|---------|-----|
| Fast first look at a host | `nmap -F 10.0.0.15` | Scans only the ~100 most common ports, quick triage |
| Find every open TCP port | `sudo nmap -sS -p- -T4 --min-rate 5000 10.0.0.15` | Nothing hides on an unusual port |
| Identify running software | `sudo nmap -sV -sC -p 22,80,443 10.0.0.15` | Turns ports into a researchable software list |
| Check for known vulnerabilities (authorized) | `nmap --script vuln -p 80,443,445 10.0.0.15` | Flags misconfigurations/known CVEs for follow-up |
| Quiet/stealthy scan | `sudo nmap -sS -T1 -p 80,443 10.0.0.15` | Reduce chance of tripping IDS during a stealth engagement |
| Scan a whole subnet for one port | `nmap -p 445 --open 10.0.0.0/24` | Find every host running SMB, e.g. for an EternalBlue check |

---

## 6. Masscan - internet-scale port scanning

### `masscan`
- **What it does:** A TCP port scanner built for speed - it can scan the entire IPv4 address space for one
  port in minutes by generating its own raw packets with an async design, bypassing the OS network stack.
- **Use case:** Preferred over Nmap when the target range is very large (a `/8`, a whole ASN, or
  "every host on this /16") and you just need "what's listening on port 443 anywhere here" before doing
  detailed Nmap scans on the hits.
- **Example:** `sudo masscan -p443 10.0.0.0/16 --rate 10000 -oL masscan-results.txt`
- **Explain:** `-p443` the port to scan, `--rate 10000` packets per second (tune down on networks that
  can't absorb a flood), `-oL` list output format. Follow up with `nmap -sV` on just the hosts that
  responded to get service detail, since masscan itself does minimal service fingerprinting.
- **Caution:** masscan's raw speed makes it easy to accidentally overload a link or trigger a DoS-like
  effect - always confirm the authorized rate limit before scanning anything beyond a lab.

---

## 7. Netcat / ncat - the "Swiss army knife"

Netcat (`nc`) reads and writes data across TCP/UDP. Common on Linux; on Windows use `ncat` (from
Nmap) or PowerShell `Test-NetConnection`.

### Test whether a port is open
- **Linux:** `nc -zv 10.0.0.15 443`
- **Windows:** `Test-NetConnection -ComputerName 10.0.0.15 -Port 443`
- **Use case:** Quick check: "Can I reach this service from here?" (Firewall troubleshooting.)
- **Explain:** `-z` scan without sending data, `-v` verbose. Windows prints `TcpTestSucceeded : True`.

### Scan a range of ports with nc
- **Example:** `nc -zv 10.0.0.15 20-25`
- **Use case:** A lightweight alternative to Nmap when only `nc` is available on the box you're on.
- **Explain:** `-z` + a port range checks each port in turn; much slower than Nmap on large ranges but
  needs no extra tooling.

### Listen on a port (LAB ONLY for shells)
- **Example:** `nc -lvnp 4444`
- **Explain:** `-l` listen, `-v` verbose, `-n` no DNS, `-p 4444` port. Used in lab exercises to receive a
  connection. Unexpected listeners on production systems are a classic detection trigger.

### Banner grab (see what a service says)
- **Example:** `nc -nv 10.0.0.15 22`
- **Explain:** Connects to port 22 and prints the SSH banner, e.g. `SSH-2.0-OpenSSH_8.9p1`, which shows
  the software version.

### Simple chat / listener mode
- **Example (listener):** `nc -lvnp 5555`
- **Example (connect to it):** `nc 10.0.0.15 5555`
- **Explain:** Whatever is typed on one end appears on the other - a minimal two-way text channel, handy
  for confirming a path is usable before relying on it for anything more complex.

### File transfer with nc (lab/engagement use)
- **Receiver:** `nc -lvnp 4444 > received_file.txt`
- **Sender:** `nc 10.0.0.15 4444 < file_to_send.txt`
- **Explain:** The receiver redirects incoming data to a file; the sender streams a file's contents in.
  No encryption and no integrity check, so only use this on a trusted, authorized network segment - see
  also the file-transfer notes in other cheat sheets for safer alternatives (e.g. `scp`).

### `ncat` extras over classic `nc` (cross-platform, ships with Nmap)
- **What it does:** A modern `nc` replacement with built-in SSL/TLS, proxy support, and better Windows
  compatibility.
- **Example:** `ncat --ssl -lvp 4444`
- **Explain:** `--ssl` wraps the listener in TLS, useful in a lab when you specifically want to practice
  decrypting or analyzing encrypted traffic.

---

## 8. Socket relays: socat

### `socat`
- **What it does:** Relays or bridges two data streams of almost any type (TCP, UDP, files, serial ports,
  SSL) - think of it as netcat's much more flexible sibling.
- **Use case:** Port redirection/pivoting (e.g. forward a port from a jump host into an internal segment),
  or quickly standing up a TLS-wrapped listener for testing.
- **Example (simple TCP relay/port forward):** `socat TCP-LISTEN:8080,fork TCP:10.0.0.15:80`
- **Explain:** `TCP-LISTEN:8080,fork` listens on local port 8080 and spawns a new process per connection
  (`fork`); `TCP:10.0.0.15:80` is where each connection gets relayed to. Net effect: anything hitting this
  host on 8080 transparently reaches 10.0.0.15:80.
- **Example (simple listener, like nc):** `socat - TCP-LISTEN:4444`
- **Explain:** `-` means "connect this side to stdin/stdout", so typed input/output behaves like a basic
  netcat listener.

---

## 9. Packet capture: tcpdump deep dive

### `tcpdump` basics (Linux)
- **What it does:** Captures network packets from the command line.
- **Use case:** Blue team: confirm whether a host is contacting a suspicious IP.
- **Example:** `sudo tcpdump -i eth0 -nn host 203.0.113.50 -w capture.pcap`
- **Explain:** `-i eth0` interface, `-nn` no name or port lookups, `host` filter, `-w` write to a file for Wireshark.

### Capture filter building blocks

| Filter | Matches |
|--------|---------|
| `host 10.0.0.15` | Traffic to or from that one IP |
| `src host 10.0.0.15` | Traffic *from* that IP only |
| `dst host 10.0.0.15` | Traffic *to* that IP only |
| `net 10.0.0.0/24` | Traffic to/from any host in that subnet |
| `port 443` | Traffic on that port, either direction |
| `tcp` / `udp` / `icmp` | Traffic of that protocol only |

- **Example (combine with `and`/`or`):** `sudo tcpdump -i eth0 -nn '(host 10.0.0.15 and port 443) or icmp'`
- **Explain:** Parentheses and boolean operators let you narrow a busy interface down to exactly the
  conversation you care about.

### Capture only SYN packets (new connection attempts)
- **Example:** `sudo tcpdump -i eth0 -nn 'tcp[tcpflags] & (tcp-syn) != 0 and tcp[tcpflags] & (tcp-ack) = 0'`
- **Use case:** See every *new* outbound/inbound connection attempt without the noise of established
  traffic - useful for spotting a host quietly beaconing out or scanning in.
- **Explain:** This checks the raw TCP flags byte for the SYN bit set and the ACK bit clear, which is
  true only on the first packet of a handshake.

### `tcpdump` - only DNS queries
- **Example:** `sudo tcpdump -i any -nn port 53`
- **Explain:** Shows every DNS lookup. Useful for spotting DNS tunnelling or beaconing to odd domains.

### Capture to a file for later analysis in Wireshark
- **Example:** `sudo tcpdump -i eth0 -nn -s 0 -w incident.pcap`
- **Explain:** `-s 0` captures the full packet (no snaplen truncation) so nothing is lost when you later
  open `incident.pcap` in Wireshark for deeper inspection.

### Reading a pcap file back on the command line
- **Example:** `tcpdump -nn -r incident.pcap port 53`
- **Explain:** `-r` reads from a file instead of a live interface; filters still apply, so you can slice
  a large capture down without opening a GUI.

---

## 10. Wireshark and tshark

### `tshark` (Wireshark CLI, both platforms)
- **Example:** `tshark -r capture.pcap -Y "http.request" -T fields -e ip.src -e http.host -e http.request.uri`
- **Explain:** `-r` read a capture, `-Y` display filter, `-T fields -e` print selected fields. Gives
  a quick list of web requests.

### `tshark` live capture equivalent of a tcpdump filter
- **Example:** `tshark -i eth0 -f "port 53"`
- **Explain:** `-f` takes a **capture filter** (BPF syntax, same language as tcpdump) and applies it while
  capturing live, which is different from `-Y`'s **display filter** syntax used on already-captured data.

### Exporting objects from a capture (e.g. files transferred over HTTP)
- **Example:** `tshark -r capture.pcap --export-objects http,./extracted-http-files`
- **Explain:** Pulls any file Wireshark can reconstruct from HTTP traffic (images, downloads) out of the
  pcap into a folder - the same feature as Wireshark's GUI menu **File > Export Objects > HTTP**.

### Wireshark display filters (GUI, and `-Y` in tshark)
| Filter | Shows |
|--------|-------|
| `ip.addr == 10.0.0.15` | Traffic to/from one host |
| `tcp.port == 445` | SMB traffic |
| `dns` | DNS queries and answers |
| `http.request` | Plain HTTP requests |
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | New connection attempts (SYN) |
| `kerberos` | Kerberos authentication (domain logins) |

- **Explain (filter syntax basics):** `field == value` for exact match, `&&` / `||` to combine conditions,
  and typing a protocol name alone (`dns`, `http`, `tls`) shows only packets of that protocol. Wireshark's
  filter bar turns green when the syntax is valid and red when it is not, which is a quick sanity check.

---

## 11. DNS tools deep dive

### `dig` (Linux, also available for Windows/macOS)
- **Example (basic A record):** `dig +short A example.com`
- **Example (specific record types):** `dig MX example.com`, `dig TXT example.com`, `dig NS example.com`,
  `dig ANY example.com`
- **Explain:** `+short` prints only the answer. `MX` = mail servers, `TXT` = free-text records (often SPF/
  DKIM/verification strings), `NS` = authoritative name servers, `ANY` asks for every record type the
  server will return (many resolvers now restrict `ANY` due to abuse in DNS amplification attacks).

### `dig -x` - reverse lookup (IP to hostname)
- **Example:** `dig -x 8.8.8.8`
- **Explain:** `-x` builds the special `in-addr.arpa` query for you automatically instead of you having to
  reverse the IP octets yourself.

### `dig @resolver` - query a specific DNS server
- **Example:** `dig @1.1.1.1 example.com`
- **Explain:** `@1.1.1.1` sends the query directly to that resolver instead of your system's configured
  one - useful to compare answers (e.g. check if a domain is using split-horizon/internal DNS) or to query
  a target's own authoritative server directly.

### `dig AXFR` - zone transfer check
- **Example:** `dig AXFR @ns1.example.com example.com`
- **Explain:** `AXFR` asks for a full **zone transfer** - every record the server holds for that zone in
  one response. This should only succeed for the zone's own secondary name servers. A zone transfer that
  succeeds for an outside, unauthenticated client is a misconfiguration and a real finding: it hands an
  attacker a complete map of internal hostnames (and sometimes IPs) in one query.

### `nslookup` (Windows and Linux)
- **Example:** `nslookup -type=MX example.com`
- **Explain:** Asks DNS for mail servers (MX). Other types: `A` (IPv4), `TXT`, `NS`, `SOA`.

### `host` (Linux, simple one-liner alternative to dig)
- **Example:** `host -t TXT example.com`
- **Explain:** `-t TXT` record type. `host` output is terser than `dig`'s, good for quick scripting where
  you just need the answer, not the full query/response detail.

### Windows: find domain controllers via SRV records
- **Example:** `nslookup -type=SRV _ldap._tcp.dc._msdcs.corp.local`
- **Explain:** Lists domain controllers in the `corp.local` domain. Useful for red team AD recon (authorized).

---

## 12. Web and TLS tools

### `curl -I` - check HTTP headers
- **Example:** `curl -I https://example.com`
- **Explain:** `-I` fetch headers only. Look for missing `Strict-Transport-Security`,
  `Content-Security-Policy`, or a `Server:` banner that reveals versions.

### `curl -v` - see the full handshake
- **Example:** `curl -v https://10.0.0.15:8443/`
- **Explain:** Shows TLS version, certificate, and redirects.

### `curl -L` - follow redirects
- **Example:** `curl -L -I https://example.com`
- **Explain:** `-L` follows `3xx` redirects instead of just showing the redirect response, so you see
  headers from the final destination too. Combine with `-I` to see each hop's status by adding `-v`.

### `curl -X POST -d` - send a POST request with data
- **Example:** `curl -X POST -d 'username=test&password=test' https://10.0.0.15/login`
- **Explain:** `-X POST` sets the HTTP method, `-d` sends form-encoded data in the body. Use
  `-H "Content-Type: application/json" -d '{"user":"test"}'` for a JSON API instead.

### `curl -u` - HTTP Basic authentication
- **Example:** `curl -u admin:password https://10.0.0.15/admin`
- **Explain:** `-u user:pass` sends the `Authorization: Basic ...` header automatically (base64-encoded,
  not encrypted - only safe over HTTPS).

### `curl -k` - ignore TLS certificate errors (lab/testing only)
- **Example:** `curl -k https://10.0.0.15/`
- **Explain:** `-k` skips certificate validation, so it works against self-signed lab certs. Never use
  `-k` against a production system you are trying to validate the certificate *of* - that defeats the
  point of the check.

### `curl -w` - measure request timing
- **Example:** `curl -o /dev/null -s -w 'DNS: %{time_namelookup}s Connect: %{time_connect}s TLS: %{time_appconnect}s Total: %{time_total}s\n' https://example.com`
- **Explain:** `-w` prints custom output using these timing variables after the request; `-o /dev/null -s`
  discards the body and silences the progress meter so only the timing line shows. Useful for spotting a
  slow TLS handshake vs. a slow server response during availability testing.

### `openssl s_client` - inspect a TLS certificate
- **Example:** `openssl s_client -connect example.com:443 -servername example.com < /dev/null | openssl x509 -noout -dates -subject -issuer`
- **Explain:** Shows the certificate's dates, subject, and issuer. Expired or self-signed certs are findings.
  (On Windows PowerShell, check the certificate in the browser or use `Invoke-WebRequest`.)

### Check which TLS versions/ciphers a server accepts
- **Example:** `nmap --script ssl-enum-ciphers -p 443 example.com`
- **Explain:** Lists protocols and ciphers. Flag TLS 1.0, TLS 1.1, and weak ciphers (e.g. RC4, export
  ciphers, anything without forward secrecy).

### testssl.sh (concept)
- **What it does:** A dedicated shell script that automates a far deeper TLS/SSL audit than a single
  Nmap script - every protocol version, every cipher, known vulnerabilities (Heartbleed, POODLE, BEAST),
  certificate chain issues, and HSTS/HPKP header checks, all in one report.
- **Use case:** Reach for it when a finding needs to cite specifics ("supports TLS 1.0 and the CBC ciphers
  vulnerable to BEAST") rather than a quick yes/no.
- **Example:** `./testssl.sh https://example.com`
- **Explain:** Produces a long, color-coded report; `--json` or `--html` output is easier to attach to a
  report than terminal text.

---

## 13. HTTP intercepting proxies (Burp Suite / OWASP ZAP)

These are GUI tools, not single commands, so this is a conceptual pointer rather than a usage tutorial
(each has its own extensive documentation worth following directly).

- **What they do:** Sit between your browser and the target web app as a man-in-the-middle proxy you
  control, so every request and response can be viewed, paused, and edited before it's sent/received.
- **Use case:** Any time testing needs to go beyond what `curl` can conveniently do by hand - exploring
  an application's full request flow, replaying and tampering with parameters, fuzzing inputs, or mapping
  an app's attack surface interactively. Burp Suite (Community/Pro) and OWASP ZAP (free, open-source) are
  the two dominant choices; ZAP also has a strong automated-scan mode.
- **Note:** Full usage (setting up the proxy, installing the CA certificate, using Repeater/Intruder or
  ZAP's equivalents) is a tool-specific topic outside this command-line-focused sheet - see each project's
  own documentation when you need the step-by-step.

---

## 14. LLMNR/NBT-NS poisoning and Responder (concept only)

> This section is intentionally conceptual, not a step-by-step attack walkthrough. Running this against
> a network you are not explicitly authorized to test is both unethical and almost always illegal.

### What LLMNR/NBT-NS poisoning is
- Windows hosts fall back to **LLMNR** (Link-Local Multicast Name Resolution) and **NBT-NS** (NetBIOS
  Name Service) to resolve a hostname when normal DNS fails - for example if a user mistypes a file share
  name. These fallback protocols trust the *first* answer that arrives on the local broadcast/multicast
  segment, with no authentication.
- An attacker on the same local network segment can answer those broadcast requests before anything else
  does, claiming "that hostname is me," and the victim's machine will then try to authenticate to the
  attacker - commonly over SMB - handing over an NTLM authentication exchange (a crackable or
  relayable hash) in the process.

### Why Responder is used in internal pentests
- **Responder** is the standard tool for listening for and answering these LLMNR/NBT-NS (and mDNS)
  requests, then capturing the resulting NTLM hashes for offline cracking or relay. It's a staple of
  internal network penetration tests because the underlying weak-fallback-protocol behavior is extremely
  common on default Windows networks, and capturing credentials this way often doesn't require any
  vulnerability at all - just being on the network.
- The tool itself is run roughly as `responder -I eth0` (listen on an interface), but the real work is in
  the engagement-specific setup (which interface, how long to listen, what to do with captured hashes,
  and the rules of engagement for relaying them) - see the project's official documentation for that detail
  rather than treating this one line as a full procedure.

### Why blue teams should disable LLMNR and NBT-NS
- Since both protocols exist purely as same-subnet fallbacks and are rarely needed on a modern network
  with working DNS, the standard defensive mitigation is to disable them outright via Group Policy
  (`Turn off Multicast Name Resolution` for LLMNR, and disabling NetBIOS over TCP/IP per adapter for
  NBT-NS), removing the attack surface rather than trying to detect the poisoning after the fact.

---

## 15. Bandwidth and connectivity testing

### `ping` deep dive (both, flags differ slightly)
- **What it does:** Sends ICMP echo requests and measures round-trip time and packet loss.
- **Use case:** The first, simplest check for "is this host reachable, and how healthy is the path?" -
  also used during an engagement to confirm a target/segment stays available (availability testing) while
  other tests run.
- **Example (Linux, continuous):** `ping 10.0.0.15`
- **Example (Windows, fixed count):** `ping -n 10 10.0.0.15`
- **Example (Linux, fixed count):** `ping -c 10 10.0.0.15`
- **Example (custom packet size):** `ping -s 1472 10.0.0.15` (Linux) / `ping -l 1472 10.0.0.15` (Windows)
- **Explain:** Linux `ping` runs until stopped (Ctrl+C) by default; Windows defaults to 4 packets and stops.
  `-c`/`-n` set a fixed packet count. `-s`/`-l` set the payload size, useful for testing MTU/fragmentation
  issues (a packet size near 1500 bytes that suddenly fails to get a reply can indicate a path MTU problem).

### `iperf3` - bandwidth/throughput testing
- **What it does:** Measures actual achievable network throughput between two points you control, unlike
  `ping` which only measures latency and loss.
- **Use case:** During an engagement or troubleshooting session, confirm whether a slow application is
  due to the network itself (limited bandwidth) or something else (application, disk, CPU).
- **Example (server side):** `iperf3 -s`
- **Example (client side):** `iperf3 -c 10.0.0.15 -t 10`
- **Explain:** `-s` runs as a listening server; `-c` connects to it as a client, `-t 10` runs the test for
  10 seconds. Requires `iperf3` running on *both* ends (it is a dedicated test tool, not something you
  point at an arbitrary target), so it's typically used lab-side or with cooperation from the system owner.

---

## 16. Quick reference: which tool for which question

| Question | Tool |
|----------|------|
| Which hosts are alive? | `nmap -sn`, `arping`, `netdiscover` |
| What ports are open? | `nmap -sS -p-`, `masscan` for very large ranges |
| What software runs on that port? | `nmap -sV` or banner grab with `nc`/`ncat` |
| Is a port reachable from here? | `nc -zv` or `Test-NetConnection` |
| What is this box talking to right now? | `ss -tupn` / `netstat -ano` / `Get-NetTCPConnection` |
| What did the traffic look like? | `tcpdump` / Wireshark / `tshark` |
| What does DNS say? | `dig` / `nslookup` / `host` |
| Is a DNS server leaking its zone? | `dig AXFR` |
| What's wrong with a slow path? | `traceroute`/`tracert`, `pathping`, `mtr` |
| Is TLS configured safely? | `openssl s_client`, `nmap --script ssl-enum-ciphers`, testssl.sh |
| Do I need to poke at a web app interactively? | Burp Suite / OWASP ZAP |
| How do I forward/relay a port? | `socat` |
| Is the network itself the bottleneck? | `iperf3` |
