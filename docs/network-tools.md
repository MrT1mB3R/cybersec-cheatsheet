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

### `ip route` (Linux) / `route print` (Windows)
- **What it does:** Shows the routing table - where traffic goes (default gateway).
- **Use case:** Find pivot routes (red team) or verify routing after an incident (blue team).
- **Example:** `ip route`
- **Explain:** A `default via 10.0.0.1` line means traffic to unknown networks goes to 10.0.0.1.

### `arp -a` (both)
- **What it does:** Shows the ARP cache - IP-to-MAC mappings for devices recently seen on the LAN.
- **Use case:** Find other live hosts on the local network; spot ARP spoofing (one MAC claiming many IPs).
- **Example:** `arp -a`
- **Explain:** Two different IPs with the *same* MAC address is a red flag for ARP spoofing.

### `hostname` (both)
- **What it does:** Prints the machine name.
- **Example:** `hostname`
- **Explain:** Hostnames often reveal purpose (`sql-prod-02`, `dc01`).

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

### `lsof -i -P -n` (Linux)
- **What it does:** Lists open network connections per process.
- **Example:** `sudo lsof -i -P -n | grep ESTABLISHED`
- **Explain:** `-P` numeric ports, `-n` numeric IPs. Shows active connections.

---

## 3. Port and service scanning (red team)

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

### `nmap -sV -sC -O` - version, scripts, OS
- **What it does:** Detects service versions, runs default safe scripts, guesses the OS.
- **Use case:** Turn open ports into a list of software to research (CVE lookup).
- **Example:** `sudo nmap -sV -sC -O -oN scan.txt 10.0.0.15`
- **Explain:** `-sV` versions, `-sC` default scripts, `-O` OS detection, `-oN` save output to scan.txt.

### `nmap -oA` - save output in all formats
- **Example:** `nmap -sV -oA lab-scan 10.0.0.15`
- **Explain:** Creates `lab-scan.nmap`, `lab-scan.gnmap`, and `lab-scan.xml` for reports and tools.

### `nmap --script vuln` - vulnerability scripts (LAB or authorized only)
- **What it does:** Runs NSE scripts that check for known vulnerabilities.
- **Example:** `nmap --script vuln -p 445 10.0.0.15`
- **Explain:** Some vuln scripts send test payloads. Confirm scope first; avoid on production.

---

## 4. Netcat - the "Swiss army knife"

Netcat (`nc`) reads and writes data across TCP/UDP. Common on Linux; on Windows use `ncat` (from
Nmap) or PowerShell `Test-NetConnection`.

### Test whether a port is open
- **Linux:** `nc -zv 10.0.0.15 443`
- **Windows:** `Test-NetConnection -ComputerName 10.0.0.15 -Port 443`
- **Use case:** Quick check: "Can I reach this service from here?" (Firewall troubleshooting.)
- **Explain:** `-z` scan without sending data, `-v` verbose. Windows prints `TcpTestSucceeded : True`.

### Listen on a port (LAB ONLY for shells)
- **Example:** `nc -lvnp 4444`
- **Explain:** `-l` listen, `-v` verbose, `-n` no DNS, `-p 4444` port. Used in lab exercises to receive a
  connection. Unexpected listeners on production systems are a classic detection trigger.

### Banner grab (see what a service says)
- **Example:** `nc -nv 10.0.0.15 22`
- **Explain:** Connects to port 22 and prints the SSH banner, e.g. `SSH-2.0-OpenSSH_8.9p1`, which shows
  the software version.

---

## 5. Packet capture (blue and red)

### `tcpdump` (Linux)
- **What it does:** Captures network packets from the command line.
- **Use case:** Blue team: confirm whether a host is contacting a suspicious IP.
- **Example:** `sudo tcpdump -i eth0 -nn host 203.0.113.50 -w capture.pcap`
- **Explain:** `-i eth0` interface, `-nn` no name or port lookups, `host` filter, `-w` write to a file for Wireshark.

### `tcpdump` - only DNS queries
- **Example:** `sudo tcpdump -i any -nn port 53`
- **Explain:** Shows every DNS lookup. Useful for spotting DNS tunnelling or beaconing to odd domains.

### `tshark` (Wireshark CLI, both)
- **Example:** `tshark -r capture.pcap -Y "http.request" -T fields -e ip.src -e http.host -e http.request.uri`
- **Explain:** `-r` read a capture, `-Y` display filter, `-T fields -e` print selected fields. Gives
  a quick list of web requests.

### Wireshark display filters (GUI)
| Filter | Shows |
|--------|-------|
| `ip.addr == 10.0.0.15` | Traffic to/from one host |
| `tcp.port == 445` | SMB traffic |
| `dns` | DNS queries and answers |
| `http.request` | Plain HTTP requests |
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | New connection attempts (SYN) |
| `kerberos` | Kerberos authentication (domain logins) |

---

## 6. DNS

### `nslookup` (Windows and Linux)
- **Example:** `nslookup -type=MX example.com`
- **Explain:** Asks DNS for mail servers (MX). Other types: `A` (IPv4), `TXT`, `NS`, `SOA`.

### `dig` (Linux)
- **Example:** `dig +short A example.com` and `dig AXFR @ns1.example.com example.com`
- **Explain:** `+short` prints only the answer. `AXFR` asks for a full **zone transfer**, which should only be
  allowed for the owner's own DNS servers. A zone transfer that succeeds for an outsider is a misconfiguration.

### Windows: find domain controllers via SRV records
- **Example:** `nslookup -type=SRV _ldap._tcp.dc._msdcs.corp.local`
- **Explain:** Lists domain controllers in the `corp.local` domain. Useful for red team AD recon (authorized).

---

## 7. Web and TLS checks

### `curl -I` - check HTTP headers
- **Example:** `curl -I https://example.com`
- **Explain:** `-I` fetch headers only. Look for missing `Strict-Transport-Security`,
  `Content-Security-Policy`, or a `Server:` banner that reveals versions.

### `curl -v` - see the full handshake
- **Example:** `curl -v https://10.0.0.15:8443/`
- **Explain:** Shows TLS version, certificate, and redirects.

### `openssl s_client` - inspect a TLS certificate
- **Example:** `openssl s_client -connect example.com:443 -servername example.com < /dev/null | openssl x509 -noout -dates -subject -issuer`
- **Explain:** Shows the certificate's dates, subject, and issuer. Expired or self-signed certs are findings.
  (On Windows PowerShell, check the certificate in the browser or use `Invoke-WebRequest`.)

### Check which TLS versions a server accepts
- **Example:** `nmap --script ssl-enum-ciphers -p 443 example.com`
- **Explain:** Lists protocols and ciphers. Flag TLS 1.0, TLS 1.1, and weak ciphers.

---

## 8. Quick reference: which tool for which question

| Question | Tool |
|----------|------|
| Which hosts are alive? | `nmap -sn` |
| What ports are open? | `nmap -sS -p-` |
| What software runs on that port? | `nmap -sV` or banner grab with `nc` |
| Is a port reachable from here? | `nc -zv` or `Test-NetConnection` |
| What is this box talking to right now? | `ss -tupn` / `netstat -ano` |
| What did the traffic look like? | `tcpdump` / Wireshark / `tshark` |
| What does DNS say? | `dig` / `nslookup` |
