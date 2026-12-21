# OSINT & Threat Intelligence

Open-source intelligence (OSINT) and threat intel are how red teams scope a target before touching
it, and how blue teams understand what's already exposed and what's being used against them. Red
team uses these sources to build a target profile - domains, people, exposed services - entirely
from public data, before a single packet is sent at anything in scope. Blue team uses the same
sources to see their own organization the way an attacker does, and to check whether infrastructure
or credentials tied to their org are already circulating.

> Passive OSINT against a target organization is generally lower-risk than active scanning, since
> you are only querying public third-party data sources rather than touching the target's own
> infrastructure - but still stay inside your engagement scope. Respect API rate limits and terms of
> service for the services below; many offer free tiers with strict quotas and will throttle or ban
> abusive use.

---

## 1. theHarvester

### `theHarvester`
- **What it does:** Gathers emails, subdomains, employee names, open ports, and banners for a target
  domain by querying a wide range of public sources in one pass.
- **Use case:** First step of recon on a new engagement - quickly answer "what subdomains exist, and
  who works there?" without touching the target directly.
- **Example:**
  ```bash
  theHarvester -d target.com -b all
  ```
- **Explain:** `-d target.com` is the target domain. `-b` selects the data source(s) to query - `all`
  queries every supported source in one run. Common individual sources: `google` and `bing` (search
  engine scraping for mentions and indexed subdomains), `crtsh` (certificate transparency logs, see
  section 3), `shodan` (requires an API key, see section 2), `hunter` (email-finding service),
  `linkedin` (employee names/titles). Narrow to one or two sources (e.g. `-b crtsh,google`) when `all`
  is slow or hitting rate limits.

---

## 2. Shodan

### Shodan (concept)
- **What it does:** A search engine that indexes internet-connected devices and services instead of
  web pages - it continuously scans the public internet and stores each host's open ports, service
  banners, and metadata (software version, SSL cert, geolocation).
- **Use case (red team):** Find exposed services tied to a target organization (an exposed RDP port,
  an unpatched VPN appliance, an internet-facing database) without scanning the target's IP ranges
  yourself.
- **Use case (blue team):** "Shodan monitoring" - periodically searching your own organization's IP
  ranges or ASN on Shodan is a real defensive practice, since it shows you what an outside attacker
  can already see before they do, including assets nobody remembered were internet-facing.

### `shodan init`
- **What it does:** Configures the Shodan CLI with your API key.
- **Example:**
  ```bash
  shodan init YOUR_API_KEY
  ```
- **Explain:** Run once; the key is stored locally and used by every subsequent `shodan` command.

### `shodan search`
- **What it does:** Runs a search query against Shodan's indexed host database from the command line.
- **Example:**
  ```bash
  shodan search "apache" country:US
  ```
- **Explain:** Free-text terms match banners/metadata; `country:US` is a search filter. Other common
  filters: `org:"Target Org"`, `port:3389`, `net:10.0.0.0/24` (if you have an ASN or netblock),
  `hostname:target.com`.

### `shodan host <ip>`
- **What it does:** Shows everything Shodan has indexed for one specific IP.
- **Example:**
  ```bash
  shodan host 203.0.113.50
  ```
- **Explain:** Returns every open port Shodan has seen on that host, each port's banner/service, and
  when it was last scanned - useful for a quick "what is this thing running" check on a single IP
  found from another source.

---

## 3. Certificate transparency logs

### crt.sh
- **What it does:** A searchable public log of certificate transparency (CT) records - every
  publicly-trusted TLS certificate issued for a domain gets logged permanently and is searchable here.
- **Use case:** Reveal subdomains you did not know existed, because any certificate ever issued for
  `*.target.com` or a specific subdomain shows up in the log, even for subdomains that are no longer
  in DNS or were only ever used briefly (a staging environment, a forgotten dev box).
- **Example:**
  ```bash
  https://crt.sh/?q=%25.target.com
  ```
- **Explain:** `%25` is the URL-encoded `%` wildcard, so the query matches any certificate issued for
  any subdomain of `target.com`. Cross-reference the resulting hostname list against
  `docs/network-tools.md` section 11 (DNS tools) - run `dig +short A` against each discovered name to
  see which ones still resolve, since crt.sh shows certificate history, not current DNS state.

---

## 4. VirusTotal

### VirusTotal lookups
- **What it does:** Checks a file hash, URL, or domain against dozens of antivirus engines and
  threat-intel feeds at once, and shows historical infrastructure relationships (passive DNS,
  communicating files, related domains/IPs).
- **Use case:** Checking a file hash against VirusTotal is a standard first step before deeper malware
  analysis - it tells you in seconds whether a sample is already known-bad, without having to detonate
  it yourself.
- **Example (website):** search a SHA256 hash, URL, or domain directly at `virustotal.com`.
- **Example (API):**
  ```bash
  curl -s --request GET --url 'https://www.virustotal.com/api/v3/domains/target.com' --header 'x-apikey: YOUR_API_KEY'
  ```
- **Explain:** The **passive DNS** tab shows every IP a domain has historically resolved to, and the
  **relations** tab shows other domains/IPs/files connected to the one you're looking up - this is how
  a single known-bad IP or domain gets pivoted into a much larger picture of an attacker's
  infrastructure (shared hosting, shared certificates, reused C2 domains).

---

## 5. Have I Been Pwned

### Have I Been Pwned (HIBP)
- **What it does:** Checks whether an email address or domain has appeared in a known, publicly
  disclosed data breach.
- **Use case (engagement):** Credential-reuse risk assessment - if an employee's corporate email shows
  up in a breach that leaked plaintext or crackable passwords, that is a real finding about password
  reuse risk, even though HIBP itself does not hand you the password.
- **Use case (personal/org hygiene):** Ongoing monitoring - HIBP's "notify me" feature and the domain
  search (for verified domain owners) alert you automatically the next time your email or organization
  appears in a new breach.
- **Example (website):** check a single email at `haveibeenpwned.com`.
- **Example (API):**
  ```bash
  curl -s --header "hibp-api-key: YOUR_API_KEY" --header "user-agent: recon-tool" 'https://haveibeenpwned.com/api/v3/breachedaccount/user@target.com'
  ```
- **Explain:** The website is fine for a one-off personal check. The API (requires a paid key as of
  HIBP's current model) is what you use to check many addresses programmatically during an engagement.
  Domain-wide search requires proving ownership of the domain, so you cannot bulk-check someone else's
  entire company this way without their cooperation.

---

## 6. recon-ng

### recon-ng (concept and basic workflow)
- **What it does:** A modular OSINT reconnaissance framework with a menu-driven interface similar to
  Metasploit - modules each wrap one data source or technique (subdomain enumeration, whois, breach
  data, geolocation) and write their results into a shared workspace database.
- **Use case:** Organizing a recon engagement rather than running tools ad hoc one at a time - every
  module's output lands in the same workspace, so findings accumulate into one queryable dataset
  instead of scattered terminal output and notes.
- **Example basic workflow:**
  ```
  recon-ng
  [recon-ng][default] > workspaces create target-eng
  [recon-ng][target-eng] > modules search subdomain
  [recon-ng][target-eng] > modules load recon/domains-hosts/hackertarget
  [recon-ng][target-eng][hackertarget] > options set SOURCE target.com
  [recon-ng][target-eng][hackertarget] > run
  ```
- **Explain:** `workspaces create` scopes all following work to this engagement so nothing mixes
  between clients/targets. `modules search` finds relevant modules by keyword, `modules load` selects
  one, `options set` configures its required input (here, the seed domain), `run` executes it. Results
  (hosts, contacts, credentials found) persist in the workspace and can be queried later with
  `show hosts`, `show contacts`, etc., or exported with `modules load reporting/html`.

---

## 7. Maltego (concept)

### Maltego
- **What it does:** A GUI link-analysis/OSINT tool for visualizing relationships between people,
  domains, email addresses, infrastructure, and organizations as an interactive graph, pulling data
  from built-in and third-party "transforms" (each transform queries one data source and adds new
  connected nodes).
- **Use case:** Reach for Maltego over command-line tools when you need to visually pivot across many
  data points at once - for example, starting from one domain and following transforms out to its
  DNS infrastructure, then to the organization, then to employee names, then to their other
  associated domains or social profiles, all as one navigable graph rather than a series of separate
  text outputs you have to mentally cross-reference.
- **Note:** Maltego is GUI-driven and transform-based rather than command-driven, so this is a
  conceptual pointer rather than a command tutorial - see Maltego's own documentation for setting up
  transforms and running a graph.

---

## 8. Google dorking

### Google dorking
- **What it does:** Uses advanced search engine operators to find specific exposed information that
  is indexed but not easily found through normal searching.
- **Use case:** Still works because search engines index whatever is publicly reachable, including
  files and pages an organization did not intend to expose widely - exposed documents, directory
  listings, and login/admin pages all turn up this way with no scanning of the target required.
- **Example dorks:**
  - `site:target.com filetype:pdf` - finds PDFs hosted on the target's domain (often internal docs,
    policies, or reports that leak organizational detail).
  - `site:target.com intitle:"index of"` - finds exposed directory listings, which can reveal files
    never meant to be browsable (backups, configs, old site versions).
  - `site:target.com inurl:login` - finds login portals across the domain, useful for mapping the
    full set of exposed authentication surfaces.
  - `site:target.com ext:sql OR ext:env OR ext:log` - finds accidentally-indexed database dumps,
    environment files, or log files.
- **Explain:** `site:` restricts to one domain, `filetype:`/`ext:` restricts to a file extension,
  `intitle:` matches the page's `<title>`, `inurl:` matches a substring of the URL. Combine operators
  to narrow further; quoted phrases (`"index of"`) require an exact match.

---

## 9. Building a target profile (methodology)

Tying the sections above together into one recon workflow:

1. **Domains/subdomains** - run theHarvester (section 1) and check crt.sh (section 3) for every
   certificate ever issued against the target domain, to build the fullest possible subdomain list.
2. **Employee names/emails** - theHarvester's `google`, `bing`, `linkedin`, and `hunter` sources
   (section 1) turn the domain into a list of real people and email addresses.
3. **Exposed services** - take the IP ranges/hostnames found so far and search them on Shodan
   (section 2) to see what's already listening and indexed, without scanning anything yourself.
4. **Breach exposure** - run the employee emails found in step 2 through Have I Been Pwned (section 5)
   to assess credential-reuse risk.
5. **Infrastructure pivoting** - take any IP or domain of interest and check VirusTotal's passive-DNS
   and relations tabs (section 4) to find other infrastructure sharing history with it (same hosting,
   same certificate, same historical IP).
6. **Organize findings** - load everything into a recon-ng workspace (section 6) as you go so it's
   queryable in one place, or build out a Maltego graph (section 7) when the relationships between
   entities matter more than a flat list.

---
