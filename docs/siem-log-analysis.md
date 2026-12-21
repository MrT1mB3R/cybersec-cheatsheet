# SIEM and Log Analysis

This is where the individual host-level log sections across this site come together. [Windows Event
Forwarding](windows-blue-team.md#15-windows-event-forwarding-wef-basics) and
[rsyslog centralized logging](linux-blue-team.md#16-centralized-logging) get logs *off* individual
hosts and into one place — but once you have thousands of hosts' worth of logs sitting in a central
store, something still has to search across all of them and tell you when something bad happened.
That "something" is a SIEM (Security Information and Event Management system).

> This page covers SIEM query syntax and detection concepts — the part an analyst actually touches
> day to day. Deploying a SIEM (sizing, indexers, ingest pipelines, licensing) is its own large topic
> and is not covered here beyond brief pointers in Section 9.

---

## 1. What a SIEM actually does (concept)

### Ingest, normalize, search, alert
- **What it does:** A SIEM pulls in logs from many different sources (Windows hosts via WEF, Linux
  hosts via rsyslog, firewalls, cloud services, applications), normalizes them into a common format
  so a Windows event and a Linux syslog line can be searched the same way, lets an analyst search
  across all of it from one place, and can trigger an alert automatically when a search pattern
  matches.
- **Use case:** This matters purely because of scale. One analyst can read one host's logs by hand
  for an hour. No analyst can manually read the logs from 10,000 hosts every day — a SIEM is what
  makes "did this happen anywhere in our environment" an answerable question instead of an
  impossible one.
- **Explain:** The four jobs — ingest, normalize, search, alert — are the mental model for every SIEM
  product. Splunk and the Elastic Stack (covered below) are the two most common implementations of
  this same model, with different query languages and different names for the pieces.

---

## 2. Splunk Search Processing Language (SPL) basics

### Basic search syntax
- **What it does:** Filters events down to a specific index, sourcetype, and field value.
- **Use case:** The starting point of almost every Splunk search — narrow to the data source you
  care about before doing anything else.
- **Example:**
  ```bash
  index=main sourcetype=windows EventCode=4625
  ```
- **Explain:** `index=main` searches the `main` index (Splunk's data is partitioned into indexes,
  often by log source or retention policy). `sourcetype=windows` narrows to events tagged as Windows
  logs. `EventCode=4625` matches the failed-logon event ID from
  [Windows Event IDs](windows-blue-team.md#1-event-logs-the-core-of-detection). Space between terms
  is an implicit AND.

### Piping into `stats`
- **What it does:** Aggregates matched events into summary statistics.
- **Use case:** Turning thousands of raw event lines into a short, readable count.
- **Example:**
  ```bash
  index=main sourcetype=windows EventCode=4625 | stats count by src_ip
  ```
- **Explain:** `|` pipes the search results into the next command, the same way a Unix pipe chains
  commands. `stats count by src_ip` counts how many matching events came from each source IP,
  producing one row per IP with its count.

### `| table` and `| sort`
- **What it does:** `table` picks which fields to display and in what order; `sort` orders the
  results.
- **Use case:** Cleaning up a stats result into a presentable list, e.g. for a report or a
  dashboard panel.
- **Example:**
  ```bash
  index=main sourcetype=windows EventCode=4625 | stats count by src_ip | table src_ip count | sort -count | head 10
  ```
- **Explain:** `table src_ip count` keeps only those two columns in that order. `sort -count` sorts
  descending by count (the `-` means descending; omit it for ascending). `head 10` keeps the top 10
  rows — together this is the realistic "top 10 source IPs for failed logons" query.

---

## 3. Splunk: a practical detection example

### Building toward a brute-force detection
- **What it does:** Counts failed logons per user/source-IP pair and filters down to pairs that
  crossed a threshold.
- **Use case:** A single failed logon is normal — someone fat-fingered a password. Ten or more failed
  logons for the same account from the same source in a short window is a brute-force attempt, not a
  typo.
- **Example:**
  ```bash
  index=windows EventCode=4625 | stats count by user, src_ip | where count > 10
  ```
- **Explain, piece by piece:**
  - `index=windows EventCode=4625` — pull failed-logon events, same as Section 2.
  - `stats count by user, src_ip` — group events by the *combination* of user and source IP (not
    just one or the other), so you catch one IP hammering one account specifically.
  - `where count > 10` — keep only the rows where that pair's count exceeds 10. The threshold is a
    judgment call: too low and you drown in false positives from normal typos; too high and you miss
    slow, deliberate brute-forcing. Add a time window (`earliest=-1h`) in a real search — this example
    omits it for clarity.

---

## 4. Elastic Stack (ELK) basics

### The three pieces of the pipeline
- **What it does:** Elasticsearch is the search-and-storage engine that indexes and queries the log
  data. Logstash (or its lighter sibling, Beats) parses and ships logs into Elasticsearch. Kibana is
  the web UI used to search, visualize, and build dashboards on top of what Elasticsearch holds.
- **Use case:** Knowing which piece does what matters when something breaks — a missing log usually
  means a shipping problem (Logstash/Beats), while a slow or wrong search result usually means an
  Elasticsearch query or indexing problem.
- **Explain:** "ELK" is shorthand for Elasticsearch + Logstash + Kibana; the modern marketing name for
  the whole bundle is the "Elastic Stack," and it's common to swap Logstash for lightweight Beats
  agents (Winlogbeat, Filebeat) doing the shipping instead.

### Kibana Query Language (KQL)
- **What it does:** Kibana's default, simpler query syntax for filtering documents by field value.
- **Example:**
  ```bash
  event.code: 4625 and user.name: "admin"
  ```
- **Explain:** `field: value` matches a field to a value; `and`/`or`/`not` combine conditions.
  `event.code` and `user.name` follow the Elastic Common Schema (ECS) — the normalized field naming
  Elastic uses so a Windows event and a Linux auth event can share the same field names.

### Lucene syntax (the older alternative)
- **What it does:** The original query syntax Elasticsearch/Kibana supported before KQL existed.
- **Use case:** Still available as a toggle in Kibana's search bar, and still commonly seen in older
  dashboards, saved searches, and tutorials — worth recognizing even if you default to KQL for new
  work.
- **Example:**
  ```bash
  event.code:4625 AND user.name:"admin"
  ```
- **Explain:** Nearly identical to KQL for simple cases (note the capitalized `AND`), but Lucene
  syntax supports things like field-level boosting and fuzzy matching (`~`) that KQL does not, while
  KQL is generally easier to read and is what Elastic recommends for new searches.

### Discover tab vs. building a visualization
- **What it does:** The Discover tab shows a raw, scrollable, filterable list of matching documents —
  one row per log event. A visualization (built in Kibana's visualization/Lens editor) aggregates
  those documents into a chart, table, or metric.
- **Use case:** Use Discover when you're actively hunting and need to read individual events; build a
  visualization once you know what you want tracked continuously, so it can live on a dashboard
  instead of being re-run as a manual search every time.
- **Explain:** This maps directly to the Splunk distinction in Section 2 — Discover is roughly
  equivalent to a raw search before any `| stats`, and a visualization is roughly equivalent to the
  aggregated table/chart a `stats` pipeline produces.

---

## 5. Elastic: a practical detection example

### The same brute-force logic in KQL
- **What it does:** Filters to failed-logon events as a starting point for the same detection logic
  built in Splunk above.
- **Example:**
  ```bash
  event.code: 4625
  ```
- **Explain:** This alone is just a filter, not a detection — Elastic detections generally aren't
  built as a single ad hoc query the way SPL's `| stats ... | where` pipeline is. Instead, you'd point
  a **detection rule** (see below) at this same filter and configure its own threshold and time
  window around it.

### Elastic's detection rules feature
- **What it does:** A rules engine (part of Elastic Security) that runs a query on a schedule and
  alerts when it matches — including a built-in **threshold rule type** that counts matching events
  grouped by a field (e.g. `user.name`) over a time window and fires when the count exceeds a value,
  which is the Elastic-native equivalent of the Splunk `stats | where count > 10` pattern above.
- **Use case:** Elastic ships prebuilt detection rules (covering common attack patterns out of the
  box) that you enable rather than write from scratch, similar in spirit to community Sigma rules
  (Section 6) — you still review and tune the threshold before relying on one.
- **Explain:** A threshold rule configured with query `event.code: 4625`, group-by `user.name` and
  `source.ip`, and threshold `10` over a 5-minute window reproduces the brute-force detection from
  Section 3 natively in Elastic, without hand-building a scheduled search.

---

## 6. Sigma rules (concept)

### What Sigma is, and why it matters
- **What it does:** Sigma is a generic, SIEM-agnostic rule format for log-based detections, written
  once in YAML and then converted (via the `sigma-cli`/`pySigma` tooling) into the native query
  syntax of whatever SIEM you actually run — SPL, KQL, or others.
- **Use case:** Without Sigma, a detection written for Splunk has to be manually rewritten to run on
  Elastic, and again for the next tool. Sigma lets the security community (and your own team, moving
  between SIEM products) share and reuse detection logic once instead of maintaining parallel
  versions in every query language.
- **Explain:** Think of Sigma as doing for detections what a normalized log schema does for log
  fields — it's a shared format that different tools can each translate into their own native
  language.

### A tiny example rule, field by field
- **Example:**
  ```yaml
  title: Multiple Failed Logons for Single Account
  logsource:
      product: windows
      service: security
  detection:
      selection:
          EventID: 4625
      condition: selection | count() by TargetUserName > 10
  ```
- **Explain, piece by piece:**
  - `title` — a human-readable name for the rule, shown in the alert.
  - `logsource` — which product and log (`windows`/`security`) this rule expects to run against,
    so the conversion tooling knows how to map `EventID` to the target SIEM's actual field name.
  - `detection` — the matching logic: `selection` defines what counts as a hit (`EventID: 4625`,
    same event as the brute-force examples above), and `condition` is the rule applied to the
    matched events — here, a count-by-field threshold, the same brute-force pattern expressed a
    third way after SPL and Elastic above.

---

## 7. Correlating multiple log sources (methodology)

### Worked example: failed logons plus new process creation
- **What it does:** Looks for a failed-logon spike on a host — Windows Event 4625 (see
  [Windows Event IDs](windows-blue-team.md#1-event-logs-the-core-of-detection)) or a Linux
  [`auth.log` failure burst](linux-blue-team.md#2-authentication-logs) — and checks whether a new
  process was created on that *same host* within a short window afterward, via
  [Sysmon Event ID 1](windows-blue-team.md#9-sysmon-enhanced-process-and-network-visibility).
- **Use case:** Either signal alone is weak. A failed-logon spike alone is often just a user who
  forgot their password, or a misconfigured service account retrying. A new process alone is just...
  a process starting, which happens constantly. But a failed-logon spike *immediately followed by* an
  unexpected new process on the same host — especially if the account that eventually succeeded
  logging in is not the one that normally uses that host — is a much stronger signal of a successful
  brute-force followed by the attacker executing something.
- **Explain:** In SPL this looks like running the Section 3 query, then for any host/time that
  crosses the threshold, running a second search against Sysmon Event ID 1 data scoped to the same
  host and a window of, say, 10 minutes after the last failed logon. Some SIEMs support this as a
  single correlated search (Splunk's `transaction` or a sub-search; Elastic's sequence-based EQL
  rules); conceptually it is always "signal A, then signal B, same host, short window" — correlating
  two medium-confidence signals into one higher-confidence alert is the core idea to take away, more
  than any specific query syntax.

---

## 8. Dashboards and alerting basics (concept)

### What a SOC dashboard typically shows
- **What it does:** A single screen, usually built from several saved searches/visualizations, giving
  an at-a-glance view of security posture.
- **Use case:** Common panels include alert volume over time (is today busier than usual?), top
  offenders (which users, hosts, or source IPs are generating the most alerts?), and open incidents
  (what's still unresolved and who owns it?) — the things an analyst or manager needs to see first
  thing in a shift without running a search.
- **Explain:** A dashboard is built from the same search/aggregation building blocks covered in
  Sections 2 and 4 — it's just those searches saved, scheduled to refresh, and arranged visually
  instead of run ad hoc.

### Scheduled search/alert vs. real-time alerting
- **What it does:** A scheduled search (also called a scheduled alert) runs a saved search on a fixed
  interval (e.g. every 5 minutes) and checks the results against a condition. Real-time alerting
  evaluates incoming events continuously as they arrive, without waiting for the next scheduled run.
- **Use case:** Scheduled searches are cheaper on SIEM resources and fine for most detections;
  real-time alerting trades more compute/licensing cost for lower detection latency, worth it for the
  handful of detections where minutes of delay genuinely matters (e.g. active data exfiltration).
- **Explain:** Most environments run almost everything as scheduled searches on a 5-15 minute
  interval and reserve real-time alerting for a short list of the highest-severity detections.

### Alert fatigue (operational reality)
- **What it does (concept):** Alert fatigue is what happens when a SIEM generates more alerts than
  analysts can meaningfully review, so real alerts get lost in a flood of noise, or analysts start
  reflexively dismissing alerts without properly investigating them.
- **Use case:** This is a real, common operational problem, not a hypothetical one — a brute-force
  detection with too low a threshold (see the tuning note in Section 3), or a rule enabled without
  reviewing its expected false-positive rate, can single-handedly bury a SOC in noise.
- **Explain:** Tuning a detection — adjusting thresholds, adding exclusions for known-good behavior,
  grouping related alerts together — is not optional polish; it's the difference between a detection
  that gets investigated and one that gets permanently muted out of frustration. Every detection
  shown in this page (the brute-force example especially) needs this kind of tuning against your own
  environment's baseline before it goes live.

---

## 9. Free/open-source options for a home lab

### Wazuh
- **What it does:** An open-source SIEM/XDR platform built on top of the Elastic Stack, with its own
  free, lightweight host agent for collecting logs and telemetry from Windows, Linux, and macOS
  endpoints.
- **Use case:** A realistic way to practice everything in this page — ingesting logs, writing
  detection rules, building dashboards — in a home lab, without an enterprise Splunk license. Deploy
  the Wazuh manager on one VM, install its agent on a couple of test Windows/Linux VMs, and you have a
  working small-scale SIEM to generate the kinds of events this page's queries search for.
- **Explain:** This is a pointer, not an install guide — Wazuh's own documentation covers manager and
  agent setup in detail; the relevant point here is that it exists, is free, and is Elastic-based, so
  the KQL/Kibana concepts in Section 4 carry over directly.

### Security Onion
- **What it does:** A free, open-source Linux distribution bundling network security monitoring
  (Suricata/Zeek-style traffic inspection — see
  [Linux Blue Team's intrusion detection section](linux-blue-team.md#13-intrusion-detection-basics))
  together with log management, in one pre-integrated package.
- **Use case:** An alternative home-lab option to Wazuh, leaning more toward network traffic analysis
  alongside log collection rather than being purely a log/event SIEM — useful if you want to practice
  correlating network-layer alerts with host-log detections (the kind of correlation described
  conceptually in Section 7) in one environment.
- **Explain:** Also a pointer rather than an install guide — the point to take away is that both
  Wazuh and Security Onion exist specifically to let you practice this page's concepts hands-on
  without enterprise tooling or licensing cost.
