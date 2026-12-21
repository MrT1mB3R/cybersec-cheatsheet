# Web Application Security Testing

Web applications are still the most common initial-access vector in real-world engagements - they are
internet-facing by design, change constantly, and often glue together first-party code with third-party
libraries and APIs. `network-tools.md` and `linux-red-team.md` already cover the quick recon commands
(`curl -I`, `gobuster`, `ffuf`, a conceptual mention of Burp/ZAP); this page goes deeper into an actual
web application testing workflow - the tools, the manual checks that should come first, and how they fit
together into one methodology.

> Test only applications you are explicitly authorized to test. Tools like SQLMap and active scanners
> send real payloads that can modify data, trigger unintended state changes, or crash a fragile app -
> always confirm scope and get explicit sign-off before running anything beyond passive recon against a
> live target. For practice, use a deliberately vulnerable lab target such as DVWA, OWASP Juice Shop, or
> a similar local lab instead of a live site.

---

## 1. Burp Suite workflow

Burp Suite (Community/Pro) is an intercepting proxy: it sits between your browser and the target app so
every request and response can be viewed, paused, and replayed before it continues. `network-tools.md`
section 13 introduces it conceptually; this section covers the actual setup and core tabs.

### Setting the browser proxy to Burp
- **What it does:** Routes all of the browser's HTTP(S) traffic through Burp instead of straight to the
  internet.
- **Use case:** The first step on any engagement - without this, Burp sees nothing.
- **Example:** In the browser's network/proxy settings, set the manual proxy to `127.0.0.1` port `8080`
  (Burp's default listener).
- **Explain:** `127.0.0.1:8080` is the loopback address and port Burp's embedded proxy listens on by
  default (configurable under **Proxy > Options**). A dedicated browser profile, or Burp's own built-in
  Chromium browser, avoids having to toggle the proxy on and off for everyday browsing.

### Installing Burp's CA certificate
- **What it does:** Installs Burp's self-signed Certificate Authority into the browser/OS trust store so
  HTTPS traffic can be decrypted and inspected, not just HTTP.
- **Use case:** Required for testing almost any modern app, since nearly everything is HTTPS-only now.
  Without it, the browser shows certificate warnings and Burp cannot read the request/response content.
- **Example:** With the proxy set to `127.0.0.1:8080`, visit `http://burp` (or `http://burpsuite` in
  newer versions) in the browser and download the CA certificate from there, then import it into the
  browser's or OS's certificate store as a trusted root.
- **Explain:** Burp terminates the HTTPS connection itself, acting as a man-in-the-middle it fully
  controls - the browser trusts Burp's CA, so it accepts the certificate Burp generates on the fly for
  each site, and Burp can then re-encrypt the traffic on its way to the real server.

### Core tabs
- **What it does:** Burp organizes testing around a handful of tabs that each do one job well.
- **Use case:**
  - **Proxy / HTTP history:** Every request and response that passed through the proxy, in order -
    the raw material for everything else. Start here to understand how the app actually talks to its
    backend.
  - **Repeater:** Takes one captured request and lets you replay it over and over with manual edits -
    change a parameter, a header, a cookie - to see how the server's response changes. The core tool for
    manual, one-request-at-a-time testing (confirming a suspected SQLi, tampering with an ID for IDOR,
    adjusting a JWT).
  - **Intruder:** Automates sending many variations of one request - substituting a wordlist into a
    chosen position (a parameter value, a header) and comparing response size/status/content across all
    of them. Conceptually similar to `ffuf`/`wfuzz` but working against an already-captured, fully
    authenticated request rather than a bare URL. (Attack-type detail - Sniper, Battering ram, Pitchfork,
    Cluster bomb - is its own topic; the concept to remember is "send a captured request many times with
    one piece swapped out, then look for the response that doesn't match the rest.")
- **Example:** Browse the target normally with the proxy on, right-click an interesting request in
  **Proxy > HTTP history**, and choose **Send to Repeater** to start editing and replaying it.
- **Explain:** This loop - capture in Proxy, send to Repeater to test manually, send to Intruder to
  fuzz at scale - is the backbone of most manual Burp testing sessions.

### Target scope settings
- **What it does:** Defines which hosts/URLs Burp should treat as "in scope," filtering what Proxy
  history, Repeater, and other tools display and act on.
- **Use case:** Defining scope before scanning anything matters for two reasons: it keeps Burp's history
  from filling up with noise from ads, CDNs, and third-party trackers the browser also loads, and - far
  more importantly on a real engagement - it reduces the risk of accidentally sending test traffic,
  Intruder payloads, or an active scan to a host that was never authorized.
- **Example:** In **Target > Scope**, add the authorized target's URL(s) to the include list, then
  enable **Proxy > Options > "Show only in-scope items"** (or the equivalent filter) so the UI reflects
  only what's actually in scope.
- **Explain:** Scope is a configuration safeguard, not a technical control that blocks traffic by
  itself in the Community edition - it still relies on the tester to also point tools (Intruder, any
  scanning) only at in-scope targets, so it complements, rather than replaces, careful target selection.

---

## 2. OWASP ZAP as the free alternative

OWASP ZAP (Zed Attack Proxy) is a free, open-source intercepting proxy with the same core idea as Burp -
browser traffic routed through a local proxy for inspection - but it leans more toward automated scanning
out of the box, where Burp's free tier leans more toward manual testing.

### Automated scan vs. Burp's manual-first workflow
- **What it does:** ZAP's Automated Scan feature crawls a target (spidering every link it can find) and
  then runs an active scan against everything it discovered, with comparatively little manual setup.
- **Use case:** A quick, broad first pass on a target when the priority is coverage over precision -
  Burp's Community edition has no automated active scanner at all (that's a Pro-only feature), so ZAP is
  often the free tool reached for when an automated sweep is wanted alongside manual testing.
- **Explain:** "Automated" trades some precision for speed - a scanner cannot understand business logic
  or multi-step workflows the way a human tester manually walking through Repeater can, so ZAP's scan
  results still need manual triage, not blind trust.

### Quick-start: pointing ZAP's browser at a target and running a baseline/active scan
- **What it does:** ZAP can launch its own browser (already wired through its proxy) and drive a scan
  from the GUI, or run headless from the command line for a quick pass/fail check.
- **Use case:** `zap-baseline.py` is specifically designed to be fast and *passive* - it spiders the
  target and reports on passive findings (missing security headers, information disclosure) without
  sending attack payloads, making it safe to run against almost anything in scope. A full *active* scan
  (ZAP's equivalent of Burp's active scanner) does send attack payloads and carries the same "can modify
  data/crash a fragile app" caution as SQLMap.
- **Example (GUI quick-start):** Launch ZAP, choose **Automated Scan**, enter the target URL, and click
  **Attack** - ZAP opens its own proxied browser, spiders the site, then runs the active scan.
- **Example (CLI baseline scan):**
  ```bash
  docker run -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://10.0.0.15
  ```
- **Explain:** `-t` sets the target URL. `zap-baseline.py` runs the passive-only baseline scan described
  above and exits with a status code reflecting how many warnings/failures it found - convenient for
  scripting and CI/CD.

### When a team picks ZAP over Burp
- **What it does:** Both tools solve the same core problem, so the choice usually comes down to budget
  and integration needs rather than capability gaps.
- **Use case:**
  - **Budget:** ZAP is entirely free; Burp's most powerful features (full active scanner, more Intruder
    throughput) sit behind a paid Pro license. Teams or individual learners without a budget for tooling
    default to ZAP for anything beyond manual Repeater-style testing.
  - **CI/CD integration:** `zap-baseline.py` (and ZAP's other automation scripts) are built to run
    headless inside a pipeline and return a pass/fail exit code, which fits naturally into an automated
    build/deploy process. Burp's automation story (Burp Suite Enterprise) exists but is a separate,
    also-paid product aimed squarely at that use case.
- **Explain:** Many practitioners use both: Burp Pro for hands-on manual testing during an engagement,
  and ZAP's baseline scan wired into CI/CD for continuous, lightweight regression checking on every build.

---

## 3. SQL injection testing with SQLMap

SQLMap automates detecting and exploiting SQL injection once a vulnerable parameter is suspected. It is
an *active* tool - it sends real payloads to the target - so scope confirmation matters more here than
almost anywhere else on this page.

> Manual confirmation should come first. A single quote (`'`) appended to a parameter causing a database
> error, or a crafted `UNION SELECT` payload returning extra columns of data, is enough to confirm SQL
> injection exists before reaching for an automated tool. Jumping straight to SQLMap against an unconfirmed
> parameter on a live app risks unnecessary load and unnecessary payloads for a finding you could have
> proven with one request in Repeater or `curl`.

### `sqlmap -u "<url>?id=1" --dbs` - database enumeration
- **What it does:** Tests the `id` parameter for SQL injection and, if found, enumerates the names of
  every database the backend account can see.
- **Use case:** The standard first SQLMap run once manual testing suggests a parameter is injectable -
  confirms the finding and shows how much the injected account can reach.
- **Example:**
  ```bash
  sqlmap -u "https://10.0.0.15/product.php?id=1" --dbs
  ```
- **Explain:** `-u` the target URL with the parameter to test already in it (`id=1` is the baseline
  value). `--dbs` lists database names once injection is confirmed, which is usually SQLMap's first
  real output beyond "this parameter is injectable."

### `--batch` - non-interactive runs
- **What it does:** Answers every SQLMap prompt with its default suggestion instead of pausing to ask.
- **Use case:** Letting SQLMap run unattended (e.g. inside a longer automated test or when you've already
  reviewed its defaults and trust them for this target) instead of babysitting a dozen yes/no prompts.
- **Example:**
  ```bash
  sqlmap -u "https://10.0.0.15/product.php?id=1" --batch --dbs
  ```
- **Explain:** Without `--batch`, SQLMap stops to ask things like "do you want to test other injection
  techniques too?" - useful the first time against a target, but repetitive on follow-up runs where the
  defaults are already known to be fine.

### `-p` - targeting a specific parameter
- **What it does:** Tells SQLMap exactly which parameter to test, instead of testing every parameter it
  can find in the URL/body/cookies.
- **Use case:** A request with many parameters where only one is suspected (from manual testing) to be
  injectable - narrows SQLMap's work and avoids noisy, slow testing of parameters that were never the
  concern.
- **Example:**
  ```bash
  sqlmap -u "https://10.0.0.15/search.php?id=1&category=books" -p id --batch --dbs
  ```
- **Explain:** `-p id` restricts testing to the `id` parameter only; `category` is left untouched even
  though it's present in the same URL.

### `--risk` / `--level` tradeoffs
- **What it does:** `--risk` (1-3) controls how aggressive/potentially-damaging the payloads SQLMap tries
  (higher risk includes payloads that can modify data, e.g. time-based heavy queries or payloads known to
  occasionally cause issues on fragile backends); `--level` (1-5) controls how thoroughly SQLMap tests -
  more injection points (cookies, headers, more parameters) and more payload variations per point.
- **Use case:** Both default to the lowest setting (`--risk 1 --level 1`) for good reason - a live,
  possibly fragile production application should start there. Raise `--level` first if the default misses
  an injection you've manually confirmed exists (e.g. it's in a header SQLMap doesn't test by default at
  level 1); only raise `--risk` deliberately, and only against a target you're confident can tolerate more
  aggressive payloads, since a higher risk setting is explicitly trading "more findings" for "more chance
  of an unintended side effect on the target."
- **Example (cautious default, explicit):**
  ```bash
  sqlmap -u "https://10.0.0.15/product.php?id=1" --risk=1 --level=1 --batch
  ```
- **Explain:** Defaulting to low risk/level on a live application isn't just caution for its own sake -
  it directly reduces the odds of the tool itself causing a data-integrity issue or an outage during
  testing, which is exactly the scenario the safety note above the whole page is warning about.

---

## 4. Cross-Site Scripting (XSS) testing basics

XSS happens when an application includes attacker-controlled input in a page without properly
neutralizing it, letting that input run as script in another user's browser.

### The three XSS types
- **Reflected XSS:** The payload comes in with the request (e.g. a URL query parameter) and is echoed
  straight back in that same response - it only fires if a victim is tricked into clicking a crafted
  link containing the payload.
- **Stored XSS:** The payload is saved server-side (a comment field, a profile bio, a support ticket) and
  then rendered later to *any* user who views that stored content - no crafted link needed, which makes
  it generally more dangerous since it can hit many victims automatically.
- **DOM-based XSS:** The payload never even reaches the server - client-side JavaScript on the page reads
  attacker-controlled data (e.g. `location.hash`, `document.referrer`) and writes it into the DOM in an
  unsafe way, so the vulnerability lives entirely in the page's own JS, not in server-side rendering.

### Manual testing with a simple, clearly-non-malicious payload
- **What it does:** Confirms the application fails to neutralize special characters/script content before
  rendering it back, using a payload whose only effect is a visible, harmless proof.
- **Use case:** The standard first manual check on any input field, URL parameter, or header that gets
  reflected somewhere in a response - before reaching for an automated scanner.
- **Example:** Submit `<script>alert(1)</script>` (or `"><svg onload=alert(1)>` if angle brackets alone
  get stripped) into the field or parameter, then check whether a JavaScript alert box actually pops when
  the page renders.
- **Explain:** A pop-up `alert(1)` is the conventional "harmless proof-of-concept" payload in the
  security community precisely *because* it does nothing beyond demonstrate that arbitrary script ran -
  it doesn't steal a cookie, redirect the page, or touch any other user's session. This is the meaningful
  difference between confirming a vulnerability responsibly and writing a real attack payload (e.g. one
  that exfiltrates `document.cookie` to an attacker-controlled server) - the latter should only ever
  appear in an authorized proof-of-concept deliverable, never run casually against a live target "just to
  see."

### Automated XSS scanners (brief)
- **What they do:** Tools like **XSStrike** and **dalfox** automate the same idea as the manual check
  above - injecting a range of payload variations into parameters and inspecting responses/DOM behavior
  for signs the payload executed - across many parameters and pages far faster than testing by hand.
- **Use case:** Reach for one once manual spot-checks suggest the app is generally weak on output
  encoding, to sweep the rest of the application for the same class of issue.
- **Example:**
  ```bash
  dalfox url https://10.0.0.15/search?q=test
  ```
- **Explain:** `dalfox` fuzzes the `q` parameter with its built-in payload set and reports which ones
  appear to have triggered. As with any automated scanner, treat hits as leads to manually confirm (with
  the simple `alert()`-style payload above), not as a final report-ready finding on their own.

---

## 5. API security testing basics

Modern web apps are frequently a thin frontend over a REST (or GraphQL) API - testing the API directly,
rather than only through the rendered UI, often surfaces issues the frontend's own validation hides.

### Manually exploring a REST API with curl or Postman
- **What it does:** Sends requests directly to API endpoints with full control over method, headers,
  auth tokens, and body - without the frontend's JavaScript shaping what gets sent.
- **Use case:** Confirming what an endpoint actually accepts and returns, independent of whatever the
  official frontend happens to send - frontend validation is not server-side validation, and an API often
  accepts more (or less) than the UI ever exercises.
- **Example:**
  ```bash
  curl -s -H "Authorization: Bearer <token>" -H "Content-Type: application/json" https://10.0.0.15/api/v1/users/42
  ```
- **Explain:** `-H "Authorization: Bearer <token>"` sends a captured auth token the way the real app
  would (grab one from Burp's Proxy history or the browser's dev tools network tab). Swapping headers,
  the HTTP method (`-X PUT`/`-X DELETE`), or the body on the same endpoint is exactly the kind of quick
  experimentation curl is well suited for; Postman offers the same capability with a saved, organized
  collection of requests, which is more convenient once there are many endpoints to track across a
  session.

### Checking for IDOR by changing an ID parameter
- **What it does:** Tests whether the API enforces that the *authenticated* user is actually allowed to
  access the specific record being requested, rather than just checking that *some* valid session exists.
- **Use case:** This is one of the most common real findings in API security testing - request a record
  by its own account's ID, confirm it returns the expected data, then request the same endpoint with a
  *different* ID (a user's own next-door ID, a sequential integer, another account's known ID) using the
  same session/token, and see whether another user's data comes back.
- **Example:**
  ```bash
  curl -s -H "Authorization: Bearer <your-token>" https://10.0.0.15/api/v1/invoices/1001
  curl -s -H "Authorization: Bearer <your-token>" https://10.0.0.15/api/v1/invoices/1002
  ```
- **Explain:** If `1002` belongs to a different account and still returns full invoice data using *your*
  token, the endpoint is checking "is this a valid request" but not "is this requester authorized to see
  *this specific* record" - a textbook Insecure Direct Object Reference (IDOR).

### JWT inspection
- **What it does:** Looks inside a JSON Web Token's header and payload to see what claims (user ID,
  roles, expiry) it actually carries.
- **Use case:** A surprisingly common beginner misunderstanding is worth calling out explicitly: a JWT's
  header and payload are just **base64-encoded**, not encrypted - anyone holding the token can read every
  claim inside it without the server's signing key. Only the signature at the end is cryptographically
  protected (to stop *tampering*), not the data itself (which is never *confidential*). Never put secrets
  (passwords, internal-only data) in a JWT payload expecting them to stay hidden from the client holding
  the token.
- **Example (concept):** Paste a captured JWT into [jwt.io](https://jwt.io) to see its header/payload/
  signature broken out visually (note: avoid pasting a *live* production token into a third-party site;
  decode locally instead when that matters).
- **Example (decode locally):**
  ```bash
  echo -n '<base64-header>' | base64 -d
  echo -n '<base64-payload>' | base64 -d
  ```
- **Explain:** A JWT is three base64url-encoded segments joined by dots: `header.payload.signature`. Take
  the first (`header`) or second (`payload`) segment, pad it if needed, and pipe it through `base64 -d`
  to get the raw JSON - no key, decryption, or special tool required, which is exactly the point this
  check demonstrates. See `docs/exploitation-frameworks.md` or a JWT-focused reference for attacking the
  *signature* itself (e.g. `alg: none`, weak secret brute-forcing) - this section is only about reading
  what's already in a token you've captured.

---

## 6. CSRF testing basics (concept)

### What CSRF is
- Cross-Site Request Forgery tricks a victim's browser into submitting a state-changing request (change
  password, transfer funds, change email) to an app the victim is already authenticated to, using the
  victim's own existing session cookie - the victim never has to see or click anything related to the
  malicious site beyond loading a page that auto-submits a hidden form or request in the background.
- It works because browsers attach cookies to a request based on the *destination* domain, not based on
  which site the request originated from - so a form hosted on `evil.example` that POSTs to
  `bank.example` still carries the victim's `bank.example` session cookie along with it.

### Checking whether state-changing requests have an anti-CSRF token
- **What it does:** Confirms whether a sensitive action's request includes a server-issued, unpredictable
  token that an attacker's page could not know or guess in advance.
- **Use case:** For any state-changing endpoint (not a plain `GET` that only reads data), check the
  request body/headers captured in Burp or `curl -v` for a token field (commonly named something like
  `csrf_token`, `_token`, or sent as a custom header) tied to the session, then confirm the server
  actually rejects the request when that token is removed or replaced with an invalid value - many apps
  include a token field but fail to validate it server-side, which is the same as having no protection.
- **Example:** Replay a captured state-changing request in Repeater with the CSRF token field deleted (or
  set to an obviously wrong value) and see if the server still processes it (HTTP 200 and the state
  actually changes) instead of rejecting it.

### Why SameSite is the modern mitigation
- **What it does:** The `SameSite` cookie attribute tells the browser itself whether to attach a cookie
  on a cross-site request at all, rather than relying on the application to validate a token.
- **Use case:** `SameSite=Strict` or `SameSite=Lax` (the current browser default when the attribute is
  absent) means the session cookie simply isn't sent on most cross-site requests in the first place,
  closing off the attack at the browser level regardless of whether the app remembered to check a token.
- **Explain:** `Strict` never sends the cookie cross-site (even following a link from another site);
  `Lax` sends it for plain top-level navigation (clicking a link) but not for cross-site POSTs/background
  requests, which covers the classic CSRF scenario while keeping normal link-clicking usable. Anti-CSRF
  tokens remain a useful defense-in-depth layer, but `SameSite` cookies have become the baseline modern
  mitigation because they require no per-form server-side code to get right.

---

## 7. Secrets scanning in source code / repos

Credentials and API keys accidentally committed to a git repository are a persistent, high-impact finding
class - and one of the easiest to check for mechanically.

### `gitleaks`
- **What it does:** Scans a git repository (working tree and, importantly, its full commit history) for
  patterns matching API keys, tokens, private keys, and other credential formats.
- **Use case:** A fast first check against any repository in scope - internal source, a client's
  open-sourced project, or your own codebase before a public release.
- **Example:**
  ```bash
  gitleaks detect --source . -v
  ```
- **Explain:** `detect` runs the scan, `--source .` points it at the current directory's git repo, `-v`
  prints each match verbosely instead of only a summary count.

### `trufflehog`
- **What it does:** Similar goal to gitleaks - scans for secrets using both regex patterns and (in newer
  versions) live credential verification against the provider's API, so it can tell you whether a found
  key is still active, not just that it matches a pattern.
- **Use case:** A good second opinion alongside gitleaks, especially when "is this still a live
  credential" matters for prioritizing which finding to report first.
- **Example:**
  ```bash
  trufflehog filesystem .
  ```
- **Explain:** `filesystem` mode scans a local path (`.` = current directory) rather than reaching out to
  a remote repository URL; trufflehog also supports scanning git history directly with `trufflehog git
  file://.`, and remote sources like `trufflehog github --repo=<url>`.

### Why checking git history matters, not just current files
- **What it does/why it matters:** A secret that was committed and later "deleted" in a follow-up commit
  is **not actually gone** - git keeps every prior version of every file by default, so the original
  commit containing the secret is still sitting in the repository's history, recoverable by anyone who
  can clone it and check out (or simply `git log -p` through) an old commit.
- **Use case:** This is why both tools above default to scanning the full commit history, not just the
  files currently on disk - a repository can look perfectly clean in its current `HEAD` while still
  leaking a production API key three commits back. If a real secret is found this way, the fix is
  rotating the credential itself, not just removing it from the latest commit - removing it from history
  (e.g. with `git filter-repo` or BFG Repo-Cleaner) is a good hygiene step but doesn't undo exposure if
  the repo was ever cloned or pushed publicly before the cleanup.

---

## 8. Directory/file fuzzing recap and cross-reference

`network-tools.md` section 20 already covers `ffuf` (and `wfuzz`) in depth for directory and parameter
fuzzing - see that section for the full `-w`/`-u`/`FUZZ`/`-fc`/`-fs` workflow rather than duplicating it
here. One high-value addition worth calling out on its own:

### Fuzzing for common backup/config file extensions
- **What it does:** Specifically targets file extensions that editors, deployment scripts, and sloppy
  manual edits commonly leave behind - `.bak`, `.old`, `.env`, and version-control leftovers like
  `.git/config` - rather than only the page/directory names a normal content fuzz checks.
- **Use case:** A quick, high-value check on any target: these files frequently contain database
  credentials, API keys, or full source that was never meant to be web-accessible, and they're easy to
  miss with a content-only wordlist since the *filename* that matters is a known-good page with an
  unexpected extension tacked on (e.g. `config.php.bak` sitting next to the real `config.php`).
- **Example:**
  ```bash
  ffuf -w /usr/share/wordlists/dirb/common.txt -u https://10.0.0.15/FUZZ -e .bak,.old,.env -fc 404
  ```
- **Explain:** `-e .bak,.old,.env` appends each extension to every wordlist entry in turn (the same role
  `-e` plays for `dirsearch` in `linux-red-team.md` section 6). Always also try the `.git/config` path
  directly (`curl -s https://10.0.0.15/.git/config`) - an exposed `.git` directory on a live site is one
  of the single highest-value findings a quick fuzz can turn up, since tools like `git-dumper` can then
  reconstruct the entire source tree from it.

---

## 9. A practical web-app testing checklist (methodology)

Tying the sections above (and the recon already covered elsewhere on this site) into one end-to-end
pass:

1. **Recon** - map what you're actually testing before touching anything active.
   - Web-specific recon from `linux-red-team.md` section 6 (`curl -I`, headers, `robots.txt`).
   - Port/service discovery from `network-tools.md` (`nmap -sV` on the web ports, `dirsearch`/`gobuster`
     for content discovery).
2. **Proxy everything through Burp or ZAP** - get the browser's traffic flowing through Section 1 or 2's
   setup before doing anything else manual, so every subsequent request is captured for replay/review.
3. **Manually test authentication and session handling** - login flow, password reset, logout, session
   cookie attributes (`Secure`, `HttpOnly`, `SameSite` - Section 6), and whether a session actually
   invalidates on logout.
4. **Test for injection** - SQL injection (Section 3: manual confirmation first, then SQLMap) and
   Cross-Site Scripting (Section 4: manual payload first, then an automated scanner for coverage) on
   every input point: form fields, URL parameters, headers, JSON bodies.
5. **Test for IDOR / broken access control** - systematically swap IDs and roles across API calls and
   UI actions (Section 5) to confirm authorization is enforced per-record, not just per-session.
6. **Check for exposed secrets** - run `gitleaks`/`trufflehog` (Section 7) against any repository you can
   reach (an exposed `.git/config` from Section 8's fuzz check is itself a way *into* a repo to scan), and
   check for leftover backup/config files directly on the live app.
7. **Report** - for every confirmed finding, record the request/response evidence, impact, and a concrete
   fix, following the same discipline as `linux-red-team.md` section 11 (command, timestamp, host, output
   snippet, impact, fix) - adapted here to "request, response, endpoint, impact, fix."

> This checklist assumes everything above is in scope and sign-off was obtained before Section 1; if any
> step would move from passive recon to active testing on a target you're unsure about, stop and confirm
> scope first.
