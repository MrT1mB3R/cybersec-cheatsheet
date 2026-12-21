# Cloud Security Commands

Cloud misconfigurations are now one of the most common real-world breach causes - a public S3
bucket, an overly broad IAM policy, or a security group open to the world can expose an entire
organization without a single line of exploit code. A modern pentester or blue-teamer needs basic
AWS, Azure, and GCP command-line fluency to find these issues before an attacker does.

> Only run these commands against accounts, subscriptions, or projects you own or are explicitly
> authorized to test. Cloud providers' acceptable-use policies treat unauthorized scanning of their
> infrastructure as abuse - separate from whether you have authorization from the target account's
> owner. Having a bug bounty scope for an application does not automatically authorize scanning the
> cloud account behind it; check the program's scope rules first.

---

## 1. AWS CLI basics

### `aws configure`
- **What it does:** Sets up the AWS CLI with an access key, secret key, default region, and output format.
- **Use case:** First step before running any AWS command - the CLI needs credentials to call the API.
- **Example:**
  ```bash
  aws configure
  ```
- **Explain:** Prompts for `AWS Access Key ID`, `AWS Secret Access Key`, `Default region name`, and `Default output format`. Credentials are stored in `~/.aws/credentials`; never commit this file or paste its contents into a report.

### `aws sts get-caller-identity`
- **What it does:** Confirms who you are authenticated as and which account you are operating in.
- **Use case:** Always run this first after configuring credentials - it's the cloud equivalent of `whoami`.
- **Example:**
  ```bash
  aws sts get-caller-identity
  ```
- **Explain:** Returns the `UserId`, `Account` (12-digit AWS account ID), and `Arn` (full identity path). Confirm the `Account` matches the engagement scope before running anything else.

### `aws iam list-users`
- **What it does:** Lists IAM users in the account.
- **Use case:** Permission and identity enumeration - mapping who exists before checking what they can do.
- **Example:**
  ```bash
  aws iam list-users --output table
  ```
- **Explain:** `--output table` formats the result for readability. Requires `iam:ListUsers` permission; a denied call here is itself informative about your current access level.

### `aws iam list-attached-user-policies`
- **What it does:** Lists the managed IAM policies attached to a specific user.
- **Use case:** Checking what permissions a user (including your own credentials) actually have.
- **Example:**
  ```bash
  aws iam list-attached-user-policies --user-name alice
  ```
- **Explain:** Only shows managed (attached) policies - inline policies need `aws iam list-user-policies` separately. Combine both to get the full picture for one user.

### `aws s3 ls`
- **What it does:** Lists all S3 buckets in the account (or objects inside one, when given a bucket path).
- **Use case:** Bucket enumeration - the starting point for any S3 misconfiguration check.
- **Example:**
  ```bash
  aws s3 ls
  aws s3 ls s3://example-bucket
  ```
- **Explain:** The first form lists bucket names account-wide; the second lists the objects/prefixes inside a named bucket. Requires `s3:ListAllMyBuckets` and `s3:ListBucket` respectively.

### Checking a bucket's public access block config
- **What it does:** Shows whether S3's account-level or bucket-level "Block Public Access" settings are protecting a bucket from accidental public exposure.
- **Example:**
  ```bash
  aws s3api get-public-access-block --bucket example-bucket
  ```
- **Explain:** Four settings are returned (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`); all `true` is the safe default. A bucket with none of these set, or with them explicitly disabled, is worth checking for actual public access next (Section 2).

---

## 2. Common AWS misconfigurations (what to check for)

### Publicly readable or writable S3 buckets
- **What it does:** `get-bucket-acl` shows the bucket's access control list; `get-public-access-block` (Section 1) shows whether public-access protections are active.
- **Use case:** The single most common cloud finding - a bucket readable or writable by anyone on the internet, often holding backups, logs, or source code.
- **Example:**
  ```bash
  aws s3api get-bucket-acl --bucket example-bucket
  ```
- **Explain:** Look for a grantee URI of `http://acs.amazonaws.com/groups/global/AllUsers` (anyone, unauthenticated) or `.../AuthenticatedUsers` (any AWS account, not just this one) with `READ` or `WRITE` permission - either is a reportable misconfiguration.

### Overly permissive IAM policies
- **What it does:** Reviews a policy document for wildcard grants.
- **Use case:** A policy with `"Action": "*"` and `"Resource": "*"` grants full control over the entire account - a critical finding if attached to a user, role, or service that doesn't need it.
- **Example:**
  ```bash
  aws iam get-policy-version --policy-arn arn:aws:iam::123456789012:policy/ExamplePolicy --version-id v1
  ```
- **Explain:** Inspect the returned JSON's `Statement` blocks for `"Effect": "Allow"` paired with `"Action": "*"` and `"Resource": "*"` - this is the AWS equivalent of root access with no restrictions.

### Unused or old access keys
- **What it does:** Lists access keys for a user along with their creation date and last-used status.
- **Use case:** Long-lived, unrotated access keys are a persistent credential-exposure risk - the longer a key exists, the more places it may have leaked.
- **Example:**
  ```bash
  aws iam list-access-keys --user-name alice
  ```
- **Explain:** Cross-reference the `CreateDate` against your rotation policy (commonly 90 days), and pair with `aws iam get-access-key-last-used --access-key-id <id>` to flag keys that are old *and* still active but rarely used - often forgotten service credentials.

### Security groups open to 0.0.0.0/0 on sensitive ports
- **What it does:** Lists EC2 security group rules.
- **Use case:** Finding firewall rules that expose administrative or database ports to the entire internet.
- **Example:**
  ```bash
  aws ec2 describe-security-groups --query "SecurityGroups[].IpPermissions[?contains(IpRanges[].CidrIp, '0.0.0.0/0')]"
  ```
- **Explain:** `0.0.0.0/0` means "any IPv4 address." Flag this combined with sensitive ports: `22` (SSH), `3389` (RDP), `3306`/`5432` (databases), or `0-65535` (all ports) - any of these open to the world is a high-severity finding.

---

## 3. Azure CLI basics

### `az login`
- **What it does:** Authenticates the Azure CLI, opening a browser for interactive sign-in.
- **Use case:** First step before running any Azure command.
- **Example:**
  ```bash
  az login
  ```
- **Explain:** For automation or headless environments, use `az login --service-principal -u <app-id> -p <password-or-cert> --tenant <tenant-id>` instead.

### `az account show`
- **What it does:** Shows the currently active subscription.
- **Use case:** Confirming which subscription you're operating in before running anything - the Azure equivalent of `aws sts get-caller-identity`.
- **Example:**
  ```bash
  az account show
  ```
- **Explain:** Returns `id` (subscription ID), `name`, `tenantId`, and the signed-in `user`. If you have access to multiple subscriptions, switch with `az account set --subscription <id>`.

### `az ad signed-in-user show`
- **What it does:** Shows details of the currently authenticated Azure AD (Entra ID) user.
- **Use case:** Confirming your own identity and object ID for permission checks.
- **Example:**
  ```bash
  az ad signed-in-user show
  ```
- **Explain:** Returns the user's `displayName`, `userPrincipalName`, and `id` (object ID) - useful as input to `az role assignment list --assignee <id>` below.

### `az vm list`
- **What it does:** Lists virtual machines in the current subscription.
- **Use case:** Asset enumeration - inventorying compute resources in scope.
- **Example:**
  ```bash
  az vm list --output table
  ```
- **Explain:** `--output table` gives a readable summary; drop it for full JSON including network config, OS disk, and tags.

### `az storage account list`
- **What it does:** Lists storage accounts (Azure's equivalent of S3) in the current subscription.
- **Use case:** Starting point for storage enumeration, mirroring `aws s3 ls`.
- **Example:**
  ```bash
  az storage account list --output table
  ```
- **Explain:** Each storage account can contain blob containers, file shares, queues, and tables - follow up with Section 4 to check container-level permissions.

### `az role assignment list`
- **What it does:** Lists RBAC role assignments, scoped to a user, group, or resource.
- **Use case:** Checking your own effective permissions, or auditing who has what access on a resource.
- **Example:**
  ```bash
  az role assignment list --assignee <object-id> --all --output table
  ```
- **Explain:** `--all` includes assignments inherited from management group or subscription scope, not just the current resource group. Look at the `roleDefinitionName` column for `Owner` or `Contributor` at a broad scope.

---

## 4. Common Azure misconfigurations

### Publicly accessible storage containers
- **What it does:** Shows the public access level configured on a blob container.
- **Use case:** The Azure equivalent of a public S3 bucket check.
- **Example:**
  ```bash
  az storage container show-permission --name example-container --account-name examplestorage --auth-mode login
  ```
- **Explain:** The returned `publicAccess` field will be `off` (private, the safe default), `blob` (anonymous read of blobs, but not container listing), or `container` (anonymous read and listing of everything) - either non-`off` value needs justification.

### Overly broad RBAC role assignments
- **What it does:** Reviews role assignments for scope and privilege level.
- **Use case:** `Owner` or `Contributor` granted at the subscription level (instead of a single resource group) means that identity can affect every resource in the subscription.
- **Example:**
  ```bash
  az role assignment list --all --query "[?roleDefinitionName=='Owner' || roleDefinitionName=='Contributor']" --output table
  ```
- **Explain:** Check the `scope` field on each result - `/subscriptions/<id>` is subscription-wide; `/subscriptions/<id>/resourceGroups/<name>` is scoped to one resource group. Broad scope plus a high-privilege role on a non-admin identity is a standard finding.

### NSGs open to the internet
- **What it does:** Lists Network Security Group rules.
- **Use case:** The Azure equivalent of the AWS security-group check - finding firewall rules that expose sensitive ports to any source.
- **Example:**
  ```bash
  az network nsg list --query "[].securityRules[?access=='Allow' && sourceAddressPrefix=='*']" --output table
  ```
- **Explain:** `sourceAddressPrefix: '*'` (or `Internet`) combined with `Allow` on a sensitive destination port (`22`, `3389`, `1433` for SQL Server, etc.) is the same class of finding as an AWS security group open to `0.0.0.0/0`.

---

## 5. Google Cloud (gcloud) basics

### `gcloud auth login`
- **What it does:** Authenticates the gcloud CLI via a browser sign-in flow.
- **Use case:** First step before running any gcloud or gsutil command.
- **Example:**
  ```bash
  gcloud auth login
  ```
- **Explain:** For service accounts and automation, use `gcloud auth activate-service-account --key-file=key.json` instead - never commit that key file.

### `gcloud config list`
- **What it does:** Shows the current gcloud CLI configuration - active account, project, and region/zone defaults.
- **Use case:** Confirming which project and identity you're operating as before running anything else.
- **Example:**
  ```bash
  gcloud config list
  ```
- **Explain:** The `core.account` and `core.project` values are what every subsequent command will default to unless overridden with `--project` or `--account` flags.

### `gcloud projects list`
- **What it does:** Lists GCP projects the current identity can see.
- **Use case:** Asset/scope enumeration - confirming which projects exist and are in scope.
- **Example:**
  ```bash
  gcloud projects list
  ```
- **Explain:** Only returns projects your identity has at least `resourcemanager.projects.get` on - a short list doesn't necessarily mean the organization only has a few projects, just that you can only see a few.

### `gcloud iam service-accounts list`
- **What it does:** Lists service accounts in the current project.
- **Use case:** Service accounts are GCP's non-human identities, often over-permissioned since they're created once and rarely reviewed.
- **Example:**
  ```bash
  gcloud iam service-accounts list
  ```
- **Explain:** Follow up on any account of interest with `gcloud projects get-iam-policy <project-id> --flatten="bindings[].members" --filter="bindings.members:serviceAccount:<email>"` to see exactly what roles it holds.

### `gsutil ls` (bucket enumeration)
- **What it does:** Lists GCS (Google Cloud Storage) buckets, or objects inside one.
- **Use case:** The GCP equivalent of `aws s3 ls` - starting point for storage enumeration.
- **Example:**
  ```bash
  gsutil ls
  gsutil ls gs://example-bucket
  ```
- **Explain:** The first form lists all buckets visible to your identity project-wide; the second lists contents of a named bucket.

---

## 6. Common GCP misconfigurations

### Publicly readable GCS buckets
- **What it does:** Shows the IAM policy bindings on a specific bucket.
- **Use case:** The GCP equivalent of checking an S3 bucket ACL or an Azure container's public access level.
- **Example:**
  ```bash
  gsutil iam get gs://example-bucket
  ```
- **Explain:** Look for a binding where `members` includes `allUsers` (anyone on the internet, unauthenticated) or `allAuthenticatedUsers` (any Google account) with a role like `roles/storage.objectViewer` or broader - either is a reportable misconfiguration.

### Overly permissive service account roles
- **What it does:** Reviews the IAM roles bound to a service account at the project level.
- **Use case:** A service account with `roles/owner` or `roles/editor` at the project scope can affect or read nearly everything in that project - a common and serious over-provisioning finding.
- **Example:**
  ```bash
  gcloud projects get-iam-policy <project-id> --flatten="bindings[].members" --filter="bindings.role:roles/owner OR bindings.role:roles/editor"
  ```
- **Explain:** Compare the bound role against what the service account's actual workload needs - most service accounts only need a handful of narrowly-scoped permissions, not `owner`/`editor`.

### Firewall rules allowing 0.0.0.0/0
- **What it does:** Lists VPC firewall rules.
- **Use case:** The GCP equivalent of the AWS/Azure open-firewall checks.
- **Example:**
  ```bash
  gcloud compute firewall-rules list --filter="sourceRanges:0.0.0.0/0" --format="table(name,sourceRanges.list(),allowed[].map().firewall_rule().list())"
  ```
- **Explain:** Any rule with `sourceRanges` of `0.0.0.0/0` and an `allowed` port of `22`, `3389`, or a database port is a high-severity finding, same reasoning as the AWS and Azure equivalents above.

---

## 7. Automated cloud security scanners (concept)

### ScoutSuite
- **What it does:** A multi-cloud (AWS, Azure, GCP, Alibaba Cloud, Oracle Cloud) auditing tool that uses each provider's own API to pull configuration data and generates a browsable HTML report flagging misconfigurations.
- **Use case:** Used in authorized assessments to get broad configuration coverage quickly across an entire account, rather than checking each service by hand.
- **Example (LAB / AUTHORIZED-ONLY):**
  ```bash
  scout aws --profile example-profile
  ```
- **Explain:** `--profile` selects which configured AWS CLI profile to audit. Run only against accounts you are explicitly authorized to assess - it calls read-only API actions across dozens of services, which can itself trigger monitoring alerts the account owner should be expecting.

### Prowler
- **What it does:** An AWS-focused (with growing Azure/GCP support) command-line security assessment tool that runs hundreds of checks mapped to standards like CIS Benchmarks, and outputs pass/fail results per check.
- **Use case:** Used in authorized assessments for compliance-oriented audits - it's often the tool organizations run against their own accounts, and that pentesters run to validate the same baseline.
- **Example (LAB / AUTHORIZED-ONLY):**
  ```bash
  prowler aws --profile example-profile
  ```
- **Explain:** Produces a detailed, check-by-check report (CSV, JSON, or HTML). Like ScoutSuite, this makes many read-only API calls across the account - confirm authorization and scope before running it, and expect it to be visible in the account's own audit logging (Section 9).

### Why automated scanning doesn't replace manual verification
- **What it does (concept):** Both tools check configuration *state* against known-bad patterns - they don't understand business context, compensating controls, or whether a flagged resource is actually reachable or sensitive.
- **Explain:** A scanner will flag every public S3 bucket, but only manual review tells you whether one actually contains sensitive data, whether a security group's open port is bound to a service that isn't even listening, or whether a flagged IAM policy is attached to anything in practice. Treat scanner output as a prioritized checklist to verify, never as a finished report to hand to a client.

---

## 8. Cloud metadata service abuse awareness (concept)

### What the instance metadata service is
- **What it does (concept):** Every major cloud provider exposes an internal-only HTTP endpoint - most commonly `169.254.169.254` - reachable only from inside a running VM or container, which the instance queries at boot and at runtime for its own configuration: hostname, network details, user-data scripts, and, critically, temporary IAM/service-account credentials for whatever role is attached to that instance.
- **Use case:** Legitimate and essential - this is how workloads get temporary, auto-rotating cloud credentials without a human ever typing an access key into the machine.

### Why SSRF-to-metadata-service is a critical cloud-specific finding
- **What it does (concept):** If a web application running on that instance has a Server-Side Request Forgery (SSRF) vulnerability - where an attacker can make the server fetch an attacker-chosen URL - the attacker can point it at `http://169.254.169.254/...` and have the *server itself* retrieve its own IAM role's temporary credentials, which are then reflected back in the vulnerable response.
- **Use case:** This single class of bug has been behind some of the most severe real-world cloud breaches, because it converts a "the app fetches a URL" bug into full credential theft for whatever privileges the instance's role holds - often far more than the web app itself needed.
- **Explain:** This cheat sheet covers this **conceptually only** - no exploitation walkthrough is included. If you find SSRF in an authorized engagement, confirming metadata-service reachability is standard, but treat any retrieved credentials as highly sensitive: report their existence and scope, redact the values, and never use them beyond what's needed to prove impact within your authorized scope.

### IMDSv2 as the mitigation
- **What it does (concept):** AWS's IMDSv2 (and equivalent hardened metadata service versions on Azure/GCP) requires a session token, obtained via a `PUT` request with a custom header, before any metadata `GET` request is honored.
- **Use case:** Most SSRF vulnerabilities only let an attacker control a simple `GET` request URL - they cannot also set the custom header IMDSv2 requires or issue the initial `PUT`. This closes off the most common SSRF-to-credential-theft path without removing the metadata service's legitimate function.
- **Explain:** When reviewing an AWS environment, checking whether IMDSv2 is enforced account-wide (`aws ec2 describe-instances --query "Reservations[].Instances[].MetadataOptions.HttpTokens"` - look for `required`, not `optional`) is a standard, read-only hardening check worth including in any cloud assessment.

---

## 9. Blue-team cloud basics

### CloudTrail (AWS)
- **What it does:** Records every API call made in an AWS account - who made it, from where, when, and what the result was - functioning as the cloud equivalent of Windows Event Logs.
- **Use case:** The first place to look during a cloud incident or audit: every `s3:GetObject`, `iam:CreatePolicy`, or console login leaves a CloudTrail event.
- **Example:**
  ```bash
  aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=ConsoleLogin --max-results 20
  ```
- **Explain:** `lookup-events` queries the last 90 days by default without needing a configured trail; for longer retention and more reliable querying, trails are normally also delivered to an S3 bucket and queried via Athena.

### Activity Log (Azure)
- **What it does:** Records subscription-level control-plane operations - resource creation, deletion, and role assignment changes - the Azure equivalent of CloudTrail.
- **Use case:** Reviewing who changed what in a subscription, especially around an incident window.
- **Example:**
  ```bash
  az monitor activity-log list --start-time 2026-12-20T00:00:00Z --query "[?level=='Critical' || level=='Error']" --output table
  ```
- **Explain:** Azure Activity Log covers control-plane (management) operations only - data-plane operations (like reading a blob's contents) need separate diagnostic logging enabled on that specific resource.

### Cloud Audit Logs (GCP)
- **What it does:** Records administrative actions (Admin Activity logs, always on) and, where enabled, data access (Data Access logs) across GCP services - the GCP equivalent of CloudTrail and Activity Log.
- **Use case:** Reviewing IAM policy changes, resource creation/deletion, and (if enabled) who read what data.
- **Example:**
  ```bash
  gcloud logging read "logName:activity" --limit 20 --format json
  ```
- **Explain:** Admin Activity logs are free and always on; Data Access logs for services like Cloud Storage and BigQuery must be explicitly enabled per-service and incur extra cost, so confirm during an assessment whether they're actually turned on before assuming a trail exists.

### Why reviewing IAM policy changes and failed API calls matters
- **What it does (concept):** An attacker who gains a foothold frequently tries to escalate or persist by modifying IAM policies (adding themselves to an admin group, attaching a wildcard policy) or probes for access with calls that fail before finding one that succeeds.
- **Use case:** A spike in `AccessDenied`/`Forbidden` results followed by a successful privilege-escalating call is one of the highest-signal patterns in any cloud environment, across all three providers.
- **Explain:** Baseline what IAM changes are "normal" for your environment (who typically makes them, how often) so a change outside that pattern stands out quickly during review.

### Cloud-native SIEM integration (brief note)
- **What it does (concept):** Each provider offers a managed detection service that ingests these audit logs plus additional telemetry (network flow logs, DNS queries, workload behavior) and applies built-in threat detection: GuardDuty (AWS), Microsoft Defender for Cloud (Azure), and Security Command Center (GCP).
- **Use case:** These are the managed alternative to building detection rules by hand against raw audit logs - most organizations running any meaningful cloud footprint have one of these enabled rather than relying on manual log review alone.
- **Explain:** Checking whether one of these is actually enabled and whether its findings are reviewed (not just collecting dust in a console) is itself a worthwhile blue-team maturity check during an assessment.
