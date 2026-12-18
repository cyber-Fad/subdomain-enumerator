# Subdomain Enumerator & Infrastructure Change Analyzer

A Python-based reconnaissance tool for discovering subdomains, collecting DNS information, maintaining scan history, and analysing changes in observed DNS infrastructure over time.

The project combines basic subdomain enumeration with historical DNS comparison to help identify changes in an organisation's externally observable domain infrastructure.

## Features

### Reconnaissance

- **Wordlist-based enumeration:** Checks candidate subdomains using a custom wordlist.
- **Certificate Transparency discovery:** Uses certificate records from crt.sh to identify additional subdomain candidates.
- **DNS resolution:** Resolves discovered hostnames and identifies their IPv4 addresses.
- **DNS record collection:** Collects A, AAAA, CNAME, MX, NS, and TXT records.
- **Wildcard DNS detection:** Uses randomly generated hostnames to identify possible wildcard DNS configurations.
- **HTTP/HTTPS checks:** Performs basic web requests and records response status codes.
- **Input validation:** Accepts domain names and URLs, normalises input, and performs basic domain-format validation.

### Historical Analysis

- **SQLite scan history:** Stores scan metadata, discovered subdomains, DNS observations, and DNS query statuses.
- **Scan comparison:** Compares the two most recent scans to identify newly observed and no-longer-observed subdomains and IP changes.
- **DNS record comparison:** Identifies added and removed DNS records between scans.
- **IP change analysis:** Extracts individual A-record IP address changes, including multiple IP addresses per hostname.
- **Infrastructure change correlation:** Groups related hostname changes based on shared previous IP addresses to identify possible infrastructure change patterns.
- **CDN/cloud/WAF context:** Adds optional ProjectDiscovery cdncheck enrichment and conservative CNAME-based provider hints. Provider matches add context to shared-IP correlations; they do not establish common ownership.
- **Subdomain takeover indicators:** Checks stored CNAME observations against a small, curated set of provider-specific dangling-resource indicators. Findings are labelled as potential candidates and require manual validation.
- **Unresolved CNAME preservation:** Retains CNAME evidence for candidate hostnames that do not resolve through IPv4, so they remain available for provider and takeover analysis.
- **Read-only Cloudflare DNS inventory:** Optionally retrieves configured records for a Cloudflare zone using a DNS Read API token. These records remain separate from public DNS observations.
- **Cloudflare-backed takeover checks:** Can analyse configured Cloudflare CNAME targets, including records that public DNS responses do not expose because of proxying or CNAME flattening.

## Infrastructure Change Analysis

One of the project's main features is its ability to correlate DNS changes across multiple hostnames.

For example, suppose two scans show:

| Hostname | Previous IP | Current IP |
|---|---|---|
| www.example.com | 192.0.2.10 | 198.51.100.10 |
| api.example.com | 192.0.2.10 | 198.51.100.20 |
| portal.example.com | 192.0.2.10 | 198.51.100.30 |

The tool can identify that all three hostnames previously shared the same IP address and now point to different addresses.

This is reported as a possible shared-source infrastructure change event.

**Important:** Shared IP relationships are evidence of an observed DNS relationship, not proof of common ownership or a coordinated infrastructure migration.

## Technologies

- Python 3
- SQLite
- Requests
- dnspython
- Socket
- argparse
- Regular expressions
- pathlib
- urllib.parse
- JSON and subprocess (for optional cdncheck integration)
- ProjectDiscovery cdncheck (optional external utility)

## Project Structure

```text
subdomain-enumerator/
├── main.py
├── database.py
├── provider_detection.py
├── takeover_detection.py
├── cloudflare_dns.py
├── wordlist.txt
├── requirements.txt
├── README.md
├── .gitignore
├── test_provider_detection.py
├── test_takeover_detection.py
├── test_latest_dns_snapshot.py
├── test_cloudflare_dns.py
├── test_dns_query_status.py
├── test_dns_observation_comparison.py
├── test_scan_comparison.py
├── test_infrastructure_analysis.py
├── test_ip_changes.py
├── test_shared_source_ip.py
└── test_multi_ip_changes.py
```

The SQLite database and scan report are generated locally and are not intended to be committed to the repository.

## Installation

### Requirements

- Python 3.10 or newer
- pip
- Git
- Internet connectivity for external reconnaissance requests

### 1. Clone the repository

```bash
git clone https://github.com/cyber-Fad/subdomain-enumerator.git
cd subdomain-enumerator
```

### 2. Create a virtual environment

**Windows (PowerShell or Command Prompt):**

```cmd
py -m venv .venv
```

**Linux / macOS:**

```bash
python3 -m venv .venv
```

### 3. Install dependencies

**Windows (PowerShell or Command Prompt):**

```cmd
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

**Linux / macOS:**

First activate the virtual environment:

```bash
source .venv/bin/activate
```

Then install the dependencies:

```bash
python -m pip install -r requirements.txt
```

**Linux / macOS note:** Create and manage the virtual environment as your normal user. Avoid using `sudo` to create the virtual environment or install its dependencies.

**Windows note:** Windows commands use the virtual environment's Python executable directly. This avoids the need to activate `Activate.ps1` or change PowerShell's execution policy.

### 4. Verify installation

**Windows (PowerShell or Command Prompt):**

```cmd
.\.venv\Scripts\python.exe main.py --help
```

**Linux / macOS:**

```bash
python main.py --help
```

If the help menu displays the available commands, the installation was successful.

## Optional CDN / cloud provider enrichment

The `providers` command can use ProjectDiscovery's `cdncheck` utility for IP- and DNS-based CDN, cloud, and WAF provider identification.

The utility is optional. Without it, the project still reports its local CNAME-based provider hints.

Install `cdncheck` using the instructions in its official repository:

<https://github.com/projectdiscovery/cdncheck>

The upstream installation command is:

```bash
go install -v github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest
```

The required Go version can change; follow the current upstream installation requirements. Ensure the Go binary directory (normally `$(go env GOPATH)/bin`) is included in your `PATH`, then verify:

```bash
cdncheck -version
```

## Optional Cloudflare DNS inventory

The project can retrieve configured DNS records for a Cloudflare zone through the Cloudflare DNS Records API. This is useful when proxied records or CNAME flattening mean that public DNS responses do not expose the configured CNAME target.

The integration is read-only. It uses two GET endpoints and never creates, edits, or deletes Cloudflare resources.

For automatic zone discovery by domain, create a custom API token with these permissions:

- **Permission 1:** Zone / Zone / Read (the List Zones API permission is named `Zone Zone Read`).
- **Permission 2:** Zone / DNS / Read.
- **Zone Resources:** Include the zones the tool is allowed to inspect. Select the specific zones for least privilege, or all zones in the relevant account if you want to use the same token for several domains in that account.

The first permission lets the tool look up which accessible zone exactly matches the domain. The second lets it list DNS records in that zone. A token can be reused for multiple zones within its configured resource scope; it cannot read zones in accounts or zones to which it has not been granted access.

If you prefer to supply a known zone ID yourself, set only the DNS Read permission and configure the optional `CLOUDFLARE_ZONE_ID` override. In that mode, the tool skips the List Zones lookup and calls the DNS Records endpoint directly.

Keep the token secret; do not paste it into source code, commit it, or store it in the repository. See the [Cloudflare List Zones API documentation](https://developers.cloudflare.com/api/zones/methods/list/), [Cloudflare List DNS Records API documentation](https://developers.cloudflare.com/api/dns/records/methods/list/), and [Cloudflare API authentication guidance](https://developers.cloudflare.com/fundamentals/api/how-to/make-api-calls/).

Set the token in the current terminal session. This prompt does not echo the token or place it directly in shell history:

```bash
read -rsp "Cloudflare API token: " CLOUDFLARE_API_TOKEN
echo
export CLOUDFLARE_API_TOKEN
```

Normally, no Zone ID environment variable is needed. To deliberately pin the integration to a known zone and skip zone discovery, you may additionally set:

```bash
export CLOUDFLARE_ZONE_ID="YOUR_ZONE_ID"
```

These environment variables are available only to the current shell session unless you configure them separately. The integration filters the returned records to the requested domain and does not save API inventory records into public-DNS scan history.

## Usage

The examples below use `python` after virtual environment activation on Linux/macOS.

On Windows (PowerShell or Command Prompt), use:

```cmd
.\.venv\Scripts\python.exe
```

in place of `python` when executing the commands.

### Display available commands

```bash
python main.py --help
```

### 1. Run a reconnaissance scan

```bash
python main.py scan example.com
```

The scan performs subdomain discovery, DNS resolution, DNS record collection, wildcard checks, and basic HTTP/HTTPS checks.

### 2. Compare the two most recent scans

```bash
python main.py compare example.com
```

Identifies newly observed subdomains, subdomains no longer observed, and confirmed comparable A-record IP changes.

### 3. Compare DNS observations

```bash
python main.py dns-diff example.com
```

Identifies DNS records added or removed between the two most recent scans.

### 4. Extract individual IP changes

```bash
python main.py ip-changes example.com
```

Displays individual A-record IP changes, including multiple removed and added IP addresses.

### 5. Analyse possible infrastructure changes

```bash
python main.py infrastructure example.com
```

Groups related IP changes to identify possible infrastructure change patterns across hostnames. When `cdncheck` is available, the command also checks the previous shared IP addresses and displays provider context to help interpret CDN/cloud-related correlations.

### 6. Identify CDN, cloud, and WAF providers

```bash
python main.py providers example.com
```

Uses the latest stored DNS snapshot to display CNAME-based provider hints and, when installed, external `cdncheck` detections.

### 7. Inspect the Cloudflare DNS inventory (optional)

```bash
python main.py cloudflare-dns example.com
```

Retrieves and displays the records configured in the Cloudflare zone using the read-only API credentials described above. Check the returned hostnames and CNAME targets before interpreting any takeover result.

### 8. Check for potential subdomain takeover indicators

Public DNS observations from the latest stored scan:

```bash
python main.py takeover-check example.com
```

Cloudflare's configured DNS records:

```bash
python main.py takeover-check example.com --cloudflare
```

The default command checks CNAME observations from the latest stored scan. The optional `--cloudflare` switch retrieves the current zone inventory and checks its configured CNAME targets instead. It requires `CLOUDFLARE_API_TOKEN`. By default, the tool discovers the matching zone automatically; `CLOUDFLARE_ZONE_ID` is an optional override that skips zone discovery. Cloudflare-sourced records are analysed live and are not merged into the public-DNS scan history.

Both modes use a small curated set of provider-specific fingerprints. A finding is a potential indicator, not proof of exploitability; a negative result does not prove that a hostname is safe.

**Note:** Comparison commands require at least two stored scans. The `providers` command and the default `takeover-check` mode require at least one stored scan. Cloudflare inventory commands require the optional API credentials.

## Testing

The project includes eleven synthetic regression test scripts covering DNS comparison, scan comparison, IP change extraction, infrastructure change analysis, provider detection, takeover indicators, retention of unresolved CNAME observations, and Cloudflare DNS API handling.

The tests use synthetic domain names and documentation-only IP address ranges. They exercise comparison logic without requiring real external targets.

### Windows (PowerShell)

Run the following from the project directory:

```powershell
$python = ".\.venv\Scripts\python.exe"

$tests = @(
    "test_dns_query_status.py",
    "test_dns_observation_comparison.py",
    "test_scan_comparison.py",
    "test_infrastructure_analysis.py",
    "test_ip_changes.py",
    "test_shared_source_ip.py",
    "test_multi_ip_changes.py",
    "test_provider_detection.py",
    "test_takeover_detection.py",
    "test_latest_dns_snapshot.py",
    "test_cloudflare_dns.py"
)

foreach ($test in $tests) {
    Write-Host "`n========== $test =========="
    & $python $test

    if ($LASTEXITCODE -ne 0) {
        Write-Host "`n[!] Test failed: $test"
        break
    }
}
```

### Windows (Command Prompt)

Run the following from the project directory:

```cmd
for %T in (test_dns_query_status.py test_dns_observation_comparison.py test_scan_comparison.py test_infrastructure_analysis.py test_ip_changes.py test_shared_source_ip.py test_multi_ip_changes.py test_provider_detection.py test_takeover_detection.py test_latest_dns_snapshot.py test_cloudflare_dns.py) do .\.venv\Scripts\python.exe %T
```

If you place this command in a `.bat` file, use `%%T` instead of `%T`.

### Linux / macOS (Bash)

Ensure the virtual environment is activated, then run:

```bash
for test_file in \
test_dns_query_status.py \
test_dns_observation_comparison.py \
test_scan_comparison.py \
test_infrastructure_analysis.py \
test_ip_changes.py \
test_shared_source_ip.py \
test_multi_ip_changes.py \
test_provider_detection.py \
test_takeover_detection.py \
test_latest_dns_snapshot.py \
test_cloudflare_dns.py
do
    python "$test_file" || break
done
```

## Platform Verification

The project has been tested in the following environments:

- Kali Linux — Python 3.14.8
- Windows — Python 3.15.2 (PowerShell and Command Prompt)

Windows verification included:

- Repository cloning and virtual environment creation.
- Dependency installation in a virtual environment.
- CLI startup and help output.
- A reconnaissance scan with DNS collection and SQLite persistence.
- Execution of comparison commands.
- Successful execution of the seven original regression test scripts.

A separate fresh-clone test was also performed using Windows Command Prompt. The repository was cloned into a new directory, a new virtual environment was created, dependencies were installed, and the CLI help command was verified. All seven original regression test scripts subsequently passed in that fresh environment. The ten regression tests in the preceding feature set passed in GitHub Actions on Ubuntu with Python 3.12 and on Kali Linux. The new Cloudflare API test is included in CI and still requires local execution on Kali and Windows before making platform-specific claims for the complete eleven-test suite.

## Limitations

- Enumeration results depend partly on the supplied wordlist and available Certificate Transparency data.
- Certificate Transparency records do not represent every existing subdomain.
- Wildcard DNS detection is heuristic and cannot conclusively establish wildcard configuration.
- Subdomain resolution currently relies on IPv4 resolution through Python's socket library.
- DNS observations represent what the tool could retrieve during a scan; they are not a complete view of an organisation's infrastructure.
- DNS comparison is performed only when the relevant query statuses are comparable.
- HTTP/HTTPS status checks do not identify every service or vulnerability exposed by a host.
- Shared IP addresses and correlated DNS changes do not prove common ownership or coordinated infrastructure changes.
- CDN/cloud/WAF identification is enrichment, not origin discovery. A provider match does not identify the origin server or prove that different hostnames share an owner.
- CNAME provider suffix matches are hints and may be incomplete or outdated.
- Takeover checks cover only a small curated fingerprint subset. A positive result is a potential indicator, not proof of exploitability; a negative result does not prove that a hostname is safe.
- Cloudflare inventory requires a user-created API token with Zone DNS Read permission and a zone ID. The token is read from environment variables and is not stored by the application. API records are filtered to the requested domain and kept separate from public DNS observations.
- Cloudflare-backed takeover checks inspect configured CNAME values, but they do not prove that a provider resource is claimable. Proxy status and provider-specific ownership conditions still require manual validation.
- Takeover checks perform DNS lookups for candidate CNAME targets and limited HTTP/HTTPS checks for applicable fingerprints. Use them only within an authorised assessment scope.

## Responsible Use

This tool is intended for educational purposes and authorised security assessments.

Only scan domains and systems you own or have explicit permission to assess. Respect the agreed scope, applicable laws, and the terms of services used during reconnaissance.

## Fingerprint attribution

A small subset of provider CNAME patterns and dangling-resource fingerprints is adapted from [EdOverflow/can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz), which is licensed under [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/). The entries used here have been selected and adapted; the upstream project does not endorse this tool.

## Author

**cyber-Fad**

Developed by Fad as a practical Python cybersecurity project focused on subdomain reconnaissance, DNS analysis, historical infrastructure monitoring, and infrastructure change detection.
