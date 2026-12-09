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

## Project Structure

```text
subdomain-enumerator/
├── main.py
├── database.py
├── wordlist.txt
├── requirements.txt
├── README.md
├── .gitignore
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

Groups related IP changes to identify possible infrastructure change patterns across hostnames.

**Note:** Comparison commands require at least two stored scans for the target domain.

## Testing

The project includes seven synthetic regression test scripts covering DNS comparison, scan comparison, IP change extraction, and infrastructure change analysis.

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
    "test_multi_ip_changes.py"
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
for %T in (test_dns_query_status.py test_dns_observation_comparison.py test_scan_comparison.py test_infrastructure_analysis.py test_ip_changes.py test_shared_source_ip.py test_multi_ip_changes.py) do .\.venv\Scripts\python.exe %T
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
test_multi_ip_changes.py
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
- Successful execution of all seven regression test scripts.

A separate fresh-clone test was also performed using Windows Command Prompt. The repository was cloned into a new directory, a new virtual environment was created, dependencies were installed, and the CLI help command was verified. All seven regression test scripts subsequently passed in that fresh environment.

## Limitations

- Enumeration results depend partly on the supplied wordlist and available Certificate Transparency data.
- Certificate Transparency records do not represent every existing subdomain.
- Wildcard DNS detection is heuristic and cannot conclusively establish wildcard configuration.
- Subdomain resolution currently relies on IPv4 resolution through Python's socket library.
- DNS observations represent what the tool could retrieve during a scan; they are not a complete view of an organisation's infrastructure.
- DNS comparison is performed only when the relevant query statuses are comparable.
- HTTP/HTTPS status checks do not identify every service or vulnerability exposed by a host.
- Shared IP addresses and correlated DNS changes do not prove common ownership or coordinated infrastructure changes.

## Responsible Use

This tool is intended for educational purposes and authorised security assessments.

Only scan domains and systems you own or have explicit permission to assess. Respect the agreed scope, applicable laws, and the terms of services used during reconnaissance.

## Author

**cyber-Fad**

Developed by Fad as a practical Python cybersecurity project focused on subdomain reconnaissance, DNS analysis, historical infrastructure monitoring, and infrastructure change detection.
