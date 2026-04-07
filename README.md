# 🔍 DockerScanner

A fast, comprehensive Docker image security scanner written in Go — a single binary with no external dependencies.

```
╔══════════════════════════════════════════════════════════════════╗
║  ██████╗  ██████╗  ██████╗██╗  ██╗███████╗██████╗               ║
║  ██╔══██╗██╔═══██╗██╔════╝██║ ██╔╝██╔════╝██╔══██╗              ║
║  ██║  ██║██║   ██║██║     █████╔╝ █████╗  ██████╔╝              ║
║  ██║  ██║██║   ██║██║     ██╔═██╗ ██╔══╝  ██╔══██╗              ║
║  ██████╔╝╚██████╔╝╚██████╗██║  ██╗███████╗██║  ██║              ║
║  ╚═════╝  ╚═════╝  ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝              ║
╚══════════════════════════════════════════════════════════════════╝
```

## Features

| Category | Checks |
|---|---|
|**CVE Scanning** | OSV.dev API, NVD patterns, package extraction (dpkg/apk/rpm), CVSS v3.1 scoring |
|**Secrets Detection** | AWS keys, OpenAI, Stripe, GitHub tokens, GCP/Azure, private keys, JWT, DB strings, 20+ patterns |
|**Supply Chain** | Cryptominer binaries, typosquatting, known malicious packages, reverse shells, backdoors |
|**CIS Benchmarks** | CIS Docker Benchmark v1.6 (4.1–4.12): root user, image signing, HEALTHCHECK, secrets in ENV |
| **Runtime Config** | Privileged mode, dangerous capabilities, sensitive mounts, seccomp/AppArmor, SSH, debug tools |

## Installation

### Build from Source

```bash
git clone https://github.com/yourorg/dockerscanner
cd dockerscanner
go build -o dockerscanner .
```

### Cross-compile

```bash
# Linux AMD64
GOOS=linux GOARCH=amd64 go build -o dockerscanner-linux-amd64 .

# macOS ARM64
GOOS=darwin GOARCH=arm64 go build -o dockerscanner-darwin-arm64 .

# Windows
GOOS=windows GOARCH=amd64 go build -o dockerscanner.exe .
```

## Usage

### Basic Scan

```bash
# Scan a public image
./dockerscanner nginx:latest

# Scan with a specific minimum severity
./dockerscanner --severity HIGH nginx:latest

# Scan and generate all report formats
./dockerscanner --format all nginx:latest
```

### Private Registry

```bash
# With credentials
./dockerscanner \
  --registry registry.example.com \
  --registry-user myuser \
  --registry-pass mypassword \
  registry.example.com/myapp:v1.2.3

# Using environment variables (recommended for CI)
export REGISTRY_USER=myuser
export REGISTRY_PASS=mypassword
./dockerscanner --registry registry.example.com myapp:v1.2.3
```

### CI/CD Pipeline Integration

```bash
# GitHub Actions — fail on HIGH or CRITICAL, output SARIF for Security tab
./dockerscanner \
  --format sarif \
  --output results.sarif \
  --fail-on HIGH \
  --quiet \
  myapp:${GIT_SHA}
```

Upload to GitHub Security tab in your workflow:
```yaml
- name: Scan Docker image
  run: ./dockerscanner --format sarif --output results.sarif --fail-on HIGH myapp:${{ github.sha }}

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: results.sarif
```

### JSON Output

```bash
# Pretty-printed JSON to stdout
./dockerscanner --format json nginx:latest

# JSON to file
./dockerscanner --format json --output scan.json nginx:latest

# JSON + terminal output simultaneously
./dockerscanner --format json,terminal --output scan.json nginx:latest
```

### Skip Specific Checks

```bash
# Only run secrets and CIS checks
./dockerscanner --skip-cve --skip-supply-chain --skip-runtime nginx:latest

# Only CVE scanning
./dockerscanner --skip-secrets --skip-supply-chain --skip-cis --skip-runtime nginx:latest
```

## Flags Reference

```
Flags:
  -f, --format string          Output format: terminal, json, sarif, all (default "terminal")
  -o, --output string          Output file path (for json/sarif formats)
  -s, --severity string        Minimum severity: CRITICAL, HIGH, MEDIUM, LOW, INFO (default "LOW")
      --registry string        Private registry URL
      --registry-user string   Registry username
      --registry-pass string   Registry password
      --skip-cve               Skip CVE vulnerability scanning
      --skip-secrets           Skip secrets detection
      --skip-supply-chain      Skip supply chain attack detection
      --skip-cis               Skip CIS benchmark checks
      --skip-runtime           Skip runtime configuration checks
      --fail-on string         Exit code 1 if findings at/above severity: CRITICAL, HIGH, MEDIUM, LOW
  -q, --quiet                  Suppress terminal output
      --pretty                 Pretty-print JSON output (default true)
  -h, --help                   Help for dockerscanner
```

## Output Formats

### Terminal (default)
Color-coded, human-readable output with severity badges, CVSS scores, descriptions, and remediation guidance.

```
🔴  CRITICAL  CVE-2024-3094  XZ Utils Backdoor (Supply Chain Attack)  [CVSS 10.0]
              Malicious code inserted into XZ Utils 5.6.0/5.6.1 via supply chain attack...
              Location: Package: xz-utils@5.6.1 (dpkg)
              Fix:      Use base image with xz-utils <= 5.4.x or >= 5.6.2
```

### JSON
Full structured output suitable for automation and dashboards.

### SARIF 2.1.0
Compatible with:
- **GitHub Security tab** (upload via `github/codeql-action/upload-sarif`)
- **Azure DevOps** security scanning
- **VS Code** SARIF Viewer extension
- Any SARIF-compatible tool

## Severity Scoring

CVSS v3.1 scores are used where available:

| Score | Severity |
|---|---|
| 9.0 – 10.0 | 🔴 CRITICAL |
| 7.0 – 8.9  | 🟠 HIGH |
| 4.0 – 6.9  | 🟡 MEDIUM |
| 0.1 – 3.9  | 🔵 LOW |
| 0.0        | ⚪ INFO |

## Architecture

```
dockerscanner/
├── main.go                    # Entry point
├── cmd/
│   └── root.go                # CLI (cobra), orchestration
├── internal/
│   ├── scanner/cve.go         # CVE scanning (OSV.dev + NVD patterns)
│   ├── secrets/scanner.go     # Secrets detection (20+ regex patterns)
│   ├── supply/scanner.go      # Supply chain (miners, backdoors, typosquatting)
│   ├── cis/audit.go           # CIS Docker Benchmark v1.6
│   ├── runtime/audit.go       # Runtime config auditing
│   ├── report/                # Report types + terminal/JSON/SARIF writers
│   ├── registry/              # Image pulling + layer extraction
│   └── cvss/                  # CVSS v3.1 scoring
└── pkg/color/                 # ANSI color utilities
```

## Adding Custom Rules

### Custom Secret Pattern
```go
// In internal/secrets/scanner.go, add to patterns slice:
{
    ID:          "SECRET-CUSTOM-001",
    Name:        "My Company API Key",
    Regex:       regexp.MustCompile(`myco_[a-zA-Z0-9]{32}`),
    Severity:    "HIGH",
    CVSSScore:   7.5,
    Description: "Internal API key for myco services",
    Remediation: "Rotate key and inject via secrets manager",
}
```

### Custom CIS Check
```go
// In internal/cis/audit.go:
func checkCustomRule(m *registry.ImageManifest) []report.Finding {
    // your logic here
}
```


## License

MIT
