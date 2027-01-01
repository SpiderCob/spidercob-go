# spidercob-go

[![Go Reference](https://pkg.go.dev/badge/github.com/spidercob/spidercob-go.svg)](https://pkg.go.dev/github.com/spidercob/spidercob-go)
[![Go Report Card](https://goreportcard.com/badge/github.com/spidercob/spidercob-go)](https://goreportcard.com/report/github.com/spidercob/spidercob-go)


Go SDK for Spidercob — DLP file scanning and OSV.dev CVE scanning. Zero external dependencies, stdlib only. Ships as two installable CLI binaries.

## Install

```bash
# OSV dependency scanner
go install github.com/spidercob/spidercob-go/cmd/spidercob-osv@latest

# DLP file scanner
go install github.com/spidercob/spidercob-go/cmd/spidercob-dlp@latest
```

Or import as a library:

```bash
go get github.com/spidercob/spidercob-go
```

## spidercob-osv — Go CVE Scanner

Scans versioned dependencies declared in `go.mod` against OSV.dev, using
versioned replacements when present. It does not load the full module graph or
use historical versions from `go.sum`. No account needed.

```bash
# Scan current module
spidercob-osv

# Scan specific directory
spidercob-osv -dir=./myservice

# Fail on CRITICAL or unknown severity
spidercob-osv -fail-on=CRITICAL

# JSON output
spidercob-osv -json
spidercob-osv -json | jq '.Vulnerabilities[] | select(.Severity=="CRITICAL")'
```

Vulnerabilities with unknown severity fail every threshold. The scan exits with
code 2 if the inputs are invalid, a selected version cannot be determined (for
example, a local replacement), or a matched advisory cannot be fetched.

### Programmatic

```go
import "github.com/spidercob/spidercob-go/osv"

result, err := osv.Scan(osv.ScanOptions{Dir: "."})
if err != nil {
    log.Fatal(err)
}

fmt.Println(result.PackagesScanned) // 42
fmt.Println(result.Summary)         // "2 CRITICAL, 5 HIGH"

for _, v := range result.Vulnerabilities {
    fmt.Println(v.Severity, v.Package, v.Version)
    fmt.Println(v.ID, v.Summary)
    fmt.Println(v.FixedVersions)
    fmt.Println(v.Link)
}
```

## spidercob-dlp — DLP File Scanner

Scans files for PII, secrets, and sensitive data via the Spidercob API.

```bash
# Auth via env vars
export SPIDERCOB_TOKEN=eyJ...
# or
export SPIDERCOB_USERNAME=analyst@company.com
export SPIDERCOB_PASSWORD=secret

# Scan a file
spidercob-dlp report.pdf

# Scan multiple files
spidercob-dlp src/*.go

# Only fail on CRITICAL
spidercob-dlp -fail-on=CRITICAL data.csv

# JSON output
spidercob-dlp -json report.pdf | jq '.Findings'

# Malware scan
spidercob-dlp -track=sentinel upload.zip
```

### Programmatic

```go
import "github.com/spidercob/spidercob-go/dlp"

client, err := dlp.NewClient(dlp.ClientOptions{
    Token: os.Getenv("SPIDERCOB_TOKEN"),
})
if err != nil {
    log.Fatal(err)
}

result, err := client.ScanFile("report.pdf", dlp.ScanFileOptions{})
if err != nil {
    log.Fatal(err)
}

fmt.Println(result.Verdict)     // "BLOCK"
fmt.Println(result.RiskLevel)   // "CRITICAL"
fmt.Println(result.ThreatScore) // 95

for _, f := range result.Findings {
    fmt.Println(f.Severity, f.Type, f.Description)
}

// Scan text directly
r, _ := client.ScanText("SSN: 123-45-6789", "data.txt", dlp.ScanFileOptions{})
```

## CI/CD Integration

### GitHub Actions

```yaml
- name: OSV CVE Scan
  run: |
    go install github.com/spidercob/spidercob-go/cmd/spidercob-osv@latest
    spidercob-osv -fail-on=HIGH

- name: DLP Scan
  shell: bash
  env:
    SPIDERCOB_TOKEN: ${{ secrets.SPIDERCOB_TOKEN }}
  run: |
    set -euo pipefail
    go install github.com/spidercob/spidercob-go/cmd/spidercob-dlp@latest
    mapfile -d '' -t files < <(find . \( -name .git -o -name vendor -o -name node_modules \) -type d -prune -o -type f \( -name '*.go' -o -name '*.json' -o -name '*.yaml' -o -name '*.yml' -o -name '*.env*' -o -name '*.csv' -o -name '*.txt' \) -print0)
    wait "$!"
    if [ "${#files[@]}" -eq 0 ]; then
      echo "No files matched DLP scan scope."
      exit 0
    fi
    spidercob-dlp -fail-on=HIGH "${files[@]}"
```

### Makefile

```makefile
.PHONY: security
security:
	spidercob-osv -fail-on=HIGH
	spidercob-dlp -fail-on=HIGH $(shell find . -name "*.go" | head -20)
```

## Git Hooks

### pre-push (CVE scan)

```bash
cat >> .git/hooks/pre-push << 'EOF'
#!/bin/sh
spidercob-osv -fail-on=CRITICAL
EOF
chmod +x .git/hooks/pre-push
```

### pre-commit (DLP scan on staged files)

```bash
cat >> .git/hooks/pre-commit << 'EOF'
#!/bin/sh
set -eu
all_staged=$(git diff --cached --name-only --diff-filter=ACM)
staged=$(printf '%s\n' "$all_staged" | grep -E '\.(go|json|csv|txt|yaml|yml)$' || true)
if [ -z "$staged" ]; then
  exit 0
fi
set -f
IFS='
'
exec spidercob-dlp -fail-on=HIGH -quiet $staged
EOF
chmod +x .git/hooks/pre-commit
```

## Self-Hosted

```go
client, _ := dlp.NewClient(dlp.ClientOptions{
    APIURL: "https://dlp.your-company.internal",
    Token:  "eyJ...",
})
```

```bash
export SPIDERCOB_API_URL=https://dlp.your-company.internal
spidercob-dlp report.pdf
```

---

## Keywords

dlp secret-detection pii-detection credential-scanning cve-scanner osv vulnerability-scanner go-security supply-chain-security data-loss-prevention
