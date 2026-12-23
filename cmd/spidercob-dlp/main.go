// spidercob-dlp scans files for PII and secrets via the Spidercob API.
//
// Install:
//
//	go install github.com/spidercob/spidercob-go/cmd/spidercob-dlp@latest
//
// Auth via env vars:
//
//	export SPIDERCOB_TOKEN=eyJ...
//	  or
//	export SPIDERCOB_USERNAME=analyst@company.com
//	export SPIDERCOB_PASSWORD=secret
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spidercob/spidercob-go/dlp"
)

func main() {
	failOn := flag.String("fail-on", "HIGH", "Exit 1 if any finding >= severity (CRITICAL|HIGH|MEDIUM|LOW)")
	track := flag.String("track", "guardian", "Scan track: guardian (DLP) | sentinel (malware)")
	apiURL := flag.String("api", "", "Spidercob API URL (overrides SPIDERCOB_API_URL)")
	token := flag.String("token", "", "Bearer token (overrides SPIDERCOB_TOKEN)")
	username := flag.String("username", "", "Username (overrides SPIDERCOB_USERNAME)")
	password := flag.String("password", "", "Password (overrides SPIDERCOB_PASSWORD)")
	jsonOut := flag.Bool("json", false, "Output JSON")
	quiet := flag.Bool("quiet", false, "Only print output if findings found")
	flag.Usage = usage
	flag.Parse()

	files := flag.Args()
	if len(files) == 0 {
		flag.Usage()
		os.Exit(2)
	}

	client, err := dlp.NewClient(dlp.ClientOptions{
		APIURL:   *apiURL,
		Token:    *token,
		Username: *username,
		Password: *password,
	})
	if err != nil {
		fatalf(*jsonOut, "auth error: %v", err)
	}

	scanOpts := dlp.ScanFileOptions{Track: *track}
	threshold := sevScore(strings.ToUpper(*failOn))
	shouldFail := false
	hasError := false

	for _, file := range files {
		result, err := client.ScanFile(file, scanOpts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[spidercob-dlp] %s: %v\n", file, err)
			hasError = true
			continue
		}

		redacted := result.Redact()
		if *jsonOut {
			if err := writeJSON(os.Stdout, redacted); err != nil {
				fmt.Fprintf(os.Stderr, "[spidercob-dlp] encode json: %v\n", err)
				hasError = true
			}
		} else if !*quiet || redacted.HasFindings {
			printHuman(os.Stdout, redacted)
		}

		for _, f := range redacted.Findings {
			if sevScore(f.Severity) >= threshold {
				shouldFail = true
				break
			}
		}
	}

	if shouldFail {
		os.Exit(1)
	}
	if hasError {
		os.Exit(2)
	}
}

func writeJSON(w io.Writer, r *dlp.ScanResult) error {
	return json.NewEncoder(w).Encode(r.Redact())
}

func printHuman(w io.Writer, r *dlp.ScanResult) {
	r = r.Redact()
	line := strings.Repeat("─", 60)
	name := filepath.Base(r.File)
	fmt.Fprintln(w)
	fmt.Fprintln(w, line)
	fmt.Fprintf(w, "  spidercob-dlp  |  %s\n", name)
	fmt.Fprintln(w, line)
	fmt.Fprintf(w, "  Verdict     : %s\n", r.Verdict)
	fmt.Fprintf(w, "  Risk Level  : %s\n", r.RiskLevel)
	fmt.Fprintf(w, "  Threat Score: %d/100\n", r.ThreatScore)
	fmt.Fprintf(w, "  Findings    : %d\n", len(r.Findings))
	fmt.Fprintln(w, line)

	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "  No sensitive data found.")
		fmt.Fprintln(w)
		return
	}

	fmt.Fprintln(w)
	for _, f := range r.Findings {
		desc := f.Description
		if len(desc) > 60 {
			desc = desc[:57] + "..."
		}
		fmt.Fprintf(w, "  %-8s  %-20s  %s\n", f.Severity, f.Type, desc)
		if f.Value != "" {
			fmt.Fprintf(w, "            Value: %s\n", f.Value)
		}
	}
	fmt.Fprintln(w)
}

func sevScore(s string) int {
	switch s {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func fatalf(jsonOut bool, format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	if jsonOut {
		json.NewEncoder(os.Stderr).Encode(map[string]string{"error": msg})
	} else {
		fmt.Fprintf(os.Stderr, "\n[spidercob-dlp] ERROR: %s\n\n", msg)
	}
	os.Exit(2)
}

func usage() {
	fmt.Fprintf(os.Stderr, `
spidercob-dlp — DLP scanner for files (PII, secrets, sensitive data)

Install:
  go install github.com/spidercob/spidercob-go/cmd/spidercob-dlp@latest

Auth (set one):
  SPIDERCOB_TOKEN=<jwt>
  SPIDERCOB_USERNAME=x  SPIDERCOB_PASSWORD=y

Usage:
  spidercob-dlp [flags] <file> [<file2> ...]

Flags:
  -fail-on=<SEV>    Exit 1 if any finding >= severity (default: HIGH)
  -track=<track>    guardian (DLP) | sentinel (malware) (default: guardian)
  -api=<url>        API base URL (overrides SPIDERCOB_API_URL)
  -token=<jwt>      Bearer token
  -username=<u>     Username
  -password=<p>     Password
  -json             JSON output
  -quiet            Only print if findings found

Examples:
  SPIDERCOB_TOKEN=eyJ... spidercob-dlp report.pdf
  spidercob-dlp -fail-on=CRITICAL data.csv config.json
  spidercob-dlp -json report.pdf | jq '.Findings'

Git pre-commit hook:
  cat >> .git/hooks/pre-commit << 'EOF'
  #!/bin/sh
  staged=$(git diff --cached --name-only --diff-filter=ACM | grep -E '\.(go|py|json|csv|txt)$')
  [ -n "$staged" ] && echo "$staged" | xargs spidercob-dlp -fail-on=HIGH -quiet
  EOF
  chmod +x .git/hooks/pre-commit

`)
}
