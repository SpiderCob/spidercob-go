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
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/spidercob/spidercob-go/dlp"
)

var (
	apiErrorStatusRe = regexp.MustCompile(`^(API error \(HTTP \d+\)):.*$`)
	urlCredsRe       = regexp.MustCompile(`(://)([^/\s:@]+:[^/\s@]+)(@)`)
)

type fileErrorJSON struct {
	File       string `json:"file"`
	Error      string `json:"error"`
	Coverage   string `json:"coverage"`
	Incomplete bool   `json:"incomplete"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("spidercob-dlp", flag.ContinueOnError)
	fs.SetOutput(stderr)

	failOn := fs.String("fail-on", "HIGH", "Exit 1 if any finding >= severity (CRITICAL|HIGH|MEDIUM|LOW)")
	track := fs.String("track", "guardian", "Scan track: guardian (DLP) | sentinel (malware)")
	apiURL := fs.String("api", "", "Spidercob API URL (overrides SPIDERCOB_API_URL)")
	token := fs.String("token", "", "Bearer token (overrides SPIDERCOB_TOKEN)")
	username := fs.String("username", "", "Username (overrides SPIDERCOB_USERNAME)")
	password := fs.String("password", "", "Password (overrides SPIDERCOB_PASSWORD)")
	jsonOut := fs.Bool("json", false, "Output JSON")
	quiet := fs.Bool("quiet", false, "Only print output if findings found")
	fs.Usage = func() { usage(stderr) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	files := fs.Args()
	if len(files) == 0 {
		fs.Usage()
		return 2
	}

	client, err := dlp.NewClient(dlp.ClientOptions{
		APIURL:   *apiURL,
		Token:    *token,
		Username: *username,
		Password: *password,
	})
	if err != nil {
		writeFatal(stderr, *jsonOut, "auth error: %v", err)
		return 2
	}

	scanOpts := dlp.ScanFileOptions{Track: *track}
	threshold := sevScore(strings.ToUpper(*failOn))
	shouldFail := false
	hasError := false

	for _, file := range files {
		result, err := client.ScanFile(file, scanOpts)
		if err != nil {
			msg := sanitizeError(err)
			fmt.Fprintf(stderr, "[spidercob-dlp] %s: %s\n", file, msg)
			if *jsonOut {
				if encErr := writeErrorJSON(stdout, file, msg); encErr != nil {
					fmt.Fprintf(stderr, "[spidercob-dlp] encode json: %v\n", encErr)
				}
			}
			hasError = true
			continue
		}

		redacted := result.Redact()
		if *jsonOut {
			if err := writeJSON(stdout, redacted); err != nil {
				fmt.Fprintf(stderr, "[spidercob-dlp] encode json: %v\n", err)
				hasError = true
			}
		} else if !*quiet || redacted.HasFindings {
			printHuman(stdout, redacted)
		}

		for _, f := range redacted.Findings {
			if sevScore(f.Severity) >= threshold {
				shouldFail = true
				break
			}
		}
	}

	if hasError {
		return 2
	}
	if shouldFail {
		return 1
	}
	return 0
}

func writeJSON(w io.Writer, r *dlp.ScanResult) error {
	return json.NewEncoder(w).Encode(r.Redact())
}

func writeErrorJSON(w io.Writer, file, errMsg string) error {
	return json.NewEncoder(w).Encode(fileErrorJSON{
		File:       file,
		Error:      errMsg,
		Coverage:   "incomplete",
		Incomplete: true,
	})
}

func sanitizeError(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if m := apiErrorStatusRe.FindStringSubmatch(strings.SplitN(s, "\n", 2)[0]); len(m) == 2 {
		return m[1]
	}
	return urlCredsRe.ReplaceAllString(s, "${1}"+dlp.RedactedValue+"${3}")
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

func writeFatal(w io.Writer, jsonOut bool, format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	if jsonOut {
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	} else {
		fmt.Fprintf(w, "\n[spidercob-dlp] ERROR: %s\n\n", msg)
	}
}

func usage(w io.Writer) {
	_, _ = io.WriteString(w, `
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

Exit codes:
  0  Clean (all files scanned, no findings at or above -fail-on)
  1  Findings found at threshold (all files scanned)
  2  Error or incomplete scan

Examples:
  SPIDERCOB_TOKEN=eyJ... spidercob-dlp report.pdf
  spidercob-dlp -fail-on=CRITICAL data.csv config.json
  spidercob-dlp -json report.pdf | jq '.findings'

Git pre-commit hook:
  cat >> .git/hooks/pre-commit << 'EOF'
  #!/bin/sh
  set -eu
  all_staged=$(git diff --cached --name-only --diff-filter=ACM)
  staged=$(printf '%s\n' "$all_staged" | grep -E '\.(go|py|json|csv|txt|yaml|yml)$' || true)
  if [ -z "$staged" ]; then
    exit 0
  fi
  set -f
  IFS='
  '
  exec spidercob-dlp -fail-on=HIGH -quiet $staged
  EOF
  chmod +x .git/hooks/pre-commit

`)
}
