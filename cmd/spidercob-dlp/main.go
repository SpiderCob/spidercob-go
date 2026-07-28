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
	"os"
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

	for _, file := range files {
		result, err := client.ScanFile(file, scanOpts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[spidercob-dlp] %s: %v\n", file, err)
			continue
		}

		if *jsonOut {
			json.NewEncoder(os.Stdout).Encode(result)
		} else if !*quiet || result.HasFindings {
			printHuman(result)
		}

		for _, f := range result.Findings {
			if sevScore(f.Severity) >= threshold {
				shouldFail = true
				break
			}
		}
	}

	if shouldFail {
		os.Exit(1)
	}
}

func printHuman(r *dlp.ScanResult) {
	line := strings.Repeat("─", 60)
	name := r.File
	if idx := strings.LastIndex(name, "/"); idx >= 0 {
		name = name[idx+1:]
	}
	fmt.Println()
	fmt.Println(line)
	fmt.Printf("  spidercob-dlp  |  %s\n", name)
	fmt.Println(line)
	fmt.Printf("  Verdict     : %s\n", r.Verdict)
	fmt.Printf("  Risk Level  : %s\n", r.RiskLevel)
	fmt.Printf("  Threat Score: %d/100\n", r.ThreatScore)
	fmt.Printf("  Findings    : %d\n", len(r.Findings))
	fmt.Println(line)

	if len(r.Findings) == 0 {
		fmt.Println("  No sensitive data found.")
		fmt.Println()
		return
	}

	fmt.Println()
	for _, f := range r.Findings {
		desc := f.Description
		if len(desc) > 60 {
			desc = desc[:57] + "..."
		}
		fmt.Printf("  %-8s  %-20s  %s\n", f.Severity, f.Type, desc)
		if f.Value != "" {
			fmt.Printf("            Value: %s\n", f.Value)
		}
	}
	fmt.Println()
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
