// spidercob-osv scans Go module dependencies for CVEs via OSV.dev.
//
// Install:
//
//	go install github.com/spidercob/spidercob-go/cmd/spidercob-osv@latest
//
// Usage:
//
//	spidercob-osv [--dir=.] [--fail-on=HIGH] [--json]
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/spidercob/spidercob-go/osv"
)

func main() {
	dir := flag.String("dir", ".", "Project directory containing go.mod")
	gomod := flag.String("gomod", "", "Explicit path to go.mod")
	failOn := flag.String("fail-on", "HIGH", "Exit 1 for unknown severity or any vuln >= severity (CRITICAL|HIGH|MEDIUM|LOW)")
	jsonOut := flag.Bool("json", false, "Output JSON")
	flag.Usage = usage
	flag.Parse()

	result, err := osv.Scan(osv.ScanOptions{
		Dir:       *dir,
		GoModPath: *gomod,
	})
	if err != nil {
		if *jsonOut {
			json.NewEncoder(os.Stderr).Encode(map[string]string{"error": err.Error()})
		} else {
			fmt.Fprintf(os.Stderr, "\n[spidercob-osv] ERROR: %v\n\n", err)
		}
	} else if *jsonOut {
		json.NewEncoder(os.Stdout).Encode(result)
	} else {
		printHuman(result)
	}
	os.Exit(exitCode(result, err, *failOn))
}

func printHuman(r *osv.ScanResult) {
	line := strings.Repeat("─", 60)
	fmt.Println()
	fmt.Println(line)
	fmt.Println("  spidercob-osv  |  OSV.dev Dependency Scanner")
	fmt.Println(line)
	fmt.Printf("  File    : %s\n", r.GoModPath)
	fmt.Printf("  Scanned : %d packages\n", r.PackagesScanned)
	fmt.Printf("  Found   : %d vulnerabilities\n", len(r.Vulnerabilities))
	fmt.Printf("  Summary : %s\n", r.Summary)
	fmt.Println(line)
	fmt.Println()

	if len(r.Vulnerabilities) == 0 {
		fmt.Println("  No vulnerabilities found.")
		fmt.Println()
		return
	}

	for _, v := range r.Vulnerabilities {
		fix := "no fix available"
		if len(v.FixedVersions) > 0 {
			fix = "-> " + strings.Join(v.FixedVersions, ", ")
		}
		pkg := v.Package
		if len(pkg) > 40 {
			pkg = "..." + pkg[len(pkg)-37:]
		}
		fmt.Printf("  %-8s  %s@%s  %s\n", v.Severity, pkg, v.Version, fix)
		sum := v.Summary
		if len(sum) > 72 {
			sum = sum[:69] + "..."
		}
		fmt.Printf("            %s  %s\n", v.ID, sum)
		fmt.Printf("            %s\n", v.Link)
		fmt.Println()
	}
}

func exitCode(r *osv.ScanResult, err error, failOn string) int {
	if err != nil {
		return 2
	}
	threshold := sevScore(strings.ToUpper(failOn))
	for _, v := range r.Vulnerabilities {
		score := sevScore(v.Severity)
		if score == 0 || score >= threshold {
			return 1
		}
	}
	return 0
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

func usage() {
	fmt.Fprintf(os.Stderr, `
spidercob-osv — Go module CVE scanner powered by OSV.dev

Install:
  go install github.com/spidercob/spidercob-go/cmd/spidercob-osv@latest

Usage:
  spidercob-osv [flags]

Flags:
  -dir=<path>       Project directory (default: current directory)
  -gomod=<path>     Explicit go.mod path
  -fail-on=<SEV>    Exit 1 for unknown severity or any vuln >= severity: CRITICAL|HIGH|MEDIUM|LOW (default: HIGH)
  -json             JSON output

Exit codes:
  0  No vulnerabilities with unknown severity or at or above -fail-on threshold
  1  Vulnerabilities found at threshold or with unknown severity
  2  Scan error (including unavailable advisory details)

Examples:
  spidercob-osv
  spidercob-osv -fail-on=CRITICAL
  spidercob-osv -dir=./myservice -json
  spidercob-osv -json | jq '.Vulnerabilities[] | select(.Severity=="CRITICAL")'

Git pre-push hook:
  echo 'spidercob-osv -fail-on=CRITICAL' >> .git/hooks/pre-push
  chmod +x .git/hooks/pre-push

`)
}
