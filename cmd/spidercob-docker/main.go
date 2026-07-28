// spidercob-docker scans Dockerfiles for CVEs, EOL base images, secrets,
// and misconfigurations via the Spidercob API.
//
// Install:
//
//	go install github.com/spidercob/spidercob-go/cmd/spidercob-docker@latest
//
// Usage:
//
//	spidercob-docker [flags] <Dockerfile> [Dockerfile2 ...]
//	spidercob-docker -dir=./myservice          # scan all Dockerfiles in dir
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const defaultAPIURL = "https://spidercob.com"

type finding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Line        int    `json:"line"`
	LineContent string `json:"line_content"`
	Remediation string `json:"remediation"`
	Category    string `json:"category"`
}

type scanResult struct {
	RiskLevel   string    `json:"risk_level"`
	Verdict     string    `json:"verdict"`
	ThreatScore int       `json:"threat_score"`
	Summary     string    `json:"summary"`
	Stages      int       `json:"stages"`
	BaseImages  []string  `json:"base_images"`
	Findings    []finding `json:"findings"`
}

func main() {
	dir      := flag.String("dir", "", "Scan all Dockerfiles under this directory")
	failOn   := flag.String("fail-on", "HIGH", "Exit 1 if any finding >= severity (CRITICAL|HIGH|MEDIUM|LOW)")
	apiURL   := flag.String("api", env("SPIDERCOB_API_URL", defaultAPIURL), "API base URL")
	token    := flag.String("token", env("SPIDERCOB_TOKEN", ""), "Bearer token (or set SPIDERCOB_TOKEN)")
	jsonOut  := flag.Bool("json", false, "JSON output")
	quiet    := flag.Bool("quiet", false, "Only print if findings found")
	flag.Usage = usage
	flag.Parse()

	if *token == "" {
		fatalf(*jsonOut, "no token: set SPIDERCOB_TOKEN env var or use -token=<jwt>")
	}

	var files []string
	if *dir != "" {
		found, err := findDockerfiles(*dir)
		if err != nil {
			fatalf(*jsonOut, "scanning directory: %v", err)
		}
		files = found
	} else {
		files = flag.Args()
	}

	if len(files) == 0 {
		flag.Usage()
		os.Exit(2)
	}

	threshold := sevScore(strings.ToUpper(*failOn))
	shouldFail := false

	for _, f := range files {
		result, err := scanFile(f, *apiURL, *token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[spidercob-docker] %s: %v\n", f, err)
			continue
		}

		if *jsonOut {
			json.NewEncoder(os.Stdout).Encode(result)
		} else if !*quiet || len(result.Findings) > 0 {
			printHuman(f, result)
		}

		for _, finding := range result.Findings {
			if sevScore(finding.Severity) >= threshold {
				shouldFail = true
				break
			}
		}
	}

	if shouldFail {
		os.Exit(1)
	}
}

func scanFile(path, apiURL, token string) (*scanResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	fw, err := w.CreateFormFile("file", filepath.Base(path))
	if err != nil {
		return nil, err
	}
	if _, err = io.Copy(fw, f); err != nil {
		return nil, err
	}
	w.Close()

	req, err := http.NewRequest("POST", apiURL+"/api/scans/dockerfile", &buf)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", w.FormDataContentType())

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API returned %d: %s", resp.StatusCode, body)
	}

	var result scanResult
	if err = json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}
	return &result, nil
}

func printHuman(path string, r *scanResult) {
	line := strings.Repeat("─", 60)
	icon := map[string]string{"BLOCK": "🚨", "REVIEW": "⚠️ ", "ALLOW": "✅"}[r.Verdict]
	if icon == "" {
		icon = "✅"
	}

	fmt.Println()
	fmt.Println(line)
	fmt.Printf("  spidercob-docker  |  %s  %s\n", icon, path)
	fmt.Println(line)
	fmt.Printf("  Risk     : %s\n", r.RiskLevel)
	fmt.Printf("  Score    : %d/100\n", r.ThreatScore)
	fmt.Printf("  Findings : %d\n", len(r.Findings))
	if len(r.BaseImages) > 0 {
		fmt.Printf("  Images   : %s\n", strings.Join(r.BaseImages, ", "))
	}
	fmt.Println(line)

	if len(r.Findings) == 0 {
		fmt.Println("  No issues found.")
		fmt.Println()
		return
	}

	fmt.Println()
	for _, f := range r.Findings {
		title := f.Title
		if len(title) > 55 {
			title = title[:52] + "..."
		}
		lineRef := ""
		if f.Line > 0 {
			lineRef = fmt.Sprintf(" (line %d)", f.Line)
		}
		fmt.Printf("  %-8s  [%s] %s%s\n", f.Severity, f.RuleID, title, lineRef)
		if f.LineContent != "" && f.LineContent != "(entire file)" {
			lc := strings.TrimSpace(f.LineContent)
			if len(lc) > 60 {
				lc = lc[:57] + "..."
			}
			fmt.Printf("            > %s\n", lc)
		}
		if f.Remediation != "" {
			rem := strings.Split(f.Remediation, "\n")[0]
			if len(rem) > 70 {
				rem = rem[:67] + "..."
			}
			fmt.Printf("            → %s\n", rem)
		}
		fmt.Println()
	}
}

func findDockerfiles(dir string) ([]string, error) {
	var out []string
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() && (info.Name() == "node_modules" || info.Name() == ".git" || info.Name() == "vendor") {
			return filepath.SkipDir
		}
		name := info.Name()
		if name == "Dockerfile" || strings.HasSuffix(name, ".dockerfile") || strings.HasPrefix(name, "Dockerfile.") {
			out = append(out, path)
		}
		return nil
	})
	return out, err
}

func sevScore(s string) int {
	switch s {
	case "CRITICAL": return 4
	case "HIGH":     return 3
	case "MEDIUM":   return 2
	case "LOW":      return 1
	default:         return 0
	}
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func fatalf(jsonOut bool, format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	if jsonOut {
		json.NewEncoder(os.Stderr).Encode(map[string]string{"error": msg})
	} else {
		fmt.Fprintf(os.Stderr, "\n[spidercob-docker] ERROR: %s\n\n", msg)
	}
	os.Exit(2)
}

func usage() {
	fmt.Fprintf(os.Stderr, `
spidercob-docker — Dockerfile security scanner (EOL images, CVEs, secrets, misconfigs)

Install:
  go install github.com/spidercob/spidercob-go/cmd/spidercob-docker@latest

Auth:
  export SPIDERCOB_TOKEN=eyJ...

Usage:
  spidercob-docker [flags] <Dockerfile> [Dockerfile2 ...]
  spidercob-docker -dir=./myservice

Flags:
  -dir=<path>       Scan all Dockerfiles under directory
  -fail-on=<SEV>    Exit 1 if any finding >= severity (default: HIGH)
  -token=<jwt>      Override SPIDERCOB_TOKEN
  -api=<url>        Override API base URL
  -json             JSON output
  -quiet            Only print if findings found

Exit codes:
  0  Clean (no findings at or above -fail-on)
  1  Findings found at threshold
  2  Error

GitHub Actions:
  - name: Dockerfile Security Scan
    uses: SpiderCob/dockerfile-scan-action@v1
    with:
      token: ${{ secrets.SPIDERCOB_TOKEN }}
      fail-on: HIGH

`)
}
