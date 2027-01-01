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
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/spidercob/spidercob-go/internal/safefile"
)

const (
	defaultAPIURL = "https://spidercob.com"
	redactedValue = "[REDACTED]"
)

var (
	dockerHTTPClient = &http.Client{Timeout: 60 * time.Second}

	secretAssignmentRe = regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIAL|AUTH_KEY|AUTH_TOKEN)[A-Z0-9_]*)(\s*=\s*|\s+)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|"[^"]*$|'[^']*$|\S+)`)
	urlCredsRe         = regexp.MustCompile(`(://)([^/\s:@]+:[^/\s@]+)(@)`)
	knownTokenRe       = regexp.MustCompile(`(?:\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9_]{16,}\b|\bgithub_pat_[A-Za-z0-9_]{16,}\b|\bsk(?:_live|_test)?-[A-Za-z0-9_-]{12,}\b|\bsk_live_[A-Za-z0-9]{12,}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b)`)
	bearerRe           = regexp.MustCompile(`(?i)\b(Bearer\s+)([^\s'"]+)`)
	apiStatusErrRe     = regexp.MustCompile(`^(API returned \d+):.*$`)
)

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
	File        string    `json:"file,omitempty"`
	RiskLevel   string    `json:"risk_level"`
	Verdict     string    `json:"verdict"`
	ThreatScore int       `json:"threat_score"`
	Summary     string    `json:"summary"`
	Stages      int       `json:"stages"`
	BaseImages  []string  `json:"base_images"`
	Findings    []finding `json:"findings"`
}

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
	fs := flag.NewFlagSet("spidercob-docker", flag.ContinueOnError)
	fs.SetOutput(stderr)

	dir := fs.String("dir", "", "Scan all Dockerfiles under this directory")
	failOn := fs.String("fail-on", "HIGH", "Exit 1 if any finding >= severity (CRITICAL|HIGH|MEDIUM|LOW)")
	apiURL := fs.String("api", env("SPIDERCOB_API_URL", defaultAPIURL), "API base URL")
	token := fs.String("token", env("SPIDERCOB_TOKEN", ""), "Bearer token (or set SPIDERCOB_TOKEN)")
	jsonOut := fs.Bool("json", false, "JSON output")
	quiet := fs.Bool("quiet", false, "Only print if findings found")
	fs.Usage = func() { usage(stderr) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if *token == "" {
		writeFatal(stderr, *jsonOut, "no token: set SPIDERCOB_TOKEN env var or use -token=<jwt>")
		return 2
	}

	var files []string
	if *dir != "" {
		found, err := findDockerfiles(*dir)
		if err != nil {
			writeFatal(stderr, *jsonOut, "scanning directory: %v", err)
			return 2
		}
		files = found
	} else {
		files = fs.Args()
	}

	if len(files) == 0 {
		fs.Usage()
		return 2
	}

	threshold := sevScore(strings.ToUpper(*failOn))
	shouldFail := false
	hasError := false

	for _, f := range files {
		var (
			result *scanResult
			err    error
		)
		if *dir != "" {
			rel, relErr := filepath.Rel(*dir, f)
			if relErr != nil {
				err = relErr
			} else {
				result, err = scanFileInDir(*dir, rel, *apiURL, *token)
			}
		} else {
			result, err = scanFile(f, *apiURL, *token)
		}
		if err != nil {
			msg := sanitizeError(err)
			fmt.Fprintf(stderr, "[spidercob-docker] %s: %s\n", f, msg)
			if *jsonOut {
				if encErr := writeErrorJSON(stdout, f, msg); encErr != nil {
					fmt.Fprintf(stderr, "[spidercob-docker] encode json: %v\n", encErr)
				}
			}
			hasError = true
			continue
		}

		redacted := redactScanResult(result)
		redacted.File = f
		if *jsonOut {
			if err := writeJSON(stdout, redacted); err != nil {
				fmt.Fprintf(stderr, "[spidercob-docker] encode json: %v\n", err)
				hasError = true
			}
		} else if !*quiet || len(redacted.Findings) > 0 {
			printHuman(stdout, f, redacted)
		}

		for _, finding := range redacted.Findings {
			if sevScore(finding.Severity) >= threshold {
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

func scanFile(path, apiURL, token string) (*scanResult, error) {
	f, err := safefile.OpenRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return scanReader(f, filepath.Base(path), apiURL, token)
}

func scanFileInDir(rootDir, relPath, apiURL, token string) (*scanResult, error) {
	f, err := safefile.OpenRegularInDir(rootDir, relPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return scanReader(f, filepath.Base(relPath), apiURL, token)
}

func scanReader(r io.Reader, fileName, apiURL, token string) (*scanResult, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	fw, err := w.CreateFormFile("file", fileName)
	if err != nil {
		return nil, err
	}
	if _, err = io.Copy(fw, r); err != nil {
		return nil, err
	}
	if err = w.Close(); err != nil {
		return nil, err
	}

	baseURL := strings.TrimRight(apiURL, "/")
	req, err := http.NewRequest(http.MethodPost, baseURL+"/api/scans/dockerfile", &buf)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", w.FormDataContentType())

	resp, err := dockerHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API returned %d: %s", resp.StatusCode, body)
	}

	var result scanResult
	if err = json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}
	return redactScanResult(&result), nil
}

func redactScanResult(r *scanResult) *scanResult {
	if r == nil {
		return nil
	}
	cp := *r
	if len(r.Findings) > 0 {
		cp.Findings = make([]finding, len(r.Findings))
		for i, f := range r.Findings {
			f.LineContent = redactLineContent(f)
			cp.Findings[i] = f
		}
	}
	return &cp
}

func isSecretFinding(f finding) bool {
	haystack := strings.ToLower(f.Category + " " + f.RuleID + " " + f.Title + " " + f.Description)
	for _, kw := range []string{
		"secret", "credential", "password", "token",
		"api key", "api_key", "apikey", "private key", "private_key",
	} {
		if strings.Contains(haystack, kw) {
			return true
		}
	}
	return false
}

func redactLineContent(f finding) string {
	if f.LineContent == "" || f.LineContent == "(entire file)" {
		return f.LineContent
	}
	if isSecretFinding(f) {
		return redactedValue
	}
	s := f.LineContent
	s = secretAssignmentRe.ReplaceAllString(s, "${1}${2}"+redactedValue)
	s = urlCredsRe.ReplaceAllString(s, "${1}"+redactedValue+"${3}")
	s = bearerRe.ReplaceAllString(s, "${1}"+redactedValue)
	s = knownTokenRe.ReplaceAllString(s, redactedValue)
	return s
}

func writeJSON(w io.Writer, r *scanResult) error {
	return json.NewEncoder(w).Encode(redactScanResult(r))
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
	if m := apiStatusErrRe.FindStringSubmatch(strings.SplitN(s, "\n", 2)[0]); len(m) == 2 {
		return m[1]
	}
	return urlCredsRe.ReplaceAllString(s, "${1}"+redactedValue+"${3}")
}

func printHuman(w io.Writer, path string, r *scanResult) {
	r = redactScanResult(r)
	line := strings.Repeat("─", 60)
	icon := map[string]string{"BLOCK": "🚨", "REVIEW": "⚠️ ", "ALLOW": "✅"}[r.Verdict]
	if icon == "" {
		icon = "✅"
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, line)
	fmt.Fprintf(w, "  spidercob-docker  |  %s  %s\n", icon, path)
	fmt.Fprintln(w, line)
	fmt.Fprintf(w, "  Risk     : %s\n", r.RiskLevel)
	fmt.Fprintf(w, "  Score    : %d/100\n", r.ThreatScore)
	fmt.Fprintf(w, "  Findings : %d\n", len(r.Findings))
	if len(r.BaseImages) > 0 {
		fmt.Fprintf(w, "  Images   : %s\n", strings.Join(r.BaseImages, ", "))
	}
	fmt.Fprintln(w, line)

	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "  No issues found.")
		fmt.Fprintln(w)
		return
	}

	fmt.Fprintln(w)
	for _, f := range r.Findings {
		title := f.Title
		if len(title) > 55 {
			title = title[:52] + "..."
		}
		lineRef := ""
		if f.Line > 0 {
			lineRef = fmt.Sprintf(" (line %d)", f.Line)
		}
		fmt.Fprintf(w, "  %-8s  [%s] %s%s\n", f.Severity, f.RuleID, title, lineRef)
		if f.LineContent != "" && f.LineContent != "(entire file)" {
			lc := strings.TrimSpace(f.LineContent)
			if len(lc) > 60 {
				lc = lc[:57] + "..."
			}
			fmt.Fprintf(w, "            > %s\n", lc)
		}
		if f.Remediation != "" {
			rem := strings.Split(f.Remediation, "\n")[0]
			if len(rem) > 70 {
				rem = rem[:67] + "..."
			}
			fmt.Fprintf(w, "            → %s\n", rem)
		}
		fmt.Fprintln(w)
	}
}

func findDockerfiles(dir string) ([]string, error) {
	if _, err := safefile.CheckNotSymlink(dir); err != nil {
		return nil, err
	}

	var out []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if d.Name() == "node_modules" || d.Name() == ".git" || d.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		name := d.Name()
		if name == "Dockerfile" || strings.HasSuffix(name, ".dockerfile") || strings.HasPrefix(name, "Dockerfile.") {
			out = append(out, path)
		}
		return nil
	})
	return out, err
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

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func writeFatal(w io.Writer, jsonOut bool, format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	if jsonOut {
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	} else {
		fmt.Fprintf(w, "\n[spidercob-docker] ERROR: %s\n\n", msg)
	}
}

func usage(w io.Writer) {
	fmt.Fprintf(w, `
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
  0  Clean (all files scanned, no findings at or above -fail-on)
  1  Findings found at threshold (all files scanned)
  2  Error or incomplete scan

GitHub Actions:
  - name: Dockerfile Security Scan
    uses: SpiderCob/dockerfile-scan-action@v1
    with:
      token: ${{ secrets.SPIDERCOB_TOKEN }}
      fail-on: HIGH

`)
}
