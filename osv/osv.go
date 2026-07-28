// Package osv provides a client for the OSV.dev vulnerability database.
// It scans Go module dependencies (go.mod / go.sum) for known CVEs with
// zero external dependencies — stdlib only.
package osv

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	osvBatchURL = "https://api.osv.dev/v1/querybatch"
	chunkSize   = 1000
	userAgent   = "spidercob-go/1.0.0"
)

// ---- OSV API types --------------------------------------------------------

type osvQuery struct {
	Version string     `json:"version"`
	Package osvPackage `json:"package"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvBatchRequest struct {
	Queries []osvQuery `json:"queries"`
}

type osvBatchResponse struct {
	Results []osvResult `json:"results"`
}

type osvResult struct {
	Vulns []osvVuln `json:"vulns"`
}

type osvVuln struct {
	ID       string                 `json:"id"`
	Summary  string                 `json:"summary"`
	Aliases  []string               `json:"aliases"`
	Severity []osvSev               `json:"severity"`
	Affected []osvAff               `json:"affected"`
	DbSpec   map[string]interface{} `json:"database_specific"`
}

type osvSev struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvAff struct {
	Ranges []osvRange `json:"ranges"`
}

type osvRange struct {
	Events []osvEvent `json:"events"`
}

type osvEvent struct {
	Fixed string `json:"fixed"`
}

// ---- Public result types --------------------------------------------------

// Severity levels.
const (
	SevCritical = "CRITICAL"
	SevHigh     = "HIGH"
	SevMedium   = "MEDIUM"
	SevLow      = "LOW"
	SevUnknown  = "UNKNOWN"
)

// Vulnerability describes a single CVE/GHSA finding.
type Vulnerability struct {
	Package       string
	Version       string
	ID            string   // OSV ID (e.g. GHSA-xxxx or GO-2024-xxxx)
	Aliases       []string // CVE IDs
	Summary       string
	Severity      string
	FixedVersions []string
	Link          string
}

// ScanResult is the output of a full module scan.
type ScanResult struct {
	GoModPath       string
	PackagesScanned int
	Vulnerabilities []Vulnerability
	HasFindings     bool
	Summary         string
}

// ScanOptions configures a scan.
type ScanOptions struct {
	// GoModPath overrides auto-detection.
	GoModPath string
	// GoSumPath overrides auto-detection (optional, improves version accuracy).
	GoSumPath string
	// Dir is the working directory for auto-detection (default: ".").
	Dir string
	// Ecosystem defaults to "Go".
	Ecosystem string
	// HTTPTimeout for OSV API calls (default: 15s).
	HTTPTimeout time.Duration
}

// Scan scans a Go module for vulnerabilities using OSV.dev.
func Scan(opts ScanOptions) (*ScanResult, error) {
	if opts.Dir == "" {
		opts.Dir = "."
	}
	if opts.Ecosystem == "" {
		opts.Ecosystem = "Go"
	}
	if opts.HTTPTimeout == 0 {
		opts.HTTPTimeout = 15 * time.Second
	}

	goModPath := opts.GoModPath
	goSumPath := opts.GoSumPath
	if goModPath == "" {
		var err error
		goModPath, goSumPath, err = AutoDetect(opts.Dir)
		if err != nil {
			return nil, err
		}
	}

	packages, err := ParseGoMod(goModPath)
	if err != nil {
		return nil, fmt.Errorf("parse go.mod: %w", err)
	}
	if goSumPath != "" {
		packages = ResolveGoSum(packages, goSumPath)
	}

	if len(packages) == 0 {
		return &ScanResult{GoModPath: goModPath, Summary: "No vulnerabilities found"}, nil
	}

	client := &http.Client{Timeout: opts.HTTPTimeout}
	var allResults []osvResult

	for i := 0; i < len(packages); i += chunkSize {
		end := i + chunkSize
		if end > len(packages) {
			end = len(packages)
		}
		chunk := packages[i:end]

		queries := make([]osvQuery, len(chunk))
		for j, pkg := range chunk {
			queries[j] = osvQuery{
				Version: pkg.Version,
				Package: osvPackage{Name: pkg.Name, Ecosystem: opts.Ecosystem},
			}
		}

		results, err := batchQuery(client, queries)
		if err != nil {
			return nil, fmt.Errorf("OSV API: %w", err)
		}
		allResults = append(allResults, results...)
	}

	var vulns []Vulnerability
	for idx, result := range allResults {
		pkg := packages[idx]
		for _, v := range result.Vulns {
			sev := extractSeverity(v)
			fixed := extractFixed(v)
			vulns = append(vulns, Vulnerability{
				Package:       pkg.Name,
				Version:       pkg.Version,
				ID:            v.ID,
				Aliases:       v.Aliases,
				Summary:       v.Summary,
				Severity:      sev,
				FixedVersions: fixed,
				Link:          "https://osv.dev/vulnerability/" + v.ID,
			})
		}
	}

	sort.Slice(vulns, func(i, j int) bool {
		return sevScore(vulns[i].Severity) > sevScore(vulns[j].Severity)
	})

	res := &ScanResult{
		GoModPath:       goModPath,
		PackagesScanned: len(packages),
		Vulnerabilities: vulns,
		HasFindings:     len(vulns) > 0,
		Summary:         buildSummary(vulns),
	}
	return res, nil
}

// ---- helpers --------------------------------------------------------------

func batchQuery(client *http.Client, queries []osvQuery) ([]osvResult, error) {
	body, err := json.Marshal(osvBatchRequest{Queries: queries})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest(http.MethodPost, osvBatchURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(b))
	}

	var out osvBatchResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out.Results, nil
}

func extractSeverity(v osvVuln) string {
	for _, s := range v.Severity {
		if s.Type == "CVSS_V3" && s.Score != "" {
			var score float64
			fmt.Sscanf(s.Score, "%f", &score)
			switch {
			case score >= 9.0:
				return SevCritical
			case score >= 7.0:
				return SevHigh
			case score >= 4.0:
				return SevMedium
			default:
				return SevLow
			}
		}
	}
	if v.DbSpec != nil {
		if sev, ok := v.DbSpec["severity"].(string); ok {
			return strings.ToUpper(sev)
		}
	}
	return SevUnknown
}

func extractFixed(v osvVuln) []string {
	seen := make(map[string]bool)
	var fixed []string
	for _, aff := range v.Affected {
		for _, r := range aff.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" && !seen[e.Fixed] {
					seen[e.Fixed] = true
					fixed = append(fixed, e.Fixed)
				}
			}
		}
	}
	return fixed
}

func sevScore(s string) int {
	switch s {
	case SevCritical:
		return 4
	case SevHigh:
		return 3
	case SevMedium:
		return 2
	case SevLow:
		return 1
	default:
		return 0
	}
}

func buildSummary(vulns []Vulnerability) string {
	if len(vulns) == 0 {
		return "No vulnerabilities found"
	}
	counts := map[string]int{}
	for _, v := range vulns {
		counts[v.Severity]++
	}
	var parts []string
	for _, sev := range []string{SevCritical, SevHigh, SevMedium, SevLow, SevUnknown} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, sev))
		}
	}
	return strings.Join(parts, ", ")
}
