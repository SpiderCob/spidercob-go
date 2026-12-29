// Package osv provides a client for the OSV.dev vulnerability database.
// It scans versioned dependencies declared in go.mod for known CVEs with
// zero external dependencies — stdlib only.
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	osvBaseURL    = "https://api.osv.dev/v1"
	chunkSize     = 1000
	detailWorkers = 8
	userAgent     = "spidercob-go/1.0.0"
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
	Vulns []struct {
		ID string `json:"id"`
	} `json:"vulns"`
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
	Package  osvPackage `json:"package"`
	Ranges   []osvRange `json:"ranges"`
	Severity []osvSev   `json:"severity"`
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
	// GoSumPath is retained for compatibility and is ignored.
	// Deprecated: checksums do not determine the selected version.
	GoSumPath string
	// Dir is the working directory for auto-detection (default: ".").
	Dir string
	// Ecosystem defaults to "Go".
	Ecosystem string
	// HTTPTimeout for OSV API calls (default: 15s).
	HTTPTimeout time.Duration
}

// Scan scans a Go module for vulnerabilities using OSV.dev.
// It returns an error if any matched advisory cannot be retrieved. Advisories
// that lack a recognized severity are returned as SevUnknown, not SevLow.
func Scan(opts ScanOptions) (*ScanResult, error) {
	return scan(opts, osvBaseURL)
}

func scan(opts ScanOptions, baseURL string) (*ScanResult, error) {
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
	if goModPath == "" {
		var err error
		goModPath, _, err = AutoDetect(opts.Dir)
		if err != nil {
			return nil, err
		}
	} else if err := validateDir(opts.Dir); err != nil {
		return nil, err
	}

	packages, err := ParseGoMod(goModPath)
	if err != nil {
		return nil, fmt.Errorf("parse go.mod: %w", err)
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

		results, err := batchQuery(client, baseURL, queries)
		if err != nil {
			return nil, fmt.Errorf("OSV API: %w", err)
		}
		allResults = append(allResults, results...)
	}

	details, err := fetchDetails(client, baseURL, allResults)
	if err != nil {
		return nil, fmt.Errorf("OSV API: %w", err)
	}

	var vulns []Vulnerability
	for idx, result := range allResults {
		pkg := packages[idx]
		pkgKey := osvPackage{Name: pkg.Name, Ecosystem: opts.Ecosystem}
		for _, match := range result.Vulns {
			v := details[match.ID]
			sev := extractSeverity(v, pkgKey)
			fixed := extractFixed(v, pkgKey)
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

func batchQuery(client *http.Client, baseURL string, queries []osvQuery) ([]osvResult, error) {
	body, err := json.Marshal(osvBatchRequest{Queries: queries})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest(http.MethodPost, baseURL+"/querybatch", bytes.NewReader(body))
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
	if len(out.Results) != len(queries) {
		return nil, fmt.Errorf("querybatch returned %d results for %d queries", len(out.Results), len(queries))
	}
	return out.Results, nil
}

func fetchDetails(client *http.Client, baseURL string, results []osvResult) (map[string]osvVuln, error) {
	seen := make(map[string]bool)
	var ids []string
	for _, result := range results {
		for _, match := range result.Vulns {
			if match.ID == "" {
				return nil, fmt.Errorf("querybatch returned an advisory without an ID")
			}
			if !seen[match.ID] {
				seen[match.ID] = true
				ids = append(ids, match.ID)
			}
		}
	}

	details := make(map[string]osvVuln, len(ids))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	jobs := make(chan string, len(ids))
	for _, id := range ids {
		jobs <- id
	}
	close(jobs)

	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	for i := 0; i < detailWorkers && i < len(ids); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				if ctx.Err() != nil {
					return
				}
				v, err := fetchDetail(ctx, client, baseURL, id)
				mu.Lock()
				if err == nil {
					details[id] = v
				} else if firstErr == nil {
					firstErr = fmt.Errorf("fetch advisory %s: %w", id, err)
					cancel()
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return details, nil
}

func fetchDetail(ctx context.Context, client *http.Client, baseURL, id string) (osvVuln, error) {
	var v osvVuln
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/vulns/"+url.PathEscape(id), nil)
	if err != nil {
		return v, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return v, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return v, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	decoder := json.NewDecoder(resp.Body)
	if err := decoder.Decode(&v); err != nil {
		return v, err
	}
	if decoder.Decode(new(json.RawMessage)) != io.EOF {
		return v, fmt.Errorf("unexpected data after advisory JSON")
	}
	if v.ID != id {
		return v, fmt.Errorf("unexpected advisory ID %q", v.ID)
	}
	return v, nil
}

func extractSeverity(v osvVuln, pkg osvPackage) string {
	severity := SevUnknown
	if label, ok := v.DbSpec["severity"].(string); ok {
		label = strings.ToUpper(strings.TrimSpace(label))
		if label == "MODERATE" {
			label = SevMedium
		}
		if sevScore(label) > 0 {
			severity = label
		}
	}
	consider := func(entries []osvSev) {
		for _, entry := range entries {
			if candidate := scoreSeverity(entry); sevScore(candidate) > sevScore(severity) {
				severity = candidate
			}
		}
	}
	consider(v.Severity)
	for _, aff := range v.Affected {
		if aff.Package == pkg {
			consider(aff.Severity)
		}
	}
	return severity
}

func extractFixed(v osvVuln, pkg osvPackage) []string {
	seen := make(map[string]bool)
	var fixed []string
	for _, aff := range v.Affected {
		if aff.Package != pkg {
			continue
		}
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
