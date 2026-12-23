// Package dlp provides a client for the Spidercob DLP API.
// It detects PII, secrets, and sensitive data in files and text.
// Zero external dependencies — stdlib only.
package dlp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spidercob/spidercob-go/internal/safefile"
)

const (
	defaultAPIURL = "https://spidercob.com"
	userAgent     = "spidercob-go/1.0.0"
	// RedactedValue is the placeholder used in place of raw detected secret values.
	RedactedValue = "[REDACTED]"
)

// Client is the Spidercob DLP API client.
type Client struct {
	apiURL string
	token  string
	http   *http.Client
}

// ClientOptions configures a new Client.
type ClientOptions struct {
	// APIURL overrides the default Spidercob endpoint (for self-hosted).
	APIURL string
	// Token is a pre-issued JWT bearer token.
	// If empty, Username + Password are used to obtain one.
	Token string
	// Username for password-based auth.
	Username string
	// Password for password-based auth.
	Password string
	// HTTPTimeout (default: 60s).
	HTTPTimeout time.Duration
}

// NewClient creates and authenticates a DLP client.
// It reads credentials from opts, falling back to environment variables:
//
//	SPIDERCOB_TOKEN, SPIDERCOB_API_URL, SPIDERCOB_USERNAME, SPIDERCOB_PASSWORD
func NewClient(opts ClientOptions) (*Client, error) {
	apiURL := opts.APIURL
	if apiURL == "" {
		apiURL = os.Getenv("SPIDERCOB_API_URL")
	}
	if apiURL == "" {
		apiURL = defaultAPIURL
	}
	apiURL = strings.TrimRight(apiURL, "/")

	timeout := opts.HTTPTimeout
	if timeout == 0 {
		timeout = 60 * time.Second
	}
	httpClient := &http.Client{Timeout: timeout}

	token := opts.Token
	if token == "" {
		token = os.Getenv("SPIDERCOB_TOKEN")
	}
	if token == "" {
		username := opts.Username
		if username == "" {
			username = os.Getenv("SPIDERCOB_USERNAME")
		}
		password := opts.Password
		if password == "" {
			password = os.Getenv("SPIDERCOB_PASSWORD")
		}
		if username == "" || password == "" {
			return nil, fmt.Errorf(
				"provide ClientOptions.Token (or SPIDERCOB_TOKEN) " +
					"or Username+Password (or SPIDERCOB_USERNAME+SPIDERCOB_PASSWORD)",
			)
		}
		var err error
		token, err = login(httpClient, apiURL, username, password)
		if err != nil {
			return nil, fmt.Errorf("auth: %w", err)
		}
	}

	return &Client{apiURL: apiURL, token: token, http: httpClient}, nil
}

// ---- Result types ---------------------------------------------------------

// Finding is a single detected sensitive item.
type Finding struct {
	Type        string `json:"type"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Value       string `json:"value"`
}

// ScanResult is the result of scanning a file or text.
type ScanResult struct {
	ID           int       `json:"id"`
	File         string    `json:"file"`
	Verdict      string    `json:"verdict"`
	RiskLevel    string    `json:"risk_level"`
	ThreatScore  int       `json:"threat_score"`
	HasFindings  bool      `json:"has_findings"`
	Findings     []Finding `json:"findings"`
	ScanDuration int       `json:"scan_duration_ms"`
	CreatedAt    string    `json:"created_at"`
}

// RedactValue replaces any non-empty sensitive value with RedactedValue.
func RedactValue(v string) string {
	if v == "" {
		return ""
	}
	return RedactedValue
}

// Redact returns a copy of r with every finding's Value redacted.
func (r *ScanResult) Redact() *ScanResult {
	if r == nil {
		return nil
	}
	cp := *r
	if len(r.Findings) > 0 {
		cp.Findings = make([]Finding, len(r.Findings))
		for i, f := range r.Findings {
			f.Value = RedactValue(f.Value)
			cp.Findings[i] = f
		}
	}
	return &cp
}

// ScanFileOptions configures a file scan.
type ScanFileOptions struct {
	// Track: "guardian" (DLP, default) or "sentinel" (malware).
	Track string
}

// ScanFile scans a regular file for PII, secrets, or malware.
// Symlinks are refused to prevent symlink traversal and unintended file disclosure.
func (c *Client) ScanFile(filePath string, opts ScanFileOptions) (*ScanResult, error) {
	f, err := safefile.OpenRegular(filePath)
	if err != nil {
		return nil, fmt.Errorf("open file: %w", err)
	}
	defer f.Close()

	absPath, err := filepath.Abs(filePath)
	if err != nil {
		return nil, err
	}

	result, err := c.scanReader(f, filepath.Base(absPath), opts)
	if err != nil {
		return nil, err
	}
	result.File = absPath
	return result, nil
}

// ScanText scans a string for PII or secrets without writing it to disk.
func (c *Client) ScanText(text, fileName string, opts ScanFileOptions) (*ScanResult, error) {
	name := filepath.Base(fileName)
	if name == "" || name == "." || name == string(filepath.Separator) {
		name = "input.txt"
	}
	result, err := c.scanReader(strings.NewReader(text), name, opts)
	if err != nil {
		return nil, err
	}
	result.File = name
	return result, nil
}

func (c *Client) scanReader(r io.Reader, fileName string, opts ScanFileOptions) (*ScanResult, error) {
	if opts.Track == "" {
		opts.Track = "guardian"
	}

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", fileName)
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(fw, r); err != nil {
		return nil, err
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}

	endpoint := fmt.Sprintf("%s/api/scans/upload_file?track=%s", c.apiURL, url.QueryEscape(opts.Track))
	req, err := http.NewRequest(http.MethodPost, endpoint, &buf)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("API error (HTTP %d): %s", resp.StatusCode, string(body))
	}

	var raw map[string]interface{}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}

	return normalise(raw), nil
}

// ---- helpers --------------------------------------------------------------

func login(client *http.Client, apiURL, username, password string) (string, error) {
	form := url.Values{"username": {username}, "password": {password}}
	req, err := http.NewRequest(
		http.MethodPost,
		apiURL+"/api/auth/login",
		strings.NewReader(form.Encode()),
	)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("login failed (HTTP %d): %s", resp.StatusCode, string(body))
	}

	var payload struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.AccessToken == "" {
		return "", fmt.Errorf("no access_token in response")
	}
	return payload.AccessToken, nil
}

func normalise(raw map[string]interface{}) *ScanResult {
	r := &ScanResult{}
	if v, ok := raw["id"].(float64); ok {
		r.ID = int(v)
	}
	if v, ok := raw["verdict"].(string); ok {
		r.Verdict = v
	}
	if v, ok := raw["risk_level"].(string); ok {
		r.RiskLevel = v
	}
	if v, ok := raw["threat_score"].(float64); ok {
		r.ThreatScore = int(v)
	}
	if v, ok := raw["scan_duration_ms"].(float64); ok {
		r.ScanDuration = int(v)
	}
	if v, ok := raw["created_at"].(string); ok {
		r.CreatedAt = v
	}

	if items, ok := raw["findings"].([]interface{}); ok {
		for _, item := range items {
			if m, ok := item.(map[string]interface{}); ok {
				f := Finding{}
				if v, ok := m["type"].(string); ok {
					f.Type = v
				}
				if v, ok := m["severity"].(string); ok {
					f.Severity = v
				}
				if v, ok := m["description"].(string); ok {
					f.Description = v
				}
				if v, ok := m["value"].(string); ok {
					f.Value = RedactValue(v)
				}
				r.Findings = append(r.Findings, f)
			}
		}
	}
	r.HasFindings = len(r.Findings) > 0
	return r
}
