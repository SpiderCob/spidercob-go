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
)

const (
	defaultAPIURL = "https://spidercob.com"
	userAgent     = "spidercob-go/1.0.0"
)

// Client is the Spidercob DLP API client.
type Client struct {
	apiURL  string
	token   string
	http    *http.Client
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

// ScanFileOptions configures a file scan.
type ScanFileOptions struct {
	// Track: "guardian" (DLP, default) or "sentinel" (malware).
	Track string
}

// ScanFile scans a file for PII, secrets, or malware.
func (c *Client) ScanFile(filePath string, opts ScanFileOptions) (*ScanResult, error) {
	if opts.Track == "" {
		opts.Track = "guardian"
	}

	absPath, err := filepath.Abs(filePath)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(absPath)
	if err != nil {
		return nil, fmt.Errorf("open file: %w", err)
	}
	defer f.Close()

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", filepath.Base(absPath))
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(fw, f); err != nil {
		return nil, err
	}
	mw.Close()

	endpoint := fmt.Sprintf("%s/api/scans/upload_file?track=%s", c.apiURL, opts.Track)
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

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("API error (HTTP %d): %s", resp.StatusCode, string(body))
	}

	var raw map[string]interface{}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}

	result := normalise(raw)
	result.File = absPath
	return result, nil
}

// ScanText scans a string for PII or secrets.
func (c *Client) ScanText(text, fileName string, opts ScanFileOptions) (*ScanResult, error) {
	tmp, err := os.CreateTemp("", "spidercob_*."+safeExt(fileName))
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())

	if _, err := tmp.WriteString(text); err != nil {
		tmp.Close()
		return nil, err
	}
	tmp.Close()

	return c.ScanFile(tmp.Name(), opts)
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
					f.Value = v
				}
				r.Findings = append(r.Findings, f)
			}
		}
	}
	r.HasFindings = len(r.Findings) > 0
	return r
}

func safeExt(filename string) string {
	ext := filepath.Ext(filename)
	if ext == "" {
		return "txt"
	}
	return strings.TrimPrefix(ext, ".")
}
