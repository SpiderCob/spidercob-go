package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spidercob/spidercob-go/dlp"
)

func TestDLPOutputRedactsRawSecrets(t *testing.T) {
	const rawSecret = "ghp_1234567890abcdefghijklmnopQRSTUV"
	res := &dlp.ScanResult{
		ID:          1,
		File:        "/tmp/secrets.env",
		Verdict:     "BLOCK",
		RiskLevel:   "CRITICAL",
		ThreatScore: 98,
		HasFindings: true,
		Findings: []dlp.Finding{
			{
				Type:        "GITHUB_TOKEN",
				Severity:    "CRITICAL",
				Description: "GitHub Personal Access Token",
				Value:       rawSecret,
			},
		},
	}

	var humanBuf bytes.Buffer
	printHuman(&humanBuf, res)
	humanOut := humanBuf.String()
	if strings.Contains(humanOut, rawSecret) {
		t.Fatalf("human stdout leaked raw secret:\n%s", humanOut)
	}
	if !strings.Contains(humanOut, dlp.RedactedValue) {
		t.Fatalf("expected human stdout to contain %q:\n%s", dlp.RedactedValue, humanOut)
	}

	var jsonBuf bytes.Buffer
	if err := writeJSON(&jsonBuf, res); err != nil {
		t.Fatalf("writeJSON failed: %v", err)
	}
	jsonOut := jsonBuf.String()
	if strings.Contains(jsonOut, rawSecret) {
		t.Fatalf("JSON output leaked raw secret:\n%s", jsonOut)
	}

	var decoded dlp.ScanResult
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal JSON output: %v", err)
	}
	if len(decoded.Findings) != 1 || decoded.Findings[0].Value != dlp.RedactedValue {
		t.Fatalf("expected redacted finding value in JSON, got %+v", decoded.Findings)
	}
}

func decodeNDJSON(t *testing.T, data []byte) []map[string]interface{} {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	var out []map[string]interface{}
	for {
		var obj map[string]interface{}
		if err := dec.Decode(&obj); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("decode NDJSON %q: %v", string(data), err)
		}
		out = append(out, obj)
	}
	return out
}

func TestDLPRun_FailClosedOnErrorsAndMixedBatches(t *testing.T) {
	dir := t.TempDir()
	cleanFile := filepath.Join(dir, "clean.txt")
	findingFile := filepath.Join(dir, "finding.txt")
	errFile := filepath.Join(dir, "server-err.txt")
	missingFile := filepath.Join(dir, "absent.txt")
	for _, f := range []string{cleanFile, findingFile, errFile} {
		if err := os.WriteFile(f, []byte("sample content\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mr, err := r.MultipartReader()
		if err != nil {
			http.Error(w, "bad multipart", http.StatusBadRequest)
			return
		}
		part, err := mr.NextPart()
		if err != nil {
			http.Error(w, "missing part", http.StatusBadRequest)
			return
		}
		name := part.FileName()
		w.Header().Set("Content-Type", "application/json")
		switch name {
		case "clean.txt":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":           1,
				"verdict":      "ALLOW",
				"risk_level":   "NONE",
				"threat_score": 0,
				"findings":     []map[string]interface{}{},
			})
		case "finding.txt":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":           2,
				"verdict":      "BLOCK",
				"risk_level":   "HIGH",
				"threat_score": 85,
				"findings": []map[string]interface{}{
					{"type": "API_KEY", "severity": "HIGH", "description": "Hardcoded key", "value": "secret-val"},
				},
			})
		case "server-err.txt":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"detail":"service unavailable: ghp_1234567890abcdefghijklmnopQRSTUV"}`))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := closedSrv.URL
	closedSrv.Close()

	t.Run("missing file exits 2 with incomplete JSON", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-api", srv.URL, "-token", "tok", "-json", missingFile}, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("got exit %d, want 2 (stderr: %s)", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), missingFile) {
			t.Fatalf("expected stderr to identify %q, got %q", missingFile, stderr.String())
		}
		records := decodeNDJSON(t, stdout.Bytes())
		if len(records) != 1 {
			t.Fatalf("got %d JSON records, want 1: %s", len(records), stdout.String())
		}
		if records[0]["file"] != missingFile || records[0]["incomplete"] != true || records[0]["coverage"] != "incomplete" || records[0]["error"] == "" {
			t.Fatalf("unexpected error JSON record: %+v", records[0])
		}
	})

	t.Run("connection refused exits 2 with incomplete JSON", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-api", closedURL, "-token", "tok", "-json", cleanFile}, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("got exit %d, want 2 (stderr: %s)", code, stderr.String())
		}
		records := decodeNDJSON(t, stdout.Bytes())
		if len(records) != 1 || records[0]["file"] != cleanFile || records[0]["incomplete"] != true {
			t.Fatalf("unexpected JSON records: %+v", records)
		}
	})

	t.Run("HTTP 503 exits 2 with incomplete JSON", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-api", srv.URL, "-token", "tok", "-json", errFile}, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("got exit %d, want 2 (stderr: %s)", code, stderr.String())
		}
		records := decodeNDJSON(t, stdout.Bytes())
		if len(records) != 1 || records[0]["file"] != errFile || records[0]["incomplete"] != true {
			t.Fatalf("unexpected JSON records: %+v", records)
		}
		if errStr, _ := records[0]["error"].(string); !strings.Contains(errStr, "503") {
			t.Fatalf("expected HTTP 503 in error field, got %q", errStr)
		}
		if strings.Contains(stdout.String(), "ghp_1234567890") || strings.Contains(stderr.String(), "ghp_1234567890") {
			t.Fatalf("raw API error body leaked secret: stdout=%s stderr=%s", stdout.String(), stderr.String())
		}
	})

	t.Run("mixed batch clean plus failed exits 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-api", srv.URL, "-token", "tok", "-json", cleanFile, missingFile}, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("got exit %d, want 2", code)
		}
		records := decodeNDJSON(t, stdout.Bytes())
		if len(records) != 2 {
			t.Fatalf("got %d JSON records, want 2: %s", len(records), stdout.String())
		}
		if records[0]["verdict"] != "ALLOW" {
			t.Fatalf("expected first record to be ALLOW result, got %+v", records[0])
		}
		if records[1]["file"] != missingFile || records[1]["incomplete"] != true {
			t.Fatalf("expected second record to flag incomplete coverage for %s, got %+v", missingFile, records[1])
		}
	})

	t.Run("mixed batch finding plus failed exits 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-api", srv.URL, "-token", "tok", "-json", findingFile, errFile}, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("got exit %d, want 2", code)
		}
		records := decodeNDJSON(t, stdout.Bytes())
		if len(records) != 2 {
			t.Fatalf("got %d JSON records, want 2: %s", len(records), stdout.String())
		}
		if records[0]["verdict"] != "BLOCK" {
			t.Fatalf("expected first record to be BLOCK result, got %+v", records[0])
		}
		if records[1]["file"] != errFile || records[1]["incomplete"] != true {
			t.Fatalf("expected second record to flag incomplete coverage for %s, got %+v", errFile, records[1])
		}
	})

	t.Run("complete clean batch exits 0", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-api", srv.URL, "-token", "tok", "-json", cleanFile}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("got exit %d, want 0 (stderr: %s)", code, stderr.String())
		}
		records := decodeNDJSON(t, stdout.Bytes())
		if len(records) != 1 || records[0]["verdict"] != "ALLOW" {
			t.Fatalf("unexpected JSON records: %+v", records)
		}
		if _, hasIncomplete := records[0]["incomplete"]; hasIncomplete {
			t.Fatalf("clean scan should not have incomplete flag: %+v", records[0])
		}
	})

	t.Run("complete findings batch exits 1", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-api", srv.URL, "-token", "tok", "-json", cleanFile, findingFile}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("got exit %d, want 1 (stderr: %s)", code, stderr.String())
		}
		records := decodeNDJSON(t, stdout.Bytes())
		if len(records) != 2 {
			t.Fatalf("got %d JSON records, want 2", len(records))
		}
	})
}
