package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spidercob/spidercob-go/internal/safefile"
)

func TestFindDockerfiles_SkipsSymlinks(t *testing.T) {
	outside := t.TempDir()
	outsideSecret := filepath.Join(outside, "Dockerfile")
	if err := os.WriteFile(outsideSecret, []byte("FROM scratch\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	regular := filepath.Join(root, "Dockerfile")
	if err := os.WriteFile(regular, []byte("FROM alpine:3.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Symlink file named Dockerfile.evil -> outside file
	if err := os.Symlink(outsideSecret, filepath.Join(root, "Dockerfile.evil")); err != nil {
		t.Fatal(err)
	}
	// Symlink directory pointing outside
	if err := os.Symlink(outside, filepath.Join(root, "linked-dir")); err != nil {
		t.Fatal(err)
	}

	found, err := findDockerfiles(root)
	if err != nil {
		t.Fatalf("findDockerfiles failed: %v", err)
	}
	if len(found) != 1 || found[0] != regular {
		t.Fatalf("got %v, want only [%s]", found, regular)
	}
}

func TestFindDockerfiles_RejectsSymlinkRootDir(t *testing.T) {
	realDir := t.TempDir()
	linkDir := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}

	_, err := findDockerfiles(linkDir)
	if err == nil {
		t.Fatal("expected symlinked root dir to be rejected")
	}
	if !errors.Is(err, safefile.ErrSymlink) {
		t.Fatalf("got error %v, want ErrSymlink", err)
	}
}

func TestScanFile_BlocksSymlink(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	outside := t.TempDir()
	secretFile := filepath.Join(outside, "shadow")
	if err := os.WriteFile(secretFile, []byte("root:hash"), 0o600); err != nil {
		t.Fatal(err)
	}

	work := t.TempDir()
	link := filepath.Join(work, "Dockerfile")
	if err := os.Symlink(secretFile, link); err != nil {
		t.Fatal(err)
	}

	if _, err := scanFile(link, srv.URL, "tok"); !errors.Is(err, safefile.ErrSymlink) {
		t.Fatalf("scanFile: got %v, want ErrSymlink", err)
	}
	if _, err := scanFileInDir(work, "Dockerfile", srv.URL, "tok"); !errors.Is(err, safefile.ErrSymlink) {
		t.Fatalf("scanFileInDir: got %v, want ErrSymlink", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("API was called %d times for blocked symlinks, want 0", hits.Load())
	}
}

func TestDockerOutputRedactsSecrets(t *testing.T) {
	const (
		awsSecret     = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
		githubToken   = "ghp_1234567890abcdefghijklmnopQRSTUV"
		urlPass       = "superSecretPass99"
		escapedTail   = "tail_after_escaped_quote_999"
		escapedSingle = "tail_after_escaped_single_888"
	)

	res := &scanResult{
		RiskLevel:   "CRITICAL",
		Verdict:     "BLOCK",
		ThreatScore: 95,
		Findings: []finding{
			{
				RuleID:      "DF-SEC-001",
				Severity:    "CRITICAL",
				Title:       "Hardcoded AWS Secret",
				Category:    "secrets",
				Line:        4,
				LineContent: "ENV AWS_SECRET_ACCESS_KEY=" + awsSecret,
			},
			{
				RuleID:      "DF-MISC-002",
				Severity:    "HIGH",
				Title:       "Curl pipe to shell",
				Category:    "misconfiguration",
				Line:        8,
				LineContent: "RUN curl -H 'Authorization: Bearer " + githubToken + "' https://admin:" + urlPass + "@internal.example.com/install.sh | sh",
			},
			{
				RuleID:      "DF-MISC-004",
				Severity:    "MEDIUM",
				Title:       "Unpinned ENV usage",
				Category:    "misconfiguration",
				Line:        9,
				LineContent: `ENV API_SECRET="head\"` + escapedTail + `" API_TOKEN='head\'` + escapedSingle + `'`,
			},
			{
				RuleID:      "DF-BASE-003",
				Severity:    "MEDIUM",
				Title:       "Floating base image tag",
				Category:    "base_image",
				Line:        1,
				LineContent: "FROM alpine:latest",
			},
		},
	}

	var humanBuf bytes.Buffer
	printHuman(&humanBuf, "Dockerfile", res)
	humanOut := humanBuf.String()
	for _, secret := range []string{awsSecret, githubToken, urlPass, escapedTail, escapedSingle} {
		if strings.Contains(humanOut, secret) {
			t.Fatalf("human stdout leaked secret %q:\n%s", secret, humanOut)
		}
	}
	if !strings.Contains(humanOut, "FROM alpine:latest") {
		t.Fatalf("benign line content was unexpectedly altered:\n%s", humanOut)
	}

	var jsonBuf bytes.Buffer
	if err := writeJSON(&jsonBuf, res); err != nil {
		t.Fatalf("writeJSON failed: %v", err)
	}
	jsonOut := jsonBuf.String()
	for _, secret := range []string{awsSecret, githubToken, urlPass, escapedTail, escapedSingle} {
		if strings.Contains(jsonOut, secret) {
			t.Fatalf("JSON output leaked secret %q:\n%s", secret, jsonOut)
		}
	}

	var decoded scanResult
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Findings[0].LineContent != redactedValue {
		t.Fatalf("got %q, want %q", decoded.Findings[0].LineContent, redactedValue)
	}
	if decoded.Findings[3].LineContent != "FROM alpine:latest" {
		t.Fatalf("benign line content altered in JSON: got %q", decoded.Findings[3].LineContent)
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

func TestDockerRun_FailClosedOnErrorsAndMixedBatches(t *testing.T) {
	dir := t.TempDir()
	cleanFile := filepath.Join(dir, "Dockerfile.clean")
	findingFile := filepath.Join(dir, "Dockerfile.finding")
	errFile := filepath.Join(dir, "Dockerfile.err")
	missingFile := filepath.Join(dir, "Dockerfile.absent")
	for _, f := range []string{cleanFile, findingFile, errFile} {
		if err := os.WriteFile(f, []byte("FROM alpine:3.21\n"), 0o600); err != nil {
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
		case "Dockerfile.clean":
			_ = json.NewEncoder(w).Encode(scanResult{
				RiskLevel:   "NONE",
				Verdict:     "ALLOW",
				ThreatScore: 0,
			})
		case "Dockerfile.finding":
			_ = json.NewEncoder(w).Encode(scanResult{
				RiskLevel:   "HIGH",
				Verdict:     "BLOCK",
				ThreatScore: 80,
				Findings: []finding{
					{RuleID: "DF-001", Severity: "HIGH", Title: "Root user", Line: 1, LineContent: "FROM alpine:3.21"},
				},
			})
		case "Dockerfile.err":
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
		if records[0]["file"] != cleanFile || records[0]["verdict"] != "ALLOW" {
			t.Fatalf("expected first record to be ALLOW result for %s, got %+v", cleanFile, records[0])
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
		if records[0]["file"] != findingFile || records[0]["verdict"] != "BLOCK" {
			t.Fatalf("expected first record to be BLOCK result for %s, got %+v", findingFile, records[0])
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
		if len(records) != 1 || records[0]["file"] != cleanFile || records[0]["verdict"] != "ALLOW" {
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
