package main

import (
	"bytes"
	"encoding/json"
	"errors"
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
