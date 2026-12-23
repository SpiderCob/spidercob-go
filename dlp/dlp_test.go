package dlp

import (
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

func TestScanFile_RedactsRawSecrets(t *testing.T) {
	const rawSecret = "AKIAIOSFODNN7EXAMPLE999"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"id":           42,
			"verdict":      "BLOCK",
			"risk_level":   "CRITICAL",
			"threat_score": 95,
			"findings": []map[string]interface{}{
				{
					"type":        "AWS_ACCESS_KEY",
					"severity":    "CRITICAL",
					"description": "AWS Access Key ID detected",
					"value":       rawSecret,
				},
				{
					"type":        "EMPTY_VALUE",
					"severity":    "LOW",
					"description": "Finding without value",
					"value":       "",
				},
			},
		})
	}))
	defer srv.Close()

	dir := t.TempDir()
	filePath := filepath.Join(dir, "config.env")
	if err := os.WriteFile(filePath, []byte("AWS_ACCESS_KEY_ID="+rawSecret), 0o600); err != nil {
		t.Fatal(err)
	}

	client, err := NewClient(ClientOptions{APIURL: srv.URL, Token: "test-token"})
	if err != nil {
		t.Fatal(err)
	}

	res, err := client.ScanFile(filePath, ScanFileOptions{})
	if err != nil {
		t.Fatalf("ScanFile failed: %v", err)
	}

	if len(res.Findings) != 2 {
		t.Fatalf("got %d findings, want 2", len(res.Findings))
	}
	if res.Findings[0].Value != RedactedValue {
		t.Fatalf("got finding value %q, want %q", res.Findings[0].Value, RedactedValue)
	}
	if res.Findings[1].Value != "" {
		t.Fatalf("expected empty value to stay empty, got %q", res.Findings[1].Value)
	}

	encoded, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), rawSecret) {
		t.Fatalf("JSON output leaked raw secret: %s", string(encoded))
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
	secretFile := filepath.Join(outside, "id_rsa")
	if err := os.WriteFile(secretFile, []byte("PRIVATE KEY MATERIAL"), 0o600); err != nil {
		t.Fatal(err)
	}

	work := t.TempDir()
	symlink := filepath.Join(work, "innocent.txt")
	if err := os.Symlink(secretFile, symlink); err != nil {
		t.Fatal(err)
	}

	client, err := NewClient(ClientOptions{APIURL: srv.URL, Token: "test-token"})
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.ScanFile(symlink, ScanFileOptions{})
	if err == nil {
		t.Fatal("expected ScanFile to reject symlink")
	}
	if !errors.Is(err, safefile.ErrSymlink) {
		t.Fatalf("got error %v, want ErrSymlink", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("API was called %d times for a blocked symlink, want 0", hits.Load())
	}
}

func TestScanFile_BlocksRelativeSymlinkDir(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "creds.json"), []byte(`{"secret":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	work := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(work, "sub")); err != nil {
		t.Fatal(err)
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(work); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	client, err := NewClient(ClientOptions{APIURL: srv.URL, Token: "test-token"})
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.ScanFile(filepath.Join("sub", "creds.json"), ScanFileOptions{})
	if err == nil {
		t.Fatal("expected ScanFile to reject path traversing symlinked directory")
	}
	if !errors.Is(err, safefile.ErrSymlink) {
		t.Fatalf("got error %v, want ErrSymlink", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("API was called %d times, want 0", hits.Load())
	}
}

func TestScanText_RedactsAndEscapesTrack(t *testing.T) {
	const rawSecret = "sk_live_supersecret987654321"
	var gotTrack string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTrack = r.URL.Query().Get("track")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"verdict": "BLOCK",
			"findings": []map[string]interface{}{
				{"type": "STRIPE_KEY", "severity": "HIGH", "description": "Stripe key", "value": rawSecret},
			},
		})
	}))
	defer srv.Close()

	client, err := NewClient(ClientOptions{APIURL: srv.URL, Token: "test-token"})
	if err != nil {
		t.Fatal(err)
	}

	res, err := client.ScanText("key="+rawSecret, "../evil/test.txt", ScanFileOptions{Track: "guardian&x=1"})
	if err != nil {
		t.Fatalf("ScanText failed: %v", err)
	}
	if gotTrack != "guardian&x=1" {
		t.Fatalf("track query param was not properly escaped: got %q", gotTrack)
	}
	if res.File != "test.txt" {
		t.Fatalf("got filename %q, want %q", res.File, "test.txt")
	}
	if res.Findings[0].Value != RedactedValue {
		t.Fatalf("got %q, want %q", res.Findings[0].Value, RedactedValue)
	}
}
