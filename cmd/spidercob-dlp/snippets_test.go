package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func buildDLPBinary(t *testing.T) string {
	t.Helper()
	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "spidercob-dlp")
	cmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build spidercob-dlp: %v\n%s", err, out)
	}
	return binDir
}

func readREADME(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	return string(data)
}

// extractCIStep extracts the shell body of the "- name: DLP Scan" GitHub Actions step from README.md.
func extractCIStep(t *testing.T, readme string) string {
	t.Helper()
	lines := strings.Split(readme, "\n")
	inStep := false
	inRun := false
	var body []string
	for _, line := range lines {
		if !inStep {
			if strings.TrimSpace(line) == "- name: DLP Scan" {
				inStep = true
			}
			continue
		}
		if !inRun {
			if strings.TrimSpace(line) == "run: |" {
				inRun = true
			}
			continue
		}
		if strings.HasPrefix(line, "```") {
			break
		}
		trimmed := strings.TrimPrefix(line, "    ")
		// Skip remote go install; tests place the locally built binary on PATH.
		if strings.HasPrefix(strings.TrimSpace(trimmed), "go install ") {
			continue
		}
		body = append(body, trimmed)
	}
	if len(body) == 0 {
		t.Fatal("failed to extract DLP Scan GitHub Actions step from README.md")
	}
	return strings.Join(body, "\n") + "\n"
}

// extractPreCommitInstall extracts the pre-commit installation snippet from README.md.
func extractPreCommitInstall(t *testing.T, readme string) string {
	t.Helper()
	lines := strings.Split(readme, "\n")
	capturing := false
	var out []string
	for _, line := range lines {
		if !capturing && strings.HasPrefix(line, "cat >> .git/hooks/pre-commit") {
			capturing = true
		}
		if capturing {
			out = append(out, line)
			if strings.HasPrefix(line, "chmod +x .git/hooks/pre-commit") {
				break
			}
		}
	}
	if len(out) == 0 {
		t.Fatal("failed to extract pre-commit hook snippet from README.md")
	}
	return strings.Join(out, "\n") + "\n"
}

func startDLPFixtureServer(t *testing.T, uploads *atomic.Int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uploads.Add(1)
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
		w.Header().Set("Content-Type", "application/json")
		switch part.FileName() {
		case "finding.go":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":           2,
				"verdict":      "BLOCK",
				"risk_level":   "HIGH",
				"threat_score": 85,
				"findings": []map[string]interface{}{
					{"type": "API_KEY", "severity": "HIGH", "description": "Hardcoded key", "value": "secret"},
				},
			})
		case "error.go":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"detail":"service unavailable"}`))
		default:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":           1,
				"verdict":      "ALLOW",
				"risk_level":   "NONE",
				"threat_score": 0,
				"findings":     []map[string]interface{}{},
			})
		}
	}))
}

func TestREADME_GitHubActionsDLPSnippet(t *testing.T) {
	binDir := buildDLPBinary(t)
	script := extractCIStep(t, readREADME(t))

	var uploads atomic.Int32
	srv := startDLPFixtureServer(t, &uploads)
	defer srv.Close()

	runCI := func(t *testing.T, workdir, apiURL string) (int, string) {
		t.Helper()
		cmd := exec.Command("bash", "-c", script)
		cmd.Dir = workdir
		cmd.Env = append(os.Environ(),
			"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"SPIDERCOB_TOKEN=fixture",
			"SPIDERCOB_API_URL="+apiURL,
		)
		out, err := cmd.CombinedOutput()
		if err == nil {
			return 0, string(out)
		}
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), string(out)
		}
		t.Fatalf("exec CI snippet: %v\n%s", err, out)
		return -1, ""
	}

	t.Run("clean checkout uploads intended files and exits 0", func(t *testing.T) {
		uploads.Store(0)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "example.go"), []byte("package main\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out := runCI(t, dir, srv.URL)
		if code != 0 {
			t.Fatalf("got exit %d, want 0\n%s", code, out)
		}
		if uploads.Load() != 1 {
			t.Fatalf("got %d uploads, want 1", uploads.Load())
		}
	})

	t.Run("empty scope reports explicitly and exits 0", func(t *testing.T) {
		uploads.Store(0)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# docs\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out := runCI(t, dir, srv.URL)
		if code != 0 {
			t.Fatalf("got exit %d, want 0\n%s", code, out)
		}
		if uploads.Load() != 0 {
			t.Fatalf("got %d uploads, want 0", uploads.Load())
		}
		if !strings.Contains(out, "No files matched DLP scan scope.") {
			t.Fatalf("expected explicit empty-scope message, got:\n%s", out)
		}
	})

	t.Run("threshold finding exits 1", func(t *testing.T) {
		uploads.Store(0)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "finding.go"), []byte("package main\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out := runCI(t, dir, srv.URL)
		if code != 1 {
			t.Fatalf("got exit %d, want 1\n%s", code, out)
		}
	})

	t.Run("request error exits 2", func(t *testing.T) {
		uploads.Store(0)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "error.go"), []byte("package main\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out := runCI(t, dir, srv.URL)
		if code != 2 {
			t.Fatalf("got exit %d, want 2\n%s", code, out)
		}
	})

	t.Run("unreadable directory fails discovery", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses chmod 000 directory permissions")
		}
		uploads.Store(0)
		dir := t.TempDir()
		blocked := filepath.Join(dir, "unreadable")
		if err := os.Mkdir(blocked, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(blocked, 0o700) })

		code, out := runCI(t, dir, srv.URL)
		if code == 0 {
			t.Fatalf("expected nonzero exit on unreadable dir, got 0\n%s", out)
		}
	})

	t.Run("unreadable excluded directory is pruned without failing", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses chmod 000 directory permissions")
		}
		uploads.Store(0)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		vendorDir := filepath.Join(dir, "vendor")
		if err := os.Mkdir(vendorDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(vendorDir, 0o700) })

		code, out := runCI(t, dir, srv.URL)
		if code != 0 {
			t.Fatalf("got exit %d, want 0 when excluded dir is unreadable\n%s", code, out)
		}
		if uploads.Load() != 1 {
			t.Fatalf("got %d uploads, want 1", uploads.Load())
		}
	})
}

func TestREADME_PreCommitHookSnippet(t *testing.T) {
	binDir := buildDLPBinary(t)
	installSnippet := extractPreCommitInstall(t, readREADME(t))

	var uploads atomic.Int32
	srv := startDLPFixtureServer(t, &uploads)
	defer srv.Close()

	setupRepo := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		initCmd := exec.Command("git", "init", "-q")
		initCmd.Dir = dir
		if out, err := initCmd.CombinedOutput(); err != nil {
			t.Fatalf("git init: %v\n%s", err, out)
		}
		installCmd := exec.Command("bash", "-c", installSnippet)
		installCmd.Dir = dir
		if out, err := installCmd.CombinedOutput(); err != nil {
			t.Fatalf("install hook: %v\n%s", err, out)
		}
		return dir
	}

	commitFile := func(t *testing.T, dir, name, content string) (int, string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		addCmd := exec.Command("git", "add", name)
		addCmd.Dir = dir
		if out, err := addCmd.CombinedOutput(); err != nil {
			t.Fatalf("git add %s: %v\n%s", name, err, out)
		}
		commitCmd := exec.Command("git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-m", "test "+name)
		commitCmd.Dir = dir
		commitCmd.Env = append(os.Environ(),
			"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"SPIDERCOB_TOKEN=fixture",
			"SPIDERCOB_API_URL="+srv.URL,
		)
		out, err := commitCmd.CombinedOutput()
		if err == nil {
			return 0, string(out)
		}
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), string(out)
		}
		t.Fatalf("git commit: %v\n%s", err, out)
		return -1, ""
	}

	t.Run("docs-only commit exits 0 without invoking scanner", func(t *testing.T) {
		uploads.Store(0)
		dir := setupRepo(t)
		code, out := commitFile(t, dir, "README.md", "dev fixture\n")
		if code != 0 {
			t.Fatalf("docs-only commit got exit %d, want 0\n%s", code, out)
		}
		if uploads.Load() != 0 {
			t.Fatalf("got %d uploads for docs-only commit, want 0", uploads.Load())
		}
	})

	t.Run("clean in-scope commit invokes scanner and exits 0", func(t *testing.T) {
		uploads.Store(0)
		dir := setupRepo(t)
		code, out := commitFile(t, dir, "app.go", "package main\n")
		if code != 0 {
			t.Fatalf("clean in-scope commit got exit %d, want 0\n%s", code, out)
		}
		if uploads.Load() != 1 {
			t.Fatalf("got %d uploads, want 1", uploads.Load())
		}
	})

	t.Run("in-scope finding blocks commit with exit 1", func(t *testing.T) {
		uploads.Store(0)
		dir := setupRepo(t)
		code, out := commitFile(t, dir, "finding.go", "package main\n")
		if code != 1 {
			t.Fatalf("finding commit got exit %d, want 1\n%s", code, out)
		}
		if uploads.Load() != 1 {
			t.Fatalf("got %d uploads, want 1", uploads.Load())
		}
	})

	t.Run("in-scope operational error blocks commit and hook exits 2", func(t *testing.T) {
		uploads.Store(0)
		dir := setupRepo(t)
		code, out := commitFile(t, dir, "error.go", "package main\n")
		if code == 0 {
			t.Fatalf("error commit unexpectedly succeeded\n%s", out)
		}
		if !strings.Contains(out, "API error (HTTP 503)") {
			t.Fatalf("expected HTTP 503 diagnostic in output, got:\n%s", out)
		}
		if uploads.Load() != 1 {
			t.Fatalf("got %d uploads, want 1", uploads.Load())
		}

		// Verify the hook itself propagates spidercob-dlp's exact exit code 2.
		hookCmd := exec.Command(filepath.Join(dir, ".git", "hooks", "pre-commit"))
		hookCmd.Dir = dir
		hookCmd.Env = append(os.Environ(),
			"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"SPIDERCOB_TOKEN=fixture",
			"SPIDERCOB_API_URL="+srv.URL,
		)
		hookOut, err := hookCmd.CombinedOutput()
		exitErr, ok := err.(*exec.ExitError)
		if !ok || exitErr.ExitCode() != 2 {
			t.Fatalf("hook direct exec got err=%v, want exit 2\n%s", err, hookOut)
		}
	})

	t.Run("git diff failure exits nonzero instead of skipping scan", func(t *testing.T) {
		uploads.Store(0)
		dir := setupRepo(t)
		nonRepo := t.TempDir()
		hookCmd := exec.Command(filepath.Join(dir, ".git", "hooks", "pre-commit"))
		hookCmd.Dir = nonRepo
		hookCmd.Env = append(os.Environ(),
			"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"SPIDERCOB_TOKEN=fixture",
			"SPIDERCOB_API_URL="+srv.URL,
		)
		hookOut, err := hookCmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected nonzero exit when git diff fails, got 0\n%s", string(hookOut))
		}
		if uploads.Load() != 0 {
			t.Fatalf("got %d uploads, want 0", uploads.Load())
		}
	})
}
