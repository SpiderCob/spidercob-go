package main

import (
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spidercob/spidercob-go/osv"
)

func TestCLIInputValidation(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":            "module x\n\ngo 1.21\n",
		"package-lock.json": "{\"name\": \"x\", \"lockfileVersion\": 3}\n",
		"malformed.mod":     "module x\n\nrequire (\nexample.com/dep v0.3.7\n",
		"local.mod":         "module x\nrequire example.com/dep v0.3.7\nreplace example.com/dep => ./local\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "existing"), 0700); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, output string
		args         []string
		exit         int
	}{
		{name: "nonexistent directory", args: []string{"-dir=absent"}, exit: 2, output: "scan directory"},
		{name: "file as directory", args: []string{"-dir=go.mod"}, exit: 2, output: "not a directory"},
		{name: "existing subdirectory", args: []string{"-dir=existing"}, output: "No vulnerabilities found"},
		{name: "existing from current subdirectory", args: nil, output: "No vulnerabilities found"},
		{name: "unsupported manifest", args: []string{"-gomod=package-lock.json"}, exit: 2, output: "parse go.mod"},
		{name: "malformed manifest", args: []string{"-gomod=malformed.mod"}, exit: 2, output: "unclosed require block"},
		{name: "explicit dependency-free manifest", args: []string{"-gomod=go.mod"}, output: "No vulnerabilities found"},
		{name: "incomplete coverage", args: []string{"-gomod=local.mod", "-json"}, exit: 2, output: "incomplete coverage"},
		{name: "invalid directory with explicit manifest", args: []string{"-dir=absent", "-gomod=go.mod"}, exit: 2, output: "scan directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(executable, append([]string{"-test.run=^TestCLIProcess$", "--"}, tc.args...)...)
			cmd.Env = append(os.Environ(), "SPIDERCOB_TEST_CLI_PROCESS=1")
			cmd.Dir = dir
			if tc.args == nil {
				cmd.Dir = filepath.Join(dir, "existing")
			}
			output, err := cmd.CombinedOutput()
			exit := 0
			if err != nil {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) {
					t.Fatal(err)
				}
				exit = exitErr.ExitCode()
			}
			if exit != tc.exit || !strings.Contains(string(output), tc.output) {
				t.Errorf("CLI exit = %d, output = %q; want exit %d and %q", exit, output, tc.exit, tc.output)
			}
		})
	}
}

func TestCLIProcess(t *testing.T) {
	if os.Getenv("SPIDERCOB_TEST_CLI_PROCESS") != "1" {
		return
	}
	os.Args = append(os.Args[:1], flag.Args()...)
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	main()
}

func TestExitCode(t *testing.T) {
	for _, tc := range []struct {
		name, threshold string
		severities      []string
		err             error
		want            int
	}{
		{name: "vulnerable", threshold: "HIGH", severities: []string{osv.SevMedium, osv.SevHigh}, want: 1},
		{name: "below threshold", threshold: "high", severities: []string{osv.SevMedium}},
		{name: "clean", threshold: "HIGH"},
		{name: "unknown", threshold: "HIGH", severities: []string{osv.SevUnknown}, want: 1},
		{name: "unknown at critical threshold", threshold: "CRITICAL", severities: []string{osv.SevUnknown}, want: 1},
		{name: "failed detail request", threshold: "HIGH", err: errors.New("fetch advisory TEST-1: HTTP 500"), want: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var result *osv.ScanResult
			if tc.err == nil {
				result = &osv.ScanResult{}
				for _, severity := range tc.severities {
					result.Vulnerabilities = append(result.Vulnerabilities, osv.Vulnerability{Severity: severity})
				}
			}
			if got := exitCode(result, tc.err, tc.threshold); got != tc.want {
				t.Errorf("exit code = %d, want %d", got, tc.want)
			}
		})
	}
}
