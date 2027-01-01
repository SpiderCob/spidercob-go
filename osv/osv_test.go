package osv

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

func scanFixture(t *testing.T, handler http.HandlerFunc, requires string) (*ScanResult, error) {
	t.Helper()
	server := httptest.NewServer(handler)
	defer server.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n\ngo 1.21\n"+requires), 0600); err != nil {
		t.Fatal(err)
	}
	return scan(ScanOptions{Dir: dir}, server.URL+"/v1")
}

func TestScanHydratesSharedAdvisory(t *testing.T) {
	var detailRequests atomic.Int32
	result, err := scanFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/querybatch":
			var batch osvBatchRequest
			want := []osvQuery{
				{Version: "v0.7.0", Package: osvPackage{Name: "golang.org/x/net", Ecosystem: "Go"}},
				{Version: "v1.6.0", Package: osvPackage{Name: "github.com/gin-gonic/gin", Ecosystem: "Go"}},
			}
			if err := json.NewDecoder(r.Body).Decode(&batch); err != nil || !reflect.DeepEqual(batch.Queries, want) {
				t.Errorf("queries = %+v, err = %v; want %+v", batch.Queries, err, want)
			}
			w.Write([]byte(`{"results":[{"vulns":[{"id":"TEST-1"}]},{"vulns":[{"id":"TEST-1"}]}]}`))
		case "GET /v1/vulns/TEST-1":
			detailRequests.Add(1)
			w.Write([]byte(`{
				"id":"TEST-1","summary":"Full summary","aliases":["CVE-test"],
				"database_specific":{"severity":"moderate"},
				"affected":[
					{"package":{"name":"golang.org/x/net","ecosystem":"Go"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"0.17.0"},{"fixed":"0.17.0"},{"fixed":"0.20.0"}]}]},
					{"package":{"name":"github.com/gin-gonic/gin","ecosystem":"Go"},"ranges":[{"events":[{"fixed":"1.7.7"}]}],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N"}]},
					{"package":{"name":"golang.org/x/net","ecosystem":"Other"},"ranges":[{"events":[{"fixed":"9.9.9"}]}]}
				]
			}`))
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}, "require (\n\tgolang.org/x/net v0.7.0\n\tgithub.com/gin-gonic/gin v1.6.0\n)\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := detailRequests.Load(); got != 1 {
		t.Errorf("detail GETs = %d, want 1", got)
	}
	if result.PackagesScanned != 2 || !result.HasFindings || result.Summary != "1 HIGH, 1 MEDIUM" {
		t.Errorf("unexpected result: %+v", result)
	}
	want := []Vulnerability{
		{Package: "github.com/gin-gonic/gin", Version: "v1.6.0", ID: "TEST-1", Summary: "Full summary", Aliases: []string{"CVE-test"}, Severity: SevHigh, FixedVersions: []string{"1.7.7"}, Link: "https://osv.dev/vulnerability/TEST-1"},
		{Package: "golang.org/x/net", Version: "v0.7.0", ID: "TEST-1", Summary: "Full summary", Aliases: []string{"CVE-test"}, Severity: SevMedium, FixedVersions: []string{"0.17.0", "0.20.0"}, Link: "https://osv.dev/vulnerability/TEST-1"},
	}
	if !reflect.DeepEqual(result.Vulnerabilities, want) {
		t.Errorf("findings = %+v, want %+v", result.Vulnerabilities, want)
	}
}

func TestScanClean(t *testing.T) {
	result, err := scanFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		w.Write([]byte(`{"results":[{}]}`))
	}, "require example.com/clean v1.0.0\n")
	if err != nil {
		t.Fatal(err)
	}
	if result.PackagesScanned != 1 || result.HasFindings || len(result.Vulnerabilities) != 0 || result.Summary != "No vulnerabilities found" {
		t.Errorf("unexpected result: %+v", result)
	}
}

func TestScanUnknownSeverity(t *testing.T) {
	result, err := scanFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			w.Write([]byte(`{"results":[{"vulns":[{"id":"TEST-1"}]}]}`))
			return
		}
		w.Write([]byte(`{"id":"TEST-1","severity":[{"type":"CVSS_V3","score":"invalid"}]}`))
	}, "require example.com/affected v1.0.0\n")
	if err != nil {
		t.Fatal(err)
	}
	if !result.HasFindings || len(result.Vulnerabilities) != 1 ||
		result.Vulnerabilities[0].Severity != SevUnknown || result.Summary != "1 UNKNOWN" {
		t.Errorf("unexpected result: %+v", result)
	}
}

func TestScanDetailErrors(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
		status           int
	}{
		{name: "HTTP 500", status: http.StatusInternalServerError, want: "HTTP 500"},
		{name: "network error", want: "EOF"},
		{name: "invalid JSON", status: http.StatusOK, body: "{", want: "unexpected EOF"},
		{name: "trailing invalid JSON", status: http.StatusOK, body: `{"id":"TEST-1"}{`, want: "unexpected data"},
		{name: "wrong advisory", status: http.StatusOK, body: `{"id":"TEST-2"}`, want: "unexpected advisory ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := scanFixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/querybatch" {
					w.Write([]byte(`{"results":[{"vulns":[{"id":"TEST-1"}]}]}`))
					return
				}
				if tc.status == 0 {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Errorf("disconnect: %v", err)
						return
					}
					conn.Close()
					return
				}
				w.WriteHeader(tc.status)
				w.Write([]byte(tc.body))
			}, "require example.com/affected v1.0.0\n")
			if result != nil || err == nil || !strings.Contains(err.Error(), "fetch advisory TEST-1") || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("result = %+v, err = %v; want an advisory fetch error containing %q", result, err, tc.want)
			}
		})
	}
}

func TestScanMissingBatchResults(t *testing.T) {
	result, err := scanFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"results":[]}`))
	}, "require example.com/affected v1.0.0\n")
	if result != nil || err == nil || !strings.Contains(err.Error(), "returned 0 results for 1 queries") {
		t.Errorf("result = %+v, err = %v; want query batch error", result, err)
	}
}

func TestScanUsesGoModRegardlessOfChecksumOrder(t *testing.T) {
	for _, tc := range []struct {
		name   string
		first  string
		second string
	}{
		{name: "historical first", first: "v0.3.0", second: "v0.3.7"},
		{name: "selected first", first: "v0.3.7", second: "v0.3.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			mod := filepath.Join(dir, "go.mod")
			sum := filepath.Join(dir, "go.sum")
			if err := os.WriteFile(mod, []byte("module x\n\ngo 1.21\nrequire example.com/dep v0.3.7\n"), 0600); err != nil {
				t.Fatal(err)
			}
			checksums := "example.com/dep " + tc.first + " h1:old\nexample.com/dep " + tc.second + " h1:new\n"
			if err := os.WriteFile(sum, []byte(checksums), 0600); err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request osvBatchRequest
				want := []osvQuery{{Package: osvPackage{Name: "example.com/dep", Ecosystem: "Go"}, Version: "v0.3.7"}}
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil || !reflect.DeepEqual(request.Queries, want) {
					t.Errorf("queries = %+v, err = %v; want %+v", request.Queries, err, want)
				}
				w.Write([]byte(`{"results":[{}]}`))
			}))
			defer server.Close()
			for _, opts := range []ScanOptions{
				{Dir: dir},
				{Dir: dir, GoModPath: mod},
				{Dir: dir, GoModPath: mod, GoSumPath: sum},
			} {
				result, err := scan(opts, server.URL)
				if err != nil || result.PackagesScanned != 1 {
					t.Errorf("scan(%+v) = %+v, %v; want one scanned package", opts, result, err)
				}
			}
		})
	}
}

func TestScanQueriesVersionedReplacement(t *testing.T) {
	result, err := scanFixture(t, func(w http.ResponseWriter, r *http.Request) {
		var request osvBatchRequest
		want := []osvQuery{{Package: osvPackage{Name: "example.com/fork", Ecosystem: "Go"}, Version: "v0.4.5"}}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || !reflect.DeepEqual(request.Queries, want) {
			t.Errorf("queries = %+v, err = %v; want %+v", request.Queries, err, want)
		}
		w.Write([]byte(`{"results":[{}]}`))
	}, "require example.com/dep v0.3.7\nreplace (\nexample.com/dep => example.com/other v0.1.0\nexample.com/dep v0.3.7 => example.com/fork v0.4.5\n)\n")
	if err != nil || result.PackagesScanned != 1 {
		t.Errorf("scan = %+v, %v; want one scanned package", result, err)
	}
}

func TestScanReportsIncompleteCoverage(t *testing.T) {
	for _, tc := range []struct {
		name, directives string
	}{
		{name: "missing version", directives: "require example.com/dep\n"},
		{name: "unresolved revision", directives: "require example.com/dep main\n"},
		{name: "local replacement", directives: "require example.com/dep v0.3.7\nreplace example.com/dep => \"../local copy\"\n"},
		{name: "excluded version", directives: "require example.com/dep v0.3.7\nexclude example.com/dep v0.3.7\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := scanFixture(t, func(w http.ResponseWriter, r *http.Request) {
				t.Errorf("unexpected OSV request: %s %s", r.Method, r.URL.Path)
				http.NotFound(w, r)
			}, tc.directives)
			if result != nil || err == nil || !strings.Contains(err.Error(), "incomplete coverage") || !strings.Contains(err.Error(), "example.com/dep") {
				t.Errorf("scan = %+v, %v; want incomplete coverage error naming dependency", result, err)
			}
		})
	}
}
