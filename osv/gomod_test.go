package osv

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/spidercob/spidercob-go/internal/safefile"
)

func TestParseGoMod_BlocksSymlink(t *testing.T) {
	outside := t.TempDir()
	realMod := filepath.Join(outside, "go.mod")
	if err := os.WriteFile(realMod, []byte("module example.com/test\n\nrequire github.com/foo/bar v1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	work := t.TempDir()
	linkMod := filepath.Join(work, "go.mod")
	if err := os.Symlink(realMod, linkMod); err != nil {
		t.Fatal(err)
	}

	if _, err := ParseGoMod(linkMod); !errors.Is(err, safefile.ErrSymlink) {
		t.Fatalf("ParseGoMod: got %v, want ErrSymlink", err)
	}

	if _, _, err := AutoDetect(work); !errors.Is(err, safefile.ErrSymlink) {
		t.Fatalf("AutoDetect: got %v, want ErrSymlink", err)
	}
}

func TestParseGoMod_AllowsRegularFile(t *testing.T) {
	dir := t.TempDir()
	modPath := filepath.Join(dir, "go.mod")
	content := "module example.com/test\n\ngo 1.27.5\n\nrequire github.com/foo/bar v1.2.3\n"
	if err := os.WriteFile(modPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	pkgs, err := ParseGoMod(modPath)
	if err != nil {
		t.Fatalf("ParseGoMod failed: %v", err)
	}
	if len(pkgs) != 1 || pkgs[0].Name != "github.com/foo/bar" || pkgs[0].Version != "v1.2.3" {
		t.Fatalf("unexpected packages: %+v", pkgs)
	}

	gotMod, _, err := AutoDetect(dir)
	if err != nil {
		t.Fatalf("AutoDetect failed: %v", err)
	}
	if gotMod != modPath {
		t.Fatalf("got %q, want %q", gotMod, modPath)
	}
}

func TestResolveGoSum_IgnoresSymlink(t *testing.T) {
	outside := t.TempDir()
	realSum := filepath.Join(outside, "go.sum")
	if err := os.WriteFile(realSum, []byte("github.com/foo/bar v9.9.9 h1:abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	work := t.TempDir()
	linkSum := filepath.Join(work, "go.sum")
	if err := os.Symlink(realSum, linkSum); err != nil {
		t.Fatal(err)
	}

	in := []Package{{Name: "github.com/foo/bar", Version: "v1.2.3"}}
	out := ResolveGoSum(in, linkSum)
	if out[0].Version != "v1.2.3" {
		t.Fatalf("ResolveGoSum followed symlinked go.sum: got version %q, want v1.2.3", out[0].Version)
	}
}

func TestParseGoModDirectives(t *testing.T) {
	path := filepath.Join(t.TempDir(), "custom.mod")
	content := `module "example.com/main"
go 1.24.0
toolchain go1.27.5
godebug default=go1.24
retract [v1.0.0, v1.1.0]
ignore ./local
tool example.com/tool/cmd/tool
require (
	"example.com/tool" "v1.2"// indirect
	example.com/dep v0.1.0-0.20260203120000-abcdef123456
)
replace example.com/dep v0.2.0 => ./unused
replace example.com/tool => example.com/fork v2.1.0+incompatible
`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := ParseGoMod(path)
	want := []Package{
		{Name: "example.com/fork", Version: "v2.1.0+incompatible"},
		{Name: "example.com/dep", Version: "v0.1.0-0.20260203120000-abcdef123456"},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("ParseGoMod = %+v, %v; want %+v", got, err, want)
	}
}

func TestParseGoModRejectsMalformedManifest(t *testing.T) {
	for _, tc := range []struct {
		name, content, diagnostic string
	}{
		{name: "missing module", content: "go 1.21\n", diagnostic: "missing module directive"},
		{name: "duplicate module", content: "module x\nmodule y\n", diagnostic: `invalid "module" directive`},
		{name: "malformed go version", content: "module x\ngo latest\n", diagnostic: `invalid "go" directive`},
		{name: "unsupported directive", content: "module x\nnot-a-directive (\n)\n", diagnostic: "invalid"},
		{name: "unterminated quote", content: "module \"x\n", diagnostic: "invalid syntax"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "go.mod")
			if err := os.WriteFile(path, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			if got, err := ParseGoMod(path); got != nil || err == nil || !strings.Contains(err.Error(), tc.diagnostic) {
				t.Errorf("ParseGoMod = %+v, %v; want error containing %q", got, err, tc.diagnostic)
			}
		})
	}
}
