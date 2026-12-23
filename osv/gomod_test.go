package osv

import (
	"errors"
	"os"
	"path/filepath"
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
