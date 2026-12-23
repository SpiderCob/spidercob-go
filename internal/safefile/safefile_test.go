package safefile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenRegular_AllowsRegularFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ok.txt")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}

	f, err := OpenRegular(path)
	if err != nil {
		t.Fatalf("OpenRegular failed: %v", err)
	}
	defer f.Close()

	data, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "hello" {
		t.Fatalf("got %q, want %q", string(data), "hello")
	}
}

func TestOpenRegular_BlocksDirectSymlink(t *testing.T) {
	outside := t.TempDir()
	secretPath := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("TOP_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	work := t.TempDir()
	linkPath := filepath.Join(work, "leak.txt")
	if err := os.Symlink(secretPath, linkPath); err != nil {
		t.Fatal(err)
	}

	f, err := OpenRegular(linkPath)
	if err == nil {
		f.Close()
		t.Fatal("expected symlink to be rejected, but OpenRegular succeeded")
	}
	if !errors.Is(err, ErrSymlink) {
		t.Fatalf("got error %v, want ErrSymlink", err)
	}
}

func TestOpenRegular_BlocksRelativeSymlinkDir(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("TOP_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	work := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(work, "escape")); err != nil {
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

	f, err := OpenRegular(filepath.Join("escape", "secret.txt"))
	if err == nil {
		f.Close()
		t.Fatal("expected symlinked parent directory to be rejected")
	}
	if !errors.Is(err, ErrSymlink) {
		t.Fatalf("got error %v, want ErrSymlink", err)
	}
}

func TestOpenRegular_BlocksDirectory(t *testing.T) {
	dir := t.TempDir()
	f, err := OpenRegular(dir)
	if err == nil {
		f.Close()
		t.Fatal("expected directory to be rejected")
	}
	if !errors.Is(err, ErrNotRegular) {
		t.Fatalf("got error %v, want ErrNotRegular", err)
	}
}

func TestOpenRegularInDir(t *testing.T) {
	outside := t.TempDir()
	outsideSecret := filepath.Join(outside, "secret")
	if err := os.WriteFile(outsideSecret, []byte("TOP_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "Dockerfile"), []byte("FROM scratch\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideSecret, filepath.Join(root, "Dockerfile.link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}

	symlinkRoot := filepath.Join(t.TempDir(), "rootlink")
	if err := os.Symlink(root, symlinkRoot); err != nil {
		t.Fatal(err)
	}

	// Regular file inside root works.
	f, err := OpenRegularInDir(root, filepath.Join("sub", "Dockerfile"))
	if err != nil {
		t.Fatalf("expected regular file to open: %v", err)
	}
	f.Close()

	// Direct symlink inside root is blocked.
	if f, err := OpenRegularInDir(root, "Dockerfile.link"); err == nil {
		f.Close()
		t.Fatal("expected direct symlink to be blocked")
	} else if !errors.Is(err, ErrSymlink) {
		t.Fatalf("got error %v, want ErrSymlink", err)
	}

	// Symlinked directory inside root is blocked.
	if f, err := OpenRegularInDir(root, filepath.Join("escape", "secret")); err == nil {
		f.Close()
		t.Fatal("expected symlinked subdir to be blocked")
	} else if !errors.Is(err, ErrSymlink) {
		t.Fatalf("got error %v, want ErrSymlink", err)
	}

	// Path traversal via .. is blocked.
	if f, err := OpenRegularInDir(root, filepath.Join("..", "secret")); err == nil {
		f.Close()
		t.Fatal("expected .. traversal to be blocked")
	}

	// Symlinked rootDir itself is blocked.
	if f, err := OpenRegularInDir(symlinkRoot, filepath.Join("sub", "Dockerfile")); err == nil {
		f.Close()
		t.Fatal("expected symlinked rootDir to be blocked")
	} else if !errors.Is(err, ErrSymlink) {
		t.Fatalf("got error %v, want ErrSymlink", err)
	}

	// Symlinked ancestor of rootDir is blocked.
	if f, err := OpenRegularInDir(filepath.Join(symlinkRoot, "sub"), "Dockerfile"); err == nil {
		f.Close()
		t.Fatal("expected symlinked ancestor of rootDir to be blocked")
	} else if !errors.Is(err, ErrSymlink) {
		t.Fatalf("got error %v, want ErrSymlink", err)
	}
}

func TestOpenRegular_BlocksSymlinkBeforeDotDot(t *testing.T) {
	outside := t.TempDir()
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "other.txt"), []byte("benign"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(work, "linkdir")); err != nil {
		t.Fatal(err)
	}

	// Absolute path with symlink followed by ".." must be rejected rather than
	// lexically simplified to work/other.txt.
	absTraversal := filepath.Join(work, "linkdir") + string(filepath.Separator) + ".." + string(filepath.Separator) + "other.txt"
	if f, err := OpenRegular(absTraversal); err == nil {
		f.Close()
		t.Fatal("expected absolute path with symlink/.. to be rejected")
	} else if !errors.Is(err, ErrSymlink) {
		t.Fatalf("got error %v, want ErrSymlink", err)
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(work); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	relTraversal := "linkdir" + string(filepath.Separator) + ".." + string(filepath.Separator) + "other.txt"
	if f, err := OpenRegular(relTraversal); err == nil {
		f.Close()
		t.Fatal("expected relative path with symlink/.. to be rejected")
	} else if !errors.Is(err, ErrSymlink) {
		t.Fatalf("got error %v, want ErrSymlink", err)
	}
}
