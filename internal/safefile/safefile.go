// Package safefile opens regular files while refusing to follow symlinks.
package safefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var (
	// ErrSymlink is returned when a target file or traversed directory is a symlink.
	ErrSymlink = errors.New("refusing to follow symlink")
	// ErrNotRegular is returned when a target path is not a regular file.
	ErrNotRegular = errors.New("not a regular file")
)

// CheckNotSymlink runs Lstat on path and returns ErrSymlink if path is a symlink.
func CheckNotSymlink(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", ErrSymlink, path)
	}
	return info, nil
}

// OpenRegular opens path for reading only if it is a regular file and not a symlink.
// For relative paths, it also rejects any symlinked directory component.
func OpenRegular(path string) (*os.File, error) {
	if path == "" {
		return nil, fmt.Errorf("empty file path")
	}

	if !filepath.IsAbs(path) {
		if err := checkRelativeComponents(path); err != nil {
			return nil, err
		}
	}

	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(filepath.Dir(absPath))
	if err != nil {
		return nil, err
	}
	defer root.Close()

	return openRegularFromRoot(root, filepath.Base(absPath), path)
}

// OpenRegularInDir opens relPath relative to rootDir, refusing to follow any
// symlink (including rootDir itself or any intermediate directory component)
// and ensuring the target stays confined within rootDir.
func OpenRegularInDir(rootDir, relPath string) (*os.File, error) {
	if _, err := CheckNotSymlink(rootDir); err != nil {
		return nil, err
	}

	clean := filepath.Clean(relPath)
	if filepath.IsAbs(clean) || clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("path escapes root directory: %s", relPath)
	}

	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	parts := strings.Split(clean, string(filepath.Separator))
	cur := ""
	for _, part := range parts {
		if cur == "" {
			cur = part
		} else {
			cur = filepath.Join(cur, part)
		}
		info, err := root.Lstat(cur)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %s", ErrSymlink, cur)
		}
	}

	return openRegularFromRoot(root, clean, relPath)
}

func checkRelativeComponents(path string) error {
	clean := filepath.Clean(path)
	parts := strings.Split(clean, string(filepath.Separator))
	cur := ""
	for _, part := range parts {
		if cur == "" {
			cur = part
		} else {
			cur = filepath.Join(cur, part)
		}
		if part == "." || part == ".." {
			continue
		}
		info, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrSymlink, cur)
		}
	}
	return nil
}

func openRegularFromRoot(root *os.Root, name, displayPath string) (*os.File, error) {
	linfo, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", ErrSymlink, displayPath)
	}
	if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrNotRegular, displayPath)
	}

	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}

	finfo, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		f.Close()
		return nil, fmt.Errorf("%w: %s", ErrSymlink, displayPath)
	}
	return f, nil
}
