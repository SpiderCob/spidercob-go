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

// CheckNotSymlink checks path and every traversed path component (before lexical
// cleaning of ".." segments) and returns ErrSymlink if any component is a symlink.
func CheckNotSymlink(path string) (os.FileInfo, error) {
	if path == "" {
		return nil, fmt.Errorf("empty file path")
	}
	if err := checkPathComponents(path); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", ErrSymlink, path)
	}
	return info, nil
}

// OpenRegular opens path for reading only if it is a regular file and neither
// the file nor any traversed directory component is a symlink.
func OpenRegular(path string) (*os.File, error) {
	if path == "" {
		return nil, fmt.Errorf("empty file path")
	}

	if err := checkPathComponents(path); err != nil {
		return nil, err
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
// symlink (including rootDir, any ancestor of rootDir, or any intermediate
// component of relPath) and ensuring the target stays confined within rootDir.
func OpenRegularInDir(rootDir, relPath string) (*os.File, error) {
	if _, err := CheckNotSymlink(rootDir); err != nil {
		return nil, err
	}

	if filepath.IsAbs(relPath) {
		return nil, fmt.Errorf("path escapes root directory: %s", relPath)
	}
	clean := filepath.Clean(relPath)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("path escapes root directory: %s", relPath)
	}

	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	// Check uncleaned relPath components inside root before lexical cleanup can
	// collapse a symlinked directory followed by "..".
	cur := ""
	for _, part := range splitRawPath(relPath) {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return nil, fmt.Errorf("path escapes root directory: %s", relPath)
		}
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

// checkPathComponents walks every component of path in lexical order before
// filepath.Clean collapses "link/.." pairs, rejecting any symlink component.
// OS-level temp-directory prefixes (e.g. /var -> /private/var on macOS) are
// tolerated when checking absolute paths under os.TempDir().
func checkPathComponents(path string) error {
	vol := filepath.VolumeName(path)
	rest := strings.TrimPrefix(path, vol)
	if filepath.Separator != '/' {
		rest = strings.ReplaceAll(rest, "/", string(filepath.Separator))
	}
	rooted := strings.HasPrefix(rest, string(filepath.Separator))
	isAbs := filepath.IsAbs(path)
	tempDir := filepath.Clean(os.TempDir())

	cur := vol
	if rooted {
		cur += string(filepath.Separator)
	}

	for _, part := range strings.Split(rest, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		if cur == "" || strings.HasSuffix(cur, string(filepath.Separator)) || cur == vol {
			cur += part
		} else {
			cur += string(filepath.Separator) + part
		}
		if part == ".." {
			continue
		}
		if (isAbs || rooted) && isTempDirPrefix(cur, tempDir) {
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

func splitRawPath(p string) []string {
	if filepath.Separator != '/' {
		p = strings.ReplaceAll(p, "/", string(filepath.Separator))
	}
	return strings.Split(p, string(filepath.Separator))
}

func isTempDirPrefix(cur, tempDir string) bool {
	cleaned := filepath.Clean(cur)
	if cleaned == tempDir {
		return true
	}
	return strings.HasPrefix(tempDir, cleaned+string(filepath.Separator))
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
