package osv

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/spidercob/spidercob-go/internal/safefile"
)

// Package represents a single dependency with its resolved version.
type Package struct {
	Name    string
	Version string
}

// ParseGoMod parses a go.mod file and returns all required dependencies.
// It reads the require blocks (both single-line and block form).
func ParseGoMod(path string) ([]Package, error) {
	f, err := safefile.OpenRegular(path)
	if err != nil {
		return nil, fmt.Errorf("open go.mod: %w", err)
	}
	defer f.Close()

	var packages []Package
	inRequire := false
	reInline := regexp.MustCompile(`^require\s+(\S+)\s+(\S+)`)
	reBlock := regexp.MustCompile(`^\s+(\S+)\s+(\S+)`)

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		// Skip comments and blank lines
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}

		// Single-line: require github.com/foo/bar v1.2.3
		if m := reInline.FindStringSubmatch(trimmed); m != nil && !strings.HasSuffix(trimmed, "(") {
			ver := strings.TrimSuffix(m[2], " // indirect")
			packages = append(packages, Package{Name: m[1], Version: ver})
			continue
		}

		// Block open: require (
		if strings.HasPrefix(trimmed, "require") && strings.HasSuffix(trimmed, "(") {
			inRequire = true
			continue
		}

		// Block close
		if inRequire && trimmed == ")" {
			inRequire = false
			continue
		}

		// Inside require block
		if inRequire {
			if m := reBlock.FindStringSubmatch(line); m != nil {
				ver := strings.Split(m[2], " ")[0] // strip trailing comment
				packages = append(packages, Package{Name: m[1], Version: ver})
			}
		}
	}

	return packages, scanner.Err()
}

// ResolveGoSum overlays exact versions from go.sum where available.
// go.sum entries look like: github.com/foo/bar v1.2.3 h1:...
func ResolveGoSum(goModPackages []Package, goSumPath string) []Package {
	f, err := safefile.OpenRegular(goSumPath)
	if err != nil {
		return goModPackages // no go.sum or symlink/unreadable, use go.mod versions
	}
	defer f.Close()

	// Build a set of versions from go.sum for cross-reference
	sumVersions := make(map[string]string)

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		parts := strings.Fields(scanner.Text())
		if len(parts) < 2 {
			continue
		}
		mod := parts[0]
		ver := strings.TrimSuffix(parts[1], "/go.mod")
		if _, exists := sumVersions[mod]; !exists {
			sumVersions[mod] = ver
		}
	}

	// Update packages with sum-confirmed versions
	for i, pkg := range goModPackages {
		if v, ok := sumVersions[pkg.Name]; ok {
			goModPackages[i].Version = v
		}
	}

	return goModPackages
}

// AutoDetect finds go.mod (and go.sum) starting from dir, walking up to root.
func AutoDetect(dir string) (goModPath, goSumPath string, err error) {
	d := dir
	for {
		candidate := filepath.Join(d, "go.mod")
		if info, e := os.Lstat(candidate); e == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return "", "", fmt.Errorf("%w: %s", safefile.ErrSymlink, candidate)
			}
			if info.Mode().IsRegular() {
				goModPath = candidate
				goSumPath = filepath.Join(d, "go.sum")
				return
			}
		}
		parent := filepath.Dir(d)
		if parent == d {
			break
		}
		d = parent
	}
	return "", "", fmt.Errorf("go.mod not found in %s or any parent directory", dir)
}
