package osv

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/spidercob/spidercob-go/internal/safefile"
)

// Package represents a single dependency with its resolved version.
type Package struct {
	Name    string
	Version string
}

var (
	modulePath    = regexp.MustCompile(`^[a-zA-Z0-9._~-]+(?:/[a-zA-Z0-9._~-]+)*$`)
	moduleVersion = regexp.MustCompile(`^v(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?)?)?$`)
	goVersion     = regexp.MustCompile(`^[1-9][0-9]*\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))?([a-z]+[0-9]+)?$`)
)

// ParseGoMod returns the versioned dependencies declared by go.mod, taking
// its replacement directives into account. It does not load the module graph.
func ParseGoMod(path string) ([]Package, error) {
	f, err := safefile.OpenRegular(path)
	if err != nil {
		return nil, fmt.Errorf("open go.mod: %w", err)
	}
	defer f.Close()

	m := manifest{
		singletons: make(map[string]bool), excluded: make(map[Package]bool),
		replacements: make(map[Package]Package),
	}
	var block string
	scanner := bufio.NewScanner(f)
	for line := 1; scanner.Scan(); line++ {
		tokens, err := manifestTokens(scanner.Text())
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, line, err)
		}
		if len(tokens) == 0 {
			continue
		}
		directive, args := block, tokens
		if block == "" {
			directive, args = tokens[0], tokens[1:]
			if len(args) == 1 && args[0] == "(" {
				switch directive {
				case "module", "require", "exclude", "replace", "retract", "godebug", "tool", "ignore":
					block = directive
					continue
				}
				return nil, fmt.Errorf("%s:%d: invalid %q block", path, line, directive)
			}
		} else if len(tokens) == 1 && tokens[0] == ")" {
			block = ""
			continue
		}
		if err := m.add(directive, args); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, line, err)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if block != "" {
		return nil, fmt.Errorf("%s: unclosed %s block", path, block)
	}
	if !m.singletons["module"] {
		return nil, fmt.Errorf("%s: missing module directive (expected a Go module manifest)", path)
	}
	return m.packages()
}

func manifestTokens(line string) ([]string, error) {
	var tokens []string
	for line = strings.TrimLeft(line, " \t\r"); line != ""; line = strings.TrimLeft(line, " \t\r") {
		if strings.HasPrefix(line, "//") {
			break
		}
		size := 0
		switch {
		case line[0] == '"':
			token, err := strconv.QuotedPrefix(line)
			if err != nil {
				return nil, err
			}
			size = len(token)
		case strings.ContainsRune("()[]{},", rune(line[0])):
			size = 1
		default:
			size = len(line)
			for i, c := range line {
				if strings.ContainsRune(" \t\r\"()[]{},", c) || strings.HasPrefix(line[i:], "//") {
					size = i
					break
				}
				if c < ' ' || c == 0x7f || c == '\'' || c == '`' || strings.HasPrefix(line[i:], "/*") {
					return nil, fmt.Errorf("invalid go.mod token near %q", line[i:])
				}
			}
		}
		tokens = append(tokens, line[:size])
		line = line[size:]
	}
	return tokens, nil
}

func manifestValue(token string) string {
	if strings.HasPrefix(token, "\"") {
		value, _ := strconv.Unquote(token)
		return value
	}
	return token
}

func validModulePath(path string) bool {
	if !modulePath.MatchString(path) || strings.HasPrefix(path, "-") {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".") {
			return false
		}
	}
	return true
}

type manifest struct {
	singletons   map[string]bool
	required     []Package
	excluded     map[Package]bool
	replacements map[Package]Package
}

func (m *manifest) add(directive string, args []string) error {
	switch directive {
	case "module", "go", "toolchain":
		valid := len(args) == 1
		if valid {
			arg := args[0]
			switch directive {
			case "module":
				valid = validModulePath(manifestValue(arg))
			case "go":
				valid = goVersion.MatchString(arg)
			case "toolchain":
				valid = arg == "default" || arg == "go1" || strings.HasPrefix(arg, "go1.")
			}
		}
		if valid && !m.singletons[directive] {
			m.singletons[directive] = true
			return nil
		}
	case "require", "exclude":
		pkg, err := versionedPackage(args)
		if err != nil {
			return fmt.Errorf("incomplete coverage: %s: %w", directive, err)
		}
		if directive == "require" {
			m.required = append(m.required, pkg)
		} else {
			m.excluded[pkg] = true
		}
		return nil
	case "replace":
		return m.replace(args)
	case "retract":
		if len(args) == 1 && moduleVersion.MatchString(manifestValue(args[0])) ||
			len(args) == 5 && args[0] == "[" && moduleVersion.MatchString(manifestValue(args[1])) &&
				args[2] == "," && moduleVersion.MatchString(manifestValue(args[3])) && args[4] == "]" {
			return nil
		}
	case "godebug":
		if len(args) == 1 && strings.Contains(args[0], "=") && !strings.ContainsAny(args[0], "\"'`,") {
			return nil
		}
	case "tool", "ignore":
		if len(args) == 1 && manifestValue(args[0]) != "" &&
			(strings.HasPrefix(args[0], "\"") || !strings.ContainsAny(args[0], "()[]{},")) {
			return nil
		}
	}
	return fmt.Errorf("invalid %q directive", directive)
}

func versionedPackage(args []string) (Package, error) {
	if len(args) != 2 || !validModulePath(manifestValue(args[0])) {
		return Package{}, fmt.Errorf("expected a module path and version, got %q", args)
	}
	matches := moduleVersion.FindStringSubmatch(manifestValue(args[1]))
	if matches == nil || !validPrerelease(matches[4]) {
		return Package{}, fmt.Errorf("cannot resolve version %q for %s", args[1], args[0])
	}
	version := "v" + matches[1]
	for _, part := range matches[2:4] {
		if part == "" {
			part = "0"
		}
		version += "." + part
	}
	version += matches[4]
	if matches[5] == "+incompatible" {
		version += matches[5]
	}
	return Package{Name: manifestValue(args[0]), Version: version}, nil
}

func validPrerelease(s string) bool {
	for _, part := range strings.Split(strings.TrimPrefix(s, "-"), ".") {
		if len(part) > 1 && part[0] == '0' && strings.Trim(part, "0123456789") == "" {
			return false
		}
	}
	return true
}

func (m *manifest) replace(args []string) error {
	arrow := 1
	if len(args) >= 3 && args[2] == "=>" {
		arrow = 2
	}
	if len(args) < arrow+2 || len(args) > arrow+3 || args[arrow] != "=>" || !validModulePath(manifestValue(args[0])) {
		return fmt.Errorf("incomplete coverage: invalid replace directive %q", args)
	}
	old := Package{Name: manifestValue(args[0])}
	if arrow == 2 {
		var err error
		old, err = versionedPackage(args[:arrow])
		if err != nil {
			return fmt.Errorf("incomplete coverage: replace: %w", err)
		}
	}
	target := args[arrow+1:]
	replacement := Package{Name: manifestValue(target[0])}
	if len(target) == 2 {
		var err error
		replacement, err = versionedPackage(target)
		if err != nil {
			return fmt.Errorf("incomplete coverage: replace: %w", err)
		}
	} else if name := replacement.Name; !filepath.IsAbs(name) && name != "." && name != ".." &&
		!strings.HasPrefix(name, "./") && !strings.HasPrefix(name, "../") {
		return fmt.Errorf("incomplete coverage: missing replacement version or local path for %s", old.Name)
	}
	if previous, ok := m.replacements[old]; ok && previous != replacement {
		return fmt.Errorf("incomplete coverage: conflicting replacements for %s", old.Name)
	}
	m.replacements[old] = replacement
	return nil
}

func (m *manifest) packages() ([]Package, error) {
	var packages []Package
	selected := make(map[string]string)
	seen := make(map[Package]bool)
	for _, pkg := range m.required {
		if previous, ok := selected[pkg.Name]; ok && previous != pkg.Version {
			return nil, fmt.Errorf("incomplete coverage: conflicting required versions for %s", pkg.Name)
		}
		selected[pkg.Name] = pkg.Version
		if m.excluded[pkg] {
			return nil, fmt.Errorf("incomplete coverage: selected version %s@%s is excluded", pkg.Name, pkg.Version)
		}
		replacement, ok := m.replacements[pkg]
		if !ok {
			replacement, ok = m.replacements[Package{Name: pkg.Name}]
		}
		if ok {
			if replacement.Version == "" {
				return nil, fmt.Errorf("incomplete coverage: %s has an unversioned local replacement %q", pkg.Name, replacement.Name)
			}
			pkg = replacement
		}
		if !seen[pkg] {
			packages = append(packages, pkg)
			seen[pkg] = true
		}
	}
	return packages, nil
}

// ResolveGoSum returns goModPackages unchanged.
//
// Deprecated: go.sum records checksums, not selected versions.
func ResolveGoSum(goModPackages []Package, _ string) []Package {
	return goModPackages
}

// AutoDetect finds go.mod (and go.sum) starting from dir, walking up to root.
func AutoDetect(dir string) (goModPath, goSumPath string, err error) {
	if err := validateDir(dir); err != nil {
		return "", "", err
	}
	d, err := filepath.Abs(dir)
	if err != nil {
		return "", "", err
	}
	for {
		candidate := filepath.Join(d, "go.mod")
		if info, e := os.Lstat(candidate); e == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return "", "", fmt.Errorf("%w: %s", safefile.ErrSymlink, candidate)
			}
			if !info.Mode().IsRegular() {
				return "", "", fmt.Errorf("%w: %s", safefile.ErrNotRegular, candidate)
			}
			return candidate, filepath.Join(d, "go.sum"), nil
		} else if !errors.Is(e, os.ErrNotExist) {
			return "", "", e
		}
		parent := filepath.Dir(d)
		if parent == d {
			break
		}
		d = parent
	}
	return "", "", fmt.Errorf("go.mod not found in %s or any parent directory", dir)
}

func validateDir(dir string) error {
	info, err := safefile.CheckNotSymlink(dir)
	if err != nil {
		return fmt.Errorf("scan directory %q: %w", dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("scan directory %q: not a directory", dir)
	}
	return nil
}
