package pkgref

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	maxManifest = 1 << 20
	maxParents  = 32
)

// Declared reports whether the project already uses the package: a dependency
// file from dir up to the repository root names it, or a program to run is
// already installed there. Lockfiles are not used, because editing one is not a
// protected write.
func Declared(dir string, r Ref) bool {
	if r.Direct || !filepath.IsAbs(dir) {
		return false
	}
	for range maxParents {
		if declaredIn(dir, r) {
			return true
		}
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
	return false
}

func declaredIn(dir string, r Ref) bool {
	switch r.Ecosystem {
	case NPM:
		if r.Runs && !strings.Contains(r.Name, "/") {
			if _, err := os.Stat(filepath.Join(dir, "node_modules", ".bin", r.Name)); err == nil {
				return true
			}
		}
		var p struct {
			Name     string                     `json:"name"`
			Deps     map[string]json.RawMessage `json:"dependencies"`
			Dev      map[string]json.RawMessage `json:"devDependencies"`
			Optional map[string]json.RawMessage `json:"optionalDependencies"`
			Peer     map[string]json.RawMessage `json:"peerDependencies"`
		}
		if json.Unmarshal(manifest(dir, "package.json"), &p) != nil {
			return false
		}
		for _, m := range []map[string]json.RawMessage{p.Deps, p.Dev, p.Optional, p.Peer} {
			if _, ok := m[r.Name]; ok {
				return true
			}
		}
	case PyPI:
		files, _ := filepath.Glob(filepath.Join(dir, "requirements*.txt"))
		if len(files) > 16 {
			files = files[:16]
		}
		for _, f := range files {
			for _, line := range strings.Split(string(manifest(dir, filepath.Base(f))), "\n") {
				if n := pyName(strings.TrimSpace(line)); n != "" && n == r.Name {
					return true
				}
			}
		}
		for _, f := range []string{"pyproject.toml", "Pipfile"} {
			for _, n := range tomlDependencies(string(manifest(dir, f))) {
				if pyName(n) == r.Name {
					return true
				}
			}
		}
	case Go:
		for _, line := range strings.Split(string(manifest(dir, "go.mod")), "\n") {
			f := strings.Fields(strings.TrimSpace(line))
			if len(f) > 1 && (f[0] == "require" || f[0] == "module" || f[0] == "tool") {
				f = f[1:]
			}
			if len(f) > 0 && strings.Contains(f[0], ".") && (r.Name == f[0] || strings.HasPrefix(r.Name, f[0]+"/")) {
				return true
			}
		}
	case Cargo:
		for _, n := range tomlDependencies(string(manifest(dir, "Cargo.toml"))) {
			if strings.ReplaceAll(strings.ToLower(n), "_", "-") == r.Name {
				return true
			}
		}
	}
	return false
}

// manifest reads a bounded regular file. Pipes and devices could block a hook.
func manifest(dir, name string) []byte {
	p := filepath.Join(dir, name)
	if i, err := os.Stat(p); err != nil || !i.Mode().IsRegular() || i.Size() > maxManifest {
		return nil
	}
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, maxManifest))
	return b
}

var tomlString = regexp.MustCompile(`"([^"\\]*)"|'([^']*)'`)

// tomlDependencies lists names from the dependency tables of pyproject.toml,
// Pipfile and Cargo.toml. It is a line scanner, not a TOML parser: a layout it
// does not know leads to an extra ask, not to a missed package.
func tomlDependencies(s string) []string {
	var out []string
	section, array := "", false
	quoted := func(line string) {
		for _, m := range tomlString.FindAllStringSubmatch(line, -1) {
			out = append(out, m[1]+m[2])
		}
	}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if array {
			quoted(line)
			array = !strings.HasPrefix(line, "]") && !strings.HasSuffix(line, "]")
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.Trim(line, "[] ")
			// [dependencies.serde] declares serde by itself.
			if i := strings.LastIndex(section, "dependencies."); i >= 0 && !strings.HasPrefix(section, "project.") && !strings.HasPrefix(section, "tool.") {
				out = append(out, strings.Trim(section[i+len("dependencies."):], `"'`))
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, value = strings.Trim(strings.TrimSpace(key), `"'`), strings.TrimSpace(value)
		lists := section == "project" && key == "dependencies" || section == "project.optional-dependencies" ||
			section == "dependency-groups" || section == "tool.uv" && key == "dev-dependencies"
		switch {
		case lists:
			quoted(value)
			array = strings.HasPrefix(value, "[") && !strings.HasSuffix(value, "]")
		case section == "packages" || section == "dev-packages" || strings.HasSuffix(section, "dependencies"):
			out = append(out, key)
		}
	}
	return out
}
