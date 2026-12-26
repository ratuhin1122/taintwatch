package rules

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/ratuhin1122/taintwatch/internal/pkgref"
	"github.com/ratuhin1122/taintwatch/internal/shellparse"
)

var printablePackage = regexp.MustCompile(`^[A-Za-z0-9@._/-]{1,100}$`)

// untrustedPackage asks before a package manager downloads something that is
// neither declared by the project nor widely used, or that names its own source.
func untrustedPackage(in Input) []string {
	dirs := []string{in.CWD}
	for _, c := range in.Shell.Commands {
		if dir, ok := changedDir(c); ok {
			if !filepath.IsAbs(dir) {
				dir = filepath.Join(dirs[len(dirs)-1], dir)
			}
			dirs = append(dirs, dir)
			continue
		}
		p := pkgref.Parse(c)
		for _, r := range p.Registries {
			if h := shellparse.Host(r); strings.Contains(r, "://") && !slices.ContainsFunc(in.Policy.AllowedHosts, func(a string) bool { return strings.EqualFold(strings.TrimSuffix(a, "."), h) }) {
				return []string{"package registry " + safeHost(h)}
			}
		}
		for _, r := range p.Refs {
			// Any directory entered so far may hold the dependency file.
			if pkgref.WellKnown(r) || slices.ContainsFunc(dirs, func(d string) bool { return pkgref.Declared(d, r) }) {
				continue
			}
			evidence := "package from a direct source"
			if !r.Direct {
				evidence = "unlisted package"
				if printablePackage.MatchString(r.Name) {
					evidence = "package " + r.Name
				}
			}
			for i := len(in.Session.TaintEvents) - 1; i >= 0; i-- {
				if e := in.Session.TaintEvents[i]; slices.Contains(e.Packages, r.Name) {
					return []string{evidence, "named in untrusted content from " + safeTool(e.Tool)}
				}
			}
			return []string{evidence}
		}
	}
	return nil
}

func safeTool(s string) string {
	if printablePackage.MatchString(s) {
		return s
	}
	return "an earlier tool"
}
