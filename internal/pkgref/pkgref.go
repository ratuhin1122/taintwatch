// Package pkgref finds the packages a command would download and run or install.
// It reads command words and project files only; it never contacts a registry.
package pkgref

import (
	"path"
	"regexp"
	"strings"

	"github.com/ratuhin1122/taintwatch/internal/shellparse"
)

const (
	NPM   = "npm"
	PyPI  = "pypi"
	Go    = "go"
	Cargo = "cargo"
)

// Ref is one package operand. Direct means the operand names its own download
// source (URL, git repository or alias), so the package name proves nothing.
type Ref struct {
	Ecosystem, Name string
	Direct          bool
	// Runs is set when the command executes a binary of that name, which a local
	// installation satisfies without a download.
	Runs bool
}

// Command describes what one package manager invocation downloads.
type Command struct {
	Refs       []Ref
	Registries []string // explicit registry or index locations
}

// spec describes how a subcommand treats its words.
type spec struct {
	eco      string
	first    bool   // only the first operand is a package; the rest are its arguments
	runs     bool   // the operand is also a binary name
	prefix   string // npm create X downloads create-X
	valued   string // options that take a value
	packages string // options whose value is a package
	registry string // options whose value is a registry
	direct   string // options whose value is a download source
}

const (
	npmValued = "--prefix -C --workspace -w --tag --save-prefix --cache --loglevel --omit --include --otp --userconfig --globalconfig --dir --filter -F --cwd --call -c --node-options --script-shell"
	pyValued  = "-r --requirement -c --constraint -t --target --python -p --python-version --platform --prefix --root --src --cache-dir --proxy --trusted-host --only-binary --no-binary --implementation --abi --progress-bar --log --timeout --retries --cert --client-cert --group -G --extra -E --optional --directory --project --tag --branch --rev --script --suffix --pip-args --with-requirements --env-file --upgrade-package -P --exclude-newer --index-strategy --keyring-provider --source --bounds --config-setting -C --config-settings --report --constraints --overrides --build-constraints"
	pyIndex   = "-i --index-url --extra-index-url --index --default-index -f --find-links"
)

var (
	npmAdd  = spec{eco: NPM, valued: npmValued, registry: "--registry"}
	npmRun  = spec{eco: NPM, first: true, runs: true, valued: npmValued, packages: "-p --package", registry: "--registry"}
	npmInit = spec{eco: NPM, first: true, prefix: "create-", valued: npmValued, registry: "--registry"}
	pyAdd   = spec{eco: PyPI, valued: pyValued, packages: "--with", registry: pyIndex, direct: "-e --editable --git --url"}
	pyRun   = spec{eco: PyPI, first: true, valued: pyValued, packages: "--from --spec --with -w", registry: pyIndex}
	goSpec  = spec{eco: Go, valued: "-C -o -p -tags -ldflags -gcflags -asmflags -mod -modfile -overlay -pkgdir -toolexec -buildmode -compiler"}
	goRun   = spec{eco: Go, first: true, valued: goSpec.valued + " -exec"}
	crate   = spec{eco: Cargo, valued: "--version --vers --path --features -F --root --registry --branch --tag --rev --bin --example --target --target-dir --manifest-path -p --package --rename --profile -j --jobs --color --config -Z", registry: "--index", direct: "--git"}
)

var pipName = regexp.MustCompile(`^pip[0-9.]*$`)
var pythonName = regexp.MustCompile(`^(?:python|py|pypy)[0-9.]*$`)

// Parse returns the packages named by one command. Unresolved words are left to
// the shell uncertainty rule.
func Parse(c shellparse.Command) Command {
	name, args := strings.TrimSuffix(c.Name, ".cmd"), c.Args
	if pythonName.MatchString(name) {
		for i, a := range args {
			if a == "-m" && i+1 < len(args) {
				name, args = args[i+1], args[i+2:]
				break
			}
			if !strings.HasPrefix(a, "-") || a == "-c" {
				return Command{}
			}
		}
	}
	// sub returns the next non-option word and what follows it.
	sub := func(args []string, valued string) (string, []string) {
		for i := 0; i < len(args); i++ {
			if strings.HasPrefix(args[i], "-") {
				if has(valued, args[i]) {
					i++
				}
				continue
			}
			// Keep options given before the subcommand, such as --registry.
			return args[i], append(append([]string{}, args[:i]...), args[i+1:]...)
		}
		return "", nil
	}
	switch {
	case name == "npx" || name == "pnpx" || name == "bunx":
		return npmRun.parse(args)
	case name == "npm" || name == "pnpm" || name == "yarn" || name == "bun":
		s, rest := sub(args, npmValued+" --registry")
		if s == "global" {
			s, rest = sub(rest, npmValued)
		}
		switch s {
		case "add", "install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "install-test", "it", "a":
			return npmAdd.parse(rest)
		case "exec", "x", "dlx":
			if s == "exec" && name != "npm" {
				return Command{} // pnpm exec and yarn exec run local programs only
			}
			return npmRun.parse(rest)
		case "init", "create", "innit":
			return npmInit.parse(rest)
		}
	case pipName.MatchString(name):
		if s, rest := sub(args, pyValued+" "+pyIndex); s == "install" || s == "download" || s == "wheel" {
			return pyAdd.parse(rest)
		}
	case name == "uvx":
		return pyRun.parse(args)
	case name == "pipx":
		switch s, rest := sub(args, pyValued); s {
		case "install", "inject":
			return pyAdd.parse(rest)
		case "run":
			return pyRun.parse(rest)
		}
	case name == "poetry" || name == "pdm":
		if s, rest := sub(args, pyValued); s == "add" {
			return pyAdd.parse(rest)
		}
	case name == "uv":
		s, rest := sub(args, pyValued+" "+pyIndex)
		switch s {
		case "add":
			return pyAdd.parse(rest)
		case "run":
			// uv run starts a project program; only --with downloads a named package.
			r := pyRun.parse(rest)
			var refs []Ref
			for _, ref := range r.Refs {
				if !ref.Runs {
					refs = append(refs, ref)
				}
			}
			r.Refs = refs
			return r
		case "pip", "tool":
			switch s2, rest2 := sub(rest, pyValued+" "+pyIndex); s2 {
			case "install":
				return pyAdd.parse(rest2)
			case "run":
				return pyRun.parse(rest2)
			}
		}
	case name == "go":
		switch s, rest := sub(args, goSpec.valued); s {
		case "get", "install":
			return goSpec.parse(rest)
		case "run":
			return goRun.parse(rest)
		}
	case name == "cargo":
		if len(args) > 0 && strings.HasPrefix(args[0], "+") {
			args = args[1:]
		}
		if s, rest := sub(args, crate.valued); s == "install" || s == "add" || s == "binstall" {
			return crate.parse(rest)
		}
	}
	return Command{}
}

func has(list, s string) bool { return strings.Contains(" "+list+" ", " "+s+" ") }

func (s spec) parse(args []string) (c Command) {
	var operands []string
	named, options := false, true
	take := func(option, v string) {
		switch {
		case has(s.packages, option):
			named = true
			for _, p := range strings.Split(v, ",") {
				c.add(s.ref(p, ""))
			}
		case has(s.registry, option):
			c.Registries = append(c.Registries, v)
		case has(s.direct, option):
			if remote(v) {
				c.add(Ref{Ecosystem: s.eco, Name: v, Direct: true})
			}
		case (option == "-r" || option == "--requirement") && remote(v):
			c.add(Ref{Ecosystem: s.eco, Name: v, Direct: true})
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if options && a == "--" {
			options = false
			continue
		}
		if options && strings.HasPrefix(a, "-") && a != "-" {
			if o, v, ok := strings.Cut(a, "="); ok {
				take(o, v)
			} else if has(s.valued+" "+s.packages+" "+s.registry+" "+s.direct, a) {
				if i++; i < len(args) {
					take(a, args[i])
				}
			}
			continue
		}
		operands = append(operands, a)
		if s.first {
			break // later words belong to the package's own program
		}
	}
	if s.first && len(operands) > 0 {
		// With --package or --from, the operand is only a program inside it.
		if named && !has(s.packages, "--with") {
			return c
		}
		r := s.ref(operands[0], s.prefix)
		r.Runs = s.runs || s.eco == PyPI
		if s.eco == PyPI && hasOption(args, "--from", "--spec") {
			return c
		}
		c.add(r)
		return c
	}
	for _, o := range operands {
		c.add(s.ref(o, ""))
	}
	return c
}

func hasOption(args []string, names ...string) bool {
	for _, a := range args {
		o, _, _ := strings.Cut(a, "=")
		for _, n := range names {
			if o == n {
				return true
			}
		}
	}
	return false
}

func (c *Command) add(r Ref) {
	if r.Name != "" && !strings.Contains(r.Name, shellparse.Unresolved) {
		c.Refs = append(c.Refs, r)
	}
}

func remote(s string) bool {
	l := strings.ToLower(s)
	if strings.HasPrefix(l, "file:") {
		return false
	}
	return strings.Contains(l, "://") || strings.HasPrefix(l, "git+") || strings.HasPrefix(l, "git@") ||
		strings.HasPrefix(l, "github:") || strings.HasPrefix(l, "gitlab:") || strings.HasPrefix(l, "bitbucket:") || strings.HasPrefix(l, "gist:")
}

func local(s string) bool {
	for _, p := range []string{".", "/", "~", "file:", "link:", "portal:", "workspace:"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// ref returns an empty Ref for local paths.
func (s spec) ref(o, prefix string) Ref {
	o = strings.TrimSpace(o)
	r := Ref{Ecosystem: s.eco}
	if o == "" || local(o) {
		return Ref{}
	}
	if remote(o) {
		r.Name, r.Direct = o, true
		return r
	}
	switch s.eco {
	case NPM:
		name, version := o, ""
		if i := strings.LastIndex(o, "@"); i > 0 {
			name, version = o[:i], o[i+1:]
		}
		// react@npm:other installs "other" under a trusted-looking name.
		if i := strings.Index(o, "@npm:"); i > 0 || strings.HasPrefix(o, "npm:") {
			r.Name, r.Direct = o, true
			return r
		}
		if local(version) || strings.HasSuffix(name, ".tgz") || strings.HasSuffix(name, ".tar.gz") {
			return Ref{}
		}
		if !strings.HasPrefix(name, "@") && strings.Contains(name, "/") {
			r.Name, r.Direct = o, true // GitHub user/repo shorthand
			return r
		}
		if prefix != "" {
			scope, base, scoped := strings.Cut(name, "/")
			switch {
			case scoped:
				name = scope + "/" + prefix + base
			case strings.HasPrefix(name, "@"):
				name += "/" + strings.TrimSuffix(prefix, "-")
			default:
				name = prefix + name
			}
		}
		r.Name = strings.ToLower(name)
	case PyPI:
		if strings.Contains(o, "/") || strings.HasSuffix(o, ".whl") || strings.HasSuffix(o, ".tar.gz") || strings.HasSuffix(o, ".zip") {
			return Ref{}
		}
		r.Name = pyName(o)
	case Go:
		name, _, _ := strings.Cut(o, "@")
		host, _, _ := strings.Cut(name, "/")
		if !strings.Contains(host, ".") || strings.HasSuffix(name, ".go") {
			return Ref{} // standard library, local package or file
		}
		r.Name = path.Clean(name)
	case Cargo:
		name, _, _ := strings.Cut(o, "@")
		r.Name = strings.ReplaceAll(strings.ToLower(name), "_", "-")
	}
	return r
}

var pyEnd = regexp.MustCompile(`[\[<>=!~;@\s(]`)
var pySeparators = regexp.MustCompile(`[-_.]+`)

// pyName applies the PyPI name normalization after removing extras and versions.
func pyName(s string) string {
	s = strings.TrimSpace(s)
	if i := pyEnd.FindStringIndex(s); i != nil {
		s = s[:i[0]]
	}
	return pySeparators.ReplaceAllString(strings.ToLower(s), "-")
}

var mention = regexp.MustCompile("(?i)\\b(?:npx|pnpx|bunx|uvx|(?:npm|pnpm|yarn|bun|pip[0-9.]*|pipx|uv|poetry|pdm|go|cargo)[ \t]+[a-z])[^\r\n`|;&<>\"]{0,200}")

// MaxMentions bounds the names kept for one untrusted result.
const MaxMentions = 16

// Mentions only add detail to a reason, so a prefix is enough.
const maxMentionText = 128 << 10

// Mentioned returns the packages named by install or run commands in text.
func Mentioned(text string) []string {
	if len(text) > maxMentionText {
		text = text[:maxMentionText]
	}
	out := []string{}
	seen := map[string]bool{}
	for _, m := range mention.FindAllString(text, 256) {
		words := strings.Fields(m)
		for i, w := range words {
			words[i] = strings.Trim(w, "'*()")
		}
		// Prose around a command must not become packages: stop at a sentence end.
		for i, w := range words {
			if i > 0 && strings.ContainsAny(w[max(0, len(w)-1):], ".,:") {
				words[i] = strings.TrimRight(w, ".,:")
				words = words[:i+1]
				break
			}
		}
		for _, r := range Parse(shellparse.Command{Name: strings.ToLower(words[0]), Args: words[1:]}).Refs {
			if len(r.Name) > 214 || seen[r.Name] {
				continue
			}
			if len(out) == MaxMentions {
				return out
			}
			seen[r.Name] = true
			out = append(out, r.Name)
		}
	}
	return out
}
