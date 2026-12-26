package shellparse

import (
	"bytes"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Command is a literal approximation; Dynamic means expansions remain unresolved.
type Command struct {
	Executable string
	Name       string
	Args       []string
	Dynamic    bool
}
type Redirect struct {
	Operator, Path, Heredoc string
	Read, Write, Dynamic    bool
}
type Network struct {
	Command       string
	Hosts         []string
	LowConfidence bool
}

// Result retains structural facts without executing expansions or reading scripts.
type Result struct {
	// AST is the parsed root; consumers must treat it as read-only. Flattened
	// commands remain useful for extraction, but cannot establish data flow.
	AST                                           *syntax.File
	Commands                                      []Command
	Redirections                                  []Redirect
	Reads, Writes, URLs, Hosts                    []string
	Networks                                      []Network
	Operators                                     []string
	Pipelines, Substitutions, Subshells, Heredocs int
	Unparseable, Uncertain                        bool
}

// Parse bounds input and converts every parser failure into a conservative result.
func Parse(source string) (r Result) {
	return parse(source, 0)
}
func parse(source string, depth int) (r Result) {
	defer func() {
		if recover() != nil {
			r = Result{Unparseable: true, Uncertain: true}
		}
	}()
	if len(source) > 64<<10 || depth > 8 {
		return Result{Unparseable: true, Uncertain: true}
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(source), "")
	if err != nil {
		return Result{Unparseable: true, Uncertain: true}
	}
	r.AST = f
	syntax.Walk(f, func(n syntax.Node) bool {
		switch v := n.(type) {
		case *syntax.CallExpr:
			for _, a := range v.Assigns {
				if a.Name != nil && a.Name.Value == "CLAUDE_PLUGIN_ROOT" {
					r.Uncertain = true
				}
			}
			if len(v.Args) == 0 {
				return true
			}
			words := make([]string, len(v.Args))
			dynamic := false
			for i, w := range v.Args {
				s, ok := literal(w)
				if !ok && i == 1 && len(v.Args) >= 3 && len(v.Assigns) == 0 {
					name, _ := literal(v.Args[0])
					sub, _ := literal(v.Args[2])
					if containsName(path.Base(name), "sh", "bash", "dash", "zsh") && containsName(sub, "status", "explain", "version", "doctor") {
						var b bytes.Buffer
						_ = syntax.NewPrinter().Print(&b, w)
						if b.String() == `"${CLAUDE_PLUGIN_ROOT}/bin/taintwatch-launcher"` && os.Getenv("CLAUDE_PLUGIN_ROOT") != "" {
							s = os.Getenv("CLAUDE_PLUGIN_ROOT") + "/bin/taintwatch-launcher"
							ok = true
						}
					}
				}
				ok = ok && !unresolvedGlob(w)
				words[i] = s
				dynamic = dynamic || !ok
			}
			if len(words) == 1 && words[0] == "exec" {
				return true // Redirections only (exec 2>&1); no program is run.
			}
			dynamic = dynamic || uncertainWrapper(words)
			// Preserve uncertainty instead of treating unsupported wrapper options
			// as a literal executable name.
			for _, a := range words {
				if a == "-S" || a == "--split-string" || strings.HasPrefix(a, "--split-string=") {
					dynamic = true
				}
			}
			words = Unwrap(words)
			if len(words) == 0 {
				r.Uncertain = true
				return true
			}
			c := Command{Name: path.Base(words[0]), Args: words[1:], Dynamic: dynamic, Executable: words[0]}
			for _, a := range c.Args {
				if strings.HasPrefix(a, "CLAUDE_PLUGIN_ROOT=") {
					r.Uncertain = true
				}
			}
			r.Commands = append(r.Commands, c)
			r.Uncertain = r.Uncertain || dynamic
			r.extract(c)
			if containsName(c.Name, "bash", "sh", "dash", "zsh") {
				found := false
				for i, a := range c.Args {
					if strings.HasPrefix(a, "-") && strings.Contains(a, "c") && i+1 < len(c.Args) {
						// Expansions are not literal shell source. Re-parsing the
						// <dynamic> placeholder creates a false syntax failure.
						index := len(v.Args) - len(words) + i + 2
						if code, ok := literal(v.Args[index]); ok {
							r.merge(parse(code, depth+1))
						} else {
							r.Uncertain = true
						}
						found = true
						break
					}
				}
				if !found && !readOnlyLauncher(c) {
					r.Uncertain = true
				}
			}
			if SwitchUser(c.Name) {
				// The script stays unresolved when any part of it is an expansion.
				i, prefix := SwitchUserCode(c.Args)
				if i < 0 {
					r.Uncertain = true
				} else if code, ok := literal(v.Args[len(v.Args)-len(words)+i+1]); ok {
					r.merge(parse(strings.TrimPrefix(code, prefix), depth+1))
				} else {
					r.Uncertain = true
				}
			}
			if c.Name == "eval" {
				r.Uncertain = true
				if !dynamic {
					r.merge(parse(strings.Join(c.Args, " "), depth+1))
				}
			}
		case *syntax.Redirect:
			p, ok := literal(v.Word)
			op := v.Op.String()
			d := Redirect{Operator: op, Path: p, Dynamic: !ok}
			switch op {
			case "<":
				d.Read = true
			case ">", ">>", ">|", "&>", "&>>":
				d.Write = true
			case "<>":
				d.Read = true
				d.Write = true
			case ">&":
				if _, err := strconv.Atoi(p); err != nil && p != "-" {
					d.Write = true
				}
			}
			if v.Hdoc != nil {
				r.Heredocs++
				var b bytes.Buffer
				_ = syntax.NewPrinter().Print(&b, v.Hdoc)
				d.Heredoc = b.String()
			}
			r.Redirections = append(r.Redirections, d)
			r.Uncertain = r.Uncertain || !ok
			if d.Read {
				r.Reads = append(r.Reads, p)
			}
			if d.Write {
				r.Writes = append(r.Writes, p)
			}
		case *syntax.BinaryCmd:
			op := v.Op.String()
			r.Operators = append(r.Operators, op)
			if op == "|" || op == "|&" {
				r.Pipelines++
				if c, ok := xargsCommand(v); ok {
					r.Commands = append(r.Commands, c)
					r.extract(c)
				}
			}
		case *syntax.Stmt:
			if v.Semicolon.IsValid() {
				r.Operators = append(r.Operators, ";")
			}
		case *syntax.CmdSubst:
			r.Substitutions++
		case *syntax.Subshell:
			r.Subshells++
		case *syntax.FuncDecl:
			r.Uncertain = true
		}
		return true
	})
	return r
}

// xargsCommand joins literal echo/printf output with the xargs command that
// consumes it. Other producers (find, cat, ...) have no statically known output.
func xargsCommand(pipe *syntax.BinaryCmd) (Command, bool) {
	left, right := pipe.X, pipe.Y
	for {
		b, ok := left.Cmd.(*syntax.BinaryCmd)
		if !ok {
			break
		}
		left = b.Y
	}
	for {
		b, ok := right.Cmd.(*syntax.BinaryCmd)
		if !ok {
			break
		}
		right = b.X
	}
	words := func(s *syntax.Stmt) []string {
		call, ok := s.Cmd.(*syntax.CallExpr)
		if !ok {
			return nil
		}
		var out []string
		for _, w := range call.Args {
			text, _ := literal(w)
			out = append(out, text)
		}
		return out
	}
	source, sink := Unwrap(words(left)), words(right)
	if len(source) < 2 || !containsName(path.Base(source[0]), "echo", "printf") {
		return Command{}, false
	}
	usesXargs := false
	target := Unwrap(sink)
	for _, w := range sink[:len(sink)-len(target)] {
		usesXargs = usesXargs || path.Base(w) == "xargs"
	}
	if !usesXargs || len(target) == 0 {
		return Command{}, false
	}
	text := strings.NewReplacer(`\n`, " ", `\t`, " ", `\0`, " ").Replace(strings.Join(source[1:], " "))
	args := append(append([]string{}, target[1:]...), strings.Fields(text)...)
	return Command{Name: path.Base(target[0]), Args: args, Executable: target[0]}, true
}

// Only unquoted/unescaped metacharacters are expansions. Quoted and
// escaped glob examples in documentation stay literal.
func unresolvedGlob(w *syntax.Word) bool {
	for _, part := range w.Parts {
		if v, ok := part.(*syntax.Lit); ok {
			for i := 0; i < len(v.Value); i++ {
				if v.Value[i] == '\\' {
					i++
					continue
				}
				if strings.ContainsRune("*?[{", rune(v.Value[i])) {
					return true
				}
			}
		}
		if _, ok := part.(*syntax.BraceExp); ok {
			return true
		}
	}
	return false
}
func containsName(s string, names ...string) bool {
	for _, n := range names {
		if n == s {
			return true
		}
	}
	return false
}
func (r *Result) merge(n Result) {
	r.Commands = append(r.Commands, n.Commands...)
	r.Reads = append(r.Reads, n.Reads...)
	r.Writes = append(r.Writes, n.Writes...)
	r.URLs = append(r.URLs, n.URLs...)
	r.Hosts = append(r.Hosts, n.Hosts...)
	r.Networks = append(r.Networks, n.Networks...)
	r.Redirections = append(r.Redirections, n.Redirections...)
	r.Operators = append(r.Operators, n.Operators...)
	r.Pipelines += n.Pipelines
	r.Substitutions += n.Substitutions
	r.Subshells += n.Subshells
	r.Heredocs += n.Heredocs
	r.Uncertain = r.Uncertain || n.Uncertain
	r.Unparseable = r.Unparseable || n.Unparseable
}

func literal(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", false
	}
	return parts(w.Parts, false)
}

// Literal resolves static Bash quoting without performing expansions.
func Literal(w *syntax.Word) (string, bool) { return literal(w) }
func parts(ps []syntax.WordPart, quoted bool) (string, bool) {
	var b strings.Builder
	ok := true
	for _, p := range ps {
		switch v := p.(type) {
		case *syntax.Lit:
			s := v.Value
			for i := 0; i < len(s); i++ {
				if s[i] == '\\' && i+1 < len(s) {
					i++
					if s[i] == '\n' {
						continue
					}
					if quoted && !strings.ContainsRune("$`\"\\", rune(s[i])) {
						b.WriteByte('\\')
					}
					b.WriteByte(s[i])
				} else {
					b.WriteByte(s[i])
				}
			}
		case *syntax.SglQuoted:
			if v.Dollar {
				s, k := ansi(v.Value)
				b.WriteString(s)
				ok = ok && k
			} else {
				b.WriteString(v.Value)
			}
		case *syntax.DblQuoted:
			s, k := parts(v.Parts, true)
			b.WriteString(s)
			ok = ok && k && !v.Dollar
		default:
			ok = false
			// $HOME stays an unresolved expansion, but path rules need its likely
			// value to recognize protected files behind it.
			if home, err := os.UserHomeDir(); err == nil && plainHome(p) {
				b.WriteString(home)
			} else {
				b.WriteString(Unresolved)
			}
		}
	}
	return b.String(), ok
}

// Unresolved marks an expansion whose value is unknown to static analysis.
const Unresolved = "<dynamic>"

func plainHome(p syntax.WordPart) bool {
	v, ok := p.(*syntax.ParamExp)
	return ok && v.Param != nil && v.Param.Value == "HOME" && !v.Excl && !v.Length && !v.Width && v.Index == nil && v.Slice == nil && v.Repl == nil && v.Exp == nil
}

// ansi resolves Bash's literal ANSI-C escapes; unsupported escapes stay uncertain.
func ansi(s string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		i++
		if i >= len(s) {
			return b.String(), false
		}
		switch s[i] {
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 'e', 'E':
			b.WriteByte(27)
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte('\v')
		case '\\', '\'', '"':
			b.WriteByte(s[i])
		case '\n':
		default:
			base, max, start := uint64(8), 3, i
			if s[i] == 'x' {
				base = 16
				max = 2
				start = i + 1
			} else if s[i] == 'u' {
				base = 16
				max = 4
				start = i + 1
			} else if s[i] == 'U' {
				base = 16
				max = 8
				start = i + 1
			} else if s[i] < '0' || s[i] > '7' {
				return b.String(), false
			}
			end := start
			for end < len(s) && end < start+max {
				ch := s[end]
				if !(ch >= '0' && ch <= '7' || base == 16 && (ch >= '8' && ch <= '9' || ch >= 'a' && ch <= 'f' || ch >= 'A' && ch <= 'F')) {
					break
				}
				end++
			}
			if end == start {
				return b.String(), false
			}
			v, e := strconv.ParseUint(s[start:end], int(base), 32)
			if e != nil || v == 0 || v > 0x10ffff {
				return b.String(), false
			}
			if s[i] == 'u' || s[i] == 'U' {
				b.WriteRune(rune(v))
			} else {
				b.WriteByte(byte(v))
			}
			i = end - 1
		}
	}
	return b.String(), true
}

// Unwrap recognizes common command launchers. Unknown option forms stay uncertain
// at the rule layer; no wrapper or argument is ever executed.
func Unwrap(w []string) []string {
	for len(w) > 0 {
		name := path.Base(w[0])
		i := 1
		switch name {
		case "sudo", "doas", "pkexec", "runuser", "env", "command", "builtin", "nohup", "timeout", "xargs", "nice", "exec":
			if name == "runuser" && !runuserCommand(w) {
				return w
			}
			for i < len(w) {
				a := w[i]
				if a == "--" {
					i++
					break
				}
				if strings.HasPrefix(a, "-") {
					i++
					takesValue := (name == "exec" && a == "-a") || (name == "sudo" && containsName(a, "-u", "-g", "-C", "--user", "--group", "--chdir")) || userSwitchValue(name, a) || (name == "env" && containsName(a, "-u", "-C", "--unset", "--chdir")) || (name == "timeout" && containsName(a, "-k", "-s", "--kill-after", "--signal")) || (name == "xargs" && containsName(a, "-n", "-P", "-I", "-s", "--max-args", "--max-procs", "--replace")) || (name == "nice" && containsName(a, "-n", "--adjustment"))
					if takesValue {
						if i < len(w) {
							i++
						}
					}
					continue
				}
				if name == "env" && strings.Contains(a, "=") {
					i++
					continue
				}
				if name == "timeout" {
					i++
					name = "timeout-duration-consumed"
					continue
				}
				break
			}
			w = w[i:]
		default:
			return w
		}
	}
	return w
}

// userSwitchValue reports options of doas, pkexec and runuser that take a value.
func userSwitchValue(name, a string) bool {
	return name == "doas" && containsName(a, "-u", "-C", "-a") || name == "pkexec" && containsName(a, "--user", "-u") || name == "runuser" && containsName(a, "-u", "--user", "-g", "--group", "-G", "--supp-group")
}

// runuserCommand separates "runuser -u USER COMMAND" from the su-like form, whose
// command is a -c string.
func runuserCommand(w []string) bool {
	for _, a := range w[1:] {
		if a == "-u" || a == "--user" || strings.HasPrefix(a, "--user=") {
			return true
		}
		if !strings.HasPrefix(a, "-") {
			return false
		}
	}
	return false
}

// SwitchUser reports whether name starts a shell as another user, like su.
func SwitchUser(name string) bool { return name == "su" || name == "runuser" }

// SwitchUserCode finds the shell source in su or runuser arguments. It returns the
// argument index and the prefix to remove from it, or -1 when a shell is started
// without one. Options may follow the user name.
func SwitchUserCode(args []string) (int, string) {
	for i, a := range args {
		switch {
		case containsName(a, "--command", "--session-command"):
			if i+1 < len(args) {
				return i + 1, ""
			}
		case strings.HasPrefix(a, "--command="):
			return i, "--command="
		case strings.HasPrefix(a, "--session-command="):
			return i, "--session-command="
		case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--"):
			// Short options combine: -lc CODE, -cCODE. Others with a value end the group.
			at := strings.IndexAny(a, "csgGTw")
			if at < 0 || a[at] != 'c' {
				continue
			}
			if at+1 < len(a) {
				return i, a[:at+1]
			}
			if i+1 < len(args) {
				return i + 1, ""
			}
		}
	}
	return -1, ""
}

func uncertainWrapper(w []string) bool {
	for len(w) > 0 {
		name := path.Base(w[0])
		if name == "runuser" && !runuserCommand(w) {
			return false
		}
		if !containsName(name, "sudo", "doas", "pkexec", "runuser", "env", "command", "builtin", "nohup", "timeout", "xargs", "nice", "exec") {
			return false
		}
		i := 1
		for i < len(w) {
			a := w[i]
			if a == "--" {
				i++
				break
			}
			if strings.HasPrefix(a, "-") {
				value := name == "exec" && a == "-a" || name == "sudo" && containsName(a, "-u", "-g", "--user", "--group") || userSwitchValue(name, a) || name == "env" && containsName(a, "-u", "--unset") || name == "timeout" && containsName(a, "-k", "-s", "--kill-after", "--signal") || name == "xargs" && containsName(a, "-n", "-P", "-I", "-s", "--max-args", "--max-procs", "--replace") || name == "nice" && containsName(a, "-n", "--adjustment")
				flag := name == "exec" && containsName(a, "-c", "-l", "-cl", "-lc") || name == "sudo" && containsName(a, "-n", "-E", "-H") || name == "doas" && a == "-n" || name == "pkexec" && containsName(a, "--disable-internal-agent", "--keep-cwd") || name == "env" && containsName(a, "-i", "--ignore-environment") || name == "command" && containsName(a, "-p", "-v", "-V") || name == "xargs" && containsName(a, "-0", "-r", "-t")
				if !value && !flag {
					return true
				}
				i++
				if value {
					i++
				}
				continue
			}
			if name == "env" && strings.Contains(a, "=") {
				i++
				continue
			}
			if name == "timeout" {
				i++
			}
			break
		}
		if i > len(w) {
			return true
		}
		w = w[i:]
	}
	return true
}

// Host extracts URL, scp-style, and SSH target hosts without suffix trust matching.
func Host(s string) string {
	if u, e := url.Parse(s); e == nil && u.Scheme != "" && u.Host != "" {
		return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	}
	if strings.Contains(s, "://") {
		return ""
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	if s == "" || strings.ContainsAny(s, "/\\ <>$\n\r\t") || strings.HasPrefix(s, "-") {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(s, "."))
}
func (r *Result) extract(c Command) {
	network := false
	low := false
	switch c.Name {
	case "curl", "wget", "nc", "ncat", "socat", "ssh", "scp", "rsync", "ftp":
		network = true
		if len(c.Args) == 1 && containsName(c.Args[0], "--version", "--help") {
			network = false
		}
	case "git":
		for _, a := range c.Args {
			if a == "push" || a == "fetch" || a == "clone" || a == "pull" {
				network = true
			}
		}
	case "pip", "pip3", "npm", "go":
		for _, a := range c.Args {
			if strings.Contains(a, "://") {
				network = true
			}
		}
	case "python", "python3", "node":
		s := strings.Join(c.Args, " ")
		for _, lib := range []string{"requests", "urllib", "http", "socket", "fetch(", "net."} {
			if strings.Contains(s, lib) {
				network = true
				low = true
			}
		}
	}
	if c.Name == "curl" || c.Name == "wget" {
		r.Reads = append(r.Reads, uploads(c.Name, c.Args)...)
	}
	var hosts, bare []string
	var data map[int]bool
	if c.Name == "curl" && !c.Dynamic {
		data, bare = curlOperands(c.Args)
	}
	for i, a := range c.Args {
		if c.Name == "curl" || c.Name == "wget" {
			if strings.HasPrefix(a, "@") {
				r.Reads = append(r.Reads, a[1:])
			}
			if i := strings.Index(a, "=@"); i >= 0 {
				r.Reads = append(r.Reads, formFiles(a[i+2:])...)
			}
			if i := strings.Index(a, "=<"); i >= 0 {
				r.Reads = append(r.Reads, formFiles(a[i+2:])...)
			}
		}
		candidate := a
		if _, v, ok := strings.Cut(a, "="); ok && strings.Contains(v, "://") {
			candidate = v
		}
		if strings.Contains(candidate, "://") {
			r.URLs = append(r.URLs, candidate)
			if h := Host(candidate); h != "" {
				hosts = append(hosts, h)
			}
		} else if network && !data[i] && !strings.HasPrefix(candidate, "-") {
			if _, err := strconv.Atoi(candidate); err == nil {
				continue
			}
			if c.Name == "ssh" || c.Name == "scp" || c.Name == "rsync" || c.Name == "nc" || c.Name == "ncat" || c.Name == "ftp" || c.Name == "socat" || strings.Contains(candidate, "@") {
				if h := Host(candidate); h != "" {
					hosts = append(hosts, h)
				}
			}
		}
	}
	// Without a URL the destination stays unresolved, which asks.
	if len(hosts) > 0 {
		hosts = append(hosts, bare...)
	}
	if network {
		r.Networks = append(r.Networks, Network{Command: c.Name, Hosts: hosts, LowConfidence: low})
		r.Hosts = append(r.Hosts, hosts...)
	}
	if c.Name == "sed" || c.Name == "perl" || c.Name == "awk" {
		inplace := false
		for i, a := range c.Args {
			if strings.HasPrefix(a, "-i") && (c.Name != "awk" || i+1 < len(c.Args) && c.Args[i+1] == "inplace") || strings.HasPrefix(a, "--in-place") {
				inplace = true
			}
		}
		if inplace {
			for _, a := range c.Args {
				if !strings.HasPrefix(a, "-") {
					r.Writes = append(r.Writes, a)
				}
			}
		}
	}
	// Literal operands are candidates, not a claim about actual filesystem access.
	switch c.Name {
	case "rg", "grep":
		pattern := false
		for i := 0; i < len(c.Args); i++ {
			a := c.Args[i]
			if containsName(a, "-e", "--regexp", "-f", "--file") {
				pattern = true
				i++
				if i < len(c.Args) && containsName(a, "-f", "--file") {
					r.Reads = append(r.Reads, c.Args[i])
				}
				continue
			}
			if containsName(a, "-g", "--glob", "-t", "--type", "-A", "-B", "-C", "--max-count", "-m") {
				i++
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			if !pattern {
				pattern = true
				continue
			}
			r.Reads = append(r.Reads, a)
		}
	case "cat", "head", "tail", "less", "more", "sed", "awk", "cp", "mv", "tar", "source", ".", "base64", "xxd":
		for _, a := range c.Args {
			if !strings.HasPrefix(a, "-") {
				r.Reads = append(r.Reads, a)
			}
		}
	}
	switch c.Name {
	case "tee", "touch", "truncate", "rm", "cp", "mv", "install", "ln":
		for _, a := range c.Args {
			if !strings.HasPrefix(a, "-") {
				r.Writes = append(r.Writes, a)
			}
		}
	}
}

// curlOperands returns the indexes of request-body and header values, whose @
// marks a file or text rather than user@host, and the hosts of operands without
// a scheme. It reports nothing when an option is unknown, because that option may
// consume the next argument and turn an apparent value into a destination.
func curlOperands(args []string) (map[int]bool, []string) {
	data := map[int]bool{}
	var hosts []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "://") {
				host, _, _ := strings.Cut(a, "/")
				if h := Host(host); h != "" {
					hosts = append(hosts, h)
				}
			}
			continue
		}
		if strings.HasPrefix(a, "--") {
			switch {
			case containsName(a, "--data", "--data-ascii", "--data-binary", "--data-raw", "--data-urlencode", "--json", "--form", "--form-string", "--header"):
				i++
				data[i] = true
			case containsName(a, "--request", "--output", "--user-agent", "--max-time", "--connect-timeout", "--retry", "--write-out"):
				i++
			case containsName(a, "--silent", "--show-error", "--fail", "--location", "--insecure", "--compressed", "--verbose", "--include", "--head", "--get"):
			default:
				return nil, nil
			}
			continue
		}
		option := strings.TrimLeft(a[1:], curlFlags)
		if option == "" && a != "-" {
			continue
		}
		if option == "" || !strings.Contains("dFHXoAmw", option[:1]) {
			return nil, nil
		}
		if len(option) == 1 {
			i++
			data[i] = strings.Contains("dFH", option)
		}
	}
	return data, hosts
}

// curlFlags are the short options that take no value.
const curlFlags = "#0123456789aBfgGiIjklLMnNOpqRsSvZ"

// formFiles returns the files in a curl form value such as "a.txt",b.txt;type=x,
// and the value itself because a file name can contain those separators.
func formFiles(v string) []string {
	files := []string{v}
	list, _, _ := strings.Cut(v, ";")
	for _, f := range strings.Split(list, ",") {
		if f = strings.Trim(f, `"`); f != "" && f != v {
			files = append(files, f)
		}
	}
	return files
}

// uploads lists files that curl or wget options send without an @ marker.
func uploads(name string, args []string) []string {
	var files []string
	for i, a := range args {
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		options := []string{"--post-file", "--body-file"}
		if name == "curl" {
			options = []string{"--upload-file"}
		}
		for _, option := range options {
			if a == option {
				files = append(files, next)
			} else if v, ok := strings.CutPrefix(a, option+"="); ok {
				files = append(files, v)
			}
		}
		// --data-urlencode name@file sends the file; name=text@x is literal.
		if name == "curl" && a == "--data-urlencode" {
			if field, file, ok := strings.Cut(next, "@"); ok && !strings.Contains(field, "=") {
				files = append(files, file)
			}
		}
		if name != "curl" || !strings.HasPrefix(a, "-") || strings.HasPrefix(a, "--") {
			continue
		}
		// Short options can be combined: -sT .env, -sT.env, -sd@.env.
		flags := strings.TrimLeft(a[1:], curlFlags)
		if v, ok := strings.CutPrefix(flags, "T"); ok {
			if v == "" {
				v = next
			}
			files = append(files, v)
		} else if v, ok := strings.CutPrefix(flags, "d@"); ok {
			files = append(files, v)
		}
	}
	return files
}

func readOnlyLauncher(c Command) bool {
	return len(c.Args) >= 2 && path.Base(c.Args[0]) == "taintwatch-launcher" && containsName(c.Args[1], "status", "explain", "version", "doctor") && !c.Dynamic
}
