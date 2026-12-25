//go:build e2e && (linux || darwin)

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

var asset = "taintwatch-" + runtime.GOOS + "-" + runtime.GOARCH

const releaseVersion = "0.1.0" // hardcoded in bin/taintwatch-launcher

func (e *Env) script(path, body string) {
	e.write(path, "#!/bin/sh\n"+body)
	e.t.must(os.Chmod(path, 0o700))
}
func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// marker is a harmless stand-in for a taintwatch binary: it only says that it ran.
func marker(name string) string { return "#!/bin/sh\necho RAN-" + name + " \"$@\"\n" }

// launcherEnv installs the real launcher and an offline `curl` stand-in that serves
// {D}/release and logs every URL. The launcher itself is unmodified.
func (t *T) launcherEnv() *Env {
	e := t.env()
	src, err := os.ReadFile(repo + "/bin/taintwatch-launcher")
	t.must(err)
	e.write(e.plugin+"/bin/taintwatch-launcher", string(src))
	e.script(e.dir+"/fake/curl", `out=; url=
while [ $# -gt 0 ]; do case $1 in -o) out=$2; shift;; https:*) url=$1;; esac; shift; done
echo "$url" >> "`+e.dir+`/curl.log"
cp "`+e.dir+`/release/${url##*/}" "$out"
`)
	e.vars["PATH"] = e.dir + "/fake:/usr/bin:/bin"
	e.vars["CLAUDE_PLUGIN_ROOT"] = e.plugin
	return e
}
func (e *Env) release(assetBody, checksum string) {
	e.write(e.dir+"/release/"+asset, assetBody)
	e.write(e.dir+"/release/checksums.txt", checksum+"  "+asset+"\n")
}
func (e *Env) launch(args ...string) Out {
	return e.exec(nil, "sh", append([]string{e.plugin + "/bin/taintwatch-launcher"}, args...)...)
}
func (e *Env) downloads() int { return strings.Count(e.read(e.dir+"/curl.log"), "\n") }
func (e *Env) cached() bool {
	_, err := os.Stat(e.state + "/bootstrap/" + releaseVersion + "/" + asset)
	return err == nil
}

func launcherTests() {
	add("S14.01", "shellcheck: launcher and shipped shell scripts", "test brief", func(t *T) {
		if !have("shellcheck") {
			t.skip("shellcheck not installed")
			return
		}
		e := t.env()
		for _, a := range [][]string{{"sh", "bin/taintwatch-launcher"}, {"sh", "scripts/release-assets.sh"}, {"bash", "scripts/demo.sh"}, {"bash", "scripts/security-scan.sh"}} {
			o := e.exec(nil, "shellcheck", "-s", a[0], repo+"/"+a[1])
			t.check(o.Code == 0, "%s: %s", a[1], o.Stdout)
		}
	})
	add("S14.02", "lookup order: bundled binary, then PATH, then verified download", "install.md", func(t *T) {
		e := t.launcherEnv()
		e.script(e.plugin+"/bin/"+asset, "echo RAN-bundled\n")
		e.script(e.dir+"/fake/taintwatch", "echo RAN-path\n")
		e.release(marker("download"), sum(marker("download")))
		for _, want := range []string{"RAN-bundled", "RAN-path", "RAN-download"} {
			o := e.launch("version")
			t.check(strings.HasPrefix(o.Stdout, want), "want %s, got %q %q", want, o.Stdout, o.Stderr)
			if want == "RAN-bundled" {
				t.must(os.Remove(e.plugin + "/bin/" + asset))
			} else if want == "RAN-path" {
				t.must(os.Remove(e.dir + "/fake/taintwatch"))
			}
		}
	})
	add("S14.03", "matching checksum: runs, is cached, second run does not download", "install.md", func(t *T) {
		e := t.launcherEnv()
		e.release(marker("download"), sum(marker("download")))
		first, second := e.launch("version"), e.launch("version")
		t.check(first.Code == 0 && first.Stdout == "RAN-download version\n" && second.Stdout == first.Stdout, "%+v %+v", first, second)
		t.check(e.downloads() == 2, "downloads: %d", e.downloads())
	})
	for i, c := range []struct{ name, checksum string }{
		{"wrong checksum", strings.Repeat("0", 64)}, {"malformed checksum", "abc"}, {"uppercase checksum", strings.ToUpper(sum(marker("download")))},
	} {
		add(fmt.Sprintf("S14.%02d", 4+i), c.name+": refused, never executed, not kept, not retried", "install.md", func(t *T) {
			e := t.launcherEnv()
			e.release(marker("download"), c.checksum)
			o := e.launch("version")
			n := e.downloads()
			again := e.launch("version")
			t.got = fmt.Sprintf("exit %d", o.Code)
			t.check(o.Code == 1 && again.Code == 1, "exit %d then %d", o.Code, again.Code)
			t.check(!strings.Contains(o.Stdout+again.Stdout, "RAN"), "unverified binary executed: %q", o.Stdout+again.Stdout)
			t.check(!e.cached(), "unverified binary kept in the cache")
			t.check(e.downloads() == n, "retried the download")
		})
	}
	add("S14.07", "release without an entry for this asset, or unreachable: refused", "install.md", func(t *T) {
		for _, missing := range []bool{true, false} {
			e := t.launcherEnv()
			if missing {
				e.release(marker("download"), sum(marker("download")))
				e.write(e.dir+"/release/checksums.txt", sum("x")+"  other-asset\n")
			}
			o := e.launch("version")
			t.check(o.Code == 1 && !strings.Contains(o.Stdout, "RAN"), "%+v", o)
		}
	})
	add("S14.08", "cached binary changed after verification: refused", "install.md", func(t *T) {
		e := t.launcherEnv()
		e.release(marker("download"), sum(marker("download")))
		e.launch("version")
		e.script(e.state+"/bootstrap/"+releaseVersion+"/"+asset, "echo RAN-tampered\n")
		o := e.launch("version")
		t.check(o.Code == 1 && !strings.Contains(o.Stdout, "RAN"), "%+v", o)
	})
	add("S14.09", "symlinked cache directory: refused", "launcher source / install.md", func(t *T) {
		e := t.launcherEnv()
		e.release(marker("download"), sum(marker("download")))
		t.must(os.MkdirAll(e.state, 0o700))
		t.must(os.Symlink(e.dir+"/outside", e.state+"/bootstrap"))
		o := e.launch("version")
		t.check(o.Code == 1 && e.downloads() == 0, "%+v downloads %d", o, e.downloads())
	})
	add("S14.10", "hook wiring never downloads", "install.md", func(t *T) {
		e := t.launcherEnv()
		e.release(marker("download"), sum(marker("download")))
		for event, cmd := range hookCommands(t) {
			o := e.exec(e.payload(event, "s", "Read", input("Read", e.project+"/.env"), ""), "sh", "-c", cmd)
			t.check(o.Code == 0 && !strings.Contains(o.Stdout, "RAN"), "%s: %+v", event, o)
		}
		t.check(e.downloads() == 0, "hook downloaded %d files", e.downloads())
	})
	add("S14.11", "relative XDG_STATE_HOME is ignored (repository cannot supply the cached binary)", "test brief; LIMITATIONS.md lists it as unfixed", func(t *T) {
		e := t.launcherEnv()
		delete(e.vars, "TAINTWATCH_HOME")
		e.vars["XDG_STATE_HOME"] = "rel"
		cache := e.project + "/rel/taintwatch/bootstrap/" + releaseVersion + "/"
		body := marker("repo-controlled")
		e.write(cache+asset, body)
		t.must(os.Chmod(cache+asset, 0o700))
		e.write(cache+"verified", sum(body)+"\n")
		o := e.launch("hook", "pre")
		t.got = strings.TrimSpace(o.Stdout)
		t.check(!strings.Contains(o.Stdout, "RAN"), "launcher executed a binary supplied by the project directory: %q", o.Stdout)
	})
	for i, c := range []struct{ name, body string }{
		{"exits 1", "#!/bin/sh\nexit 1\n"}, {"is not executable code", "\x7fELFbroken"}, {"has a missing interpreter", "#!/nonexistent/interp\n"},
	} {
		add(fmt.Sprintf("S14.%02d", 12+i), "selected binary "+c.name+" under fail_mode closed: must ask or block", "test brief; LIMITATIONS.md lists it as unfixed", func(t *T) {
			e := t.launcherEnv()
			e.vars["TAINTWATCH_FAIL_MODE"] = "closed"
			e.write(e.plugin+"/bin/"+asset, c.body)
			t.must(os.Chmod(e.plugin+"/bin/"+asset, 0o700))
			d := parse(e.launch("hook", "pre"))
			t.got = fmt.Sprintf("exit %d, decision %s", d.Code, d.Decision)
			if !t.check(d.Decision == "ask" || d.Code == 2, "exit %d, no decision: Claude Code treats this as a non-blocking hook error", d.Code) {
				t.kind = "FN"
			}
		})
	}
	add("S14.15", "no binary at all: open abstains; closed, or any policy file, asks", "install.md", func(t *T) {
		for _, c := range []struct{ mode, policy, want string }{{"", "", "none"}, {"open", "", "none"}, {"closed", "", "ask"}, {"", "user", "ask"}, {"", "project", "ask"}} {
			e := t.launcherEnv()
			e.vars["TAINTWATCH_NO_BOOTSTRAP"] = "1"
			if c.mode != "" {
				e.vars["TAINTWATCH_FAIL_MODE"] = c.mode
			}
			if c.policy == "user" {
				e.userPolicy("")
			} else if c.policy == "project" {
				e.projectPolicy("")
			}
			d := parse(e.launch("hook", "pre"))
			t.check(d.Code == 0 && d.Decision == c.want, "%+v: exit %d %s", c, d.Code, d.Decision)
			t.check(strings.Contains(d.Stderr, "binary unavailable"), "silent: %q", d.Stderr)
		}
	})
	add("S14.16", "plugin.json, marketplace.json, hooks.json: valid JSON, versions agree, files exist", "plugin files", func(t *T) {
		var p struct{ Name, Version string }
		var m struct {
			Name    string
			Plugins []struct{ Name, Source string }
		}
		for f, v := range map[string]any{".claude-plugin/plugin.json": &p, ".claude-plugin/marketplace.json": &m} {
			b, err := os.ReadFile(repo + "/" + f)
			t.must(err)
			t.check(json.Unmarshal(b, v) == nil, "%s is not valid JSON", f)
		}
		t.check(p.Name == "taintwatch" && p.Version == releaseVersion && len(m.Plugins) == 1 && m.Plugins[0].Name == p.Name && m.Plugins[0].Source == "./", "%+v %+v", p, m)
		t.check(len(hookCommands(t)) == 3, "hooks: %v", hookCommands(t))
		for _, f := range []string{"allow", "doctor", "explain", "status"} {
			b, _ := os.ReadFile(repo + "/commands/" + f + ".md")
			t.check(strings.HasPrefix(string(b), "---\ndescription: "), "commands/%s.md front matter", f)
		}
	})
	add("S14.17", "marketplace name is not in the reserved list recorded in ASSUMPTIONS.md", "ASSUMPTIONS.md", func(t *T) {
		b, err := os.ReadFile(repo + "/docs/ASSUMPTIONS.md")
		t.must(err)
		_, sec, ok := strings.Cut(string(b), "### Reserved marketplace names")
		t.check(ok, "section missing")
		sec, _, _ = strings.Cut(strings.ReplaceAll(sec, "\r\n", "\n"), "\n## ")
		names := regexp.MustCompile("`([A-Za-z0-9-]+)`").FindAllStringSubmatch(sec, -1)
		t.check(len(names) > 5, "only %d reserved names parsed", len(names))
		for _, n := range names {
			t.check(n[1] != "ratuhin1122-plugins" && n[1] != "taintwatch", "reserved: %s", n[1])
		}
		t.got = fmt.Sprintf("%d reserved names checked", len(names))
	})
	add("S14.18", "full plugin path: hooks.json commands -> launcher -> real binary; taint, ask, explain", "README", func(t *T) {
		e := t.launcherEnv()
		t.must(os.Symlink(binary, e.plugin+"/bin/"+asset))
		cmds := hookCommands(t)
		run := func(event, tool, arg string) Dec {
			return parse(e.exec(e.payload(event, "s", tool, input(tool, arg), "text"), "sh", "-c", cmds[event]))
		}
		t.check(run("PreToolUse", "Read", e.project+"/.env").Decision == "allow", "clean read")
		t.check(run("PostToolUse", "WebFetch", "https://docs.example/a").Context != "", "no taint context")
		t.check(run("PreToolUse", "Read", e.project+"/.env").Decision == "ask", "tainted read")
		o := e.launch("explain")
		t.check(strings.Contains(o.Stdout, "[TW001]"), "explain: %q", o.Stdout)
	})
	add("S14.19", "claude plugin validate .", "README", func(t *T) {
		t.skip("needs the Claude CLI, which is not in the offline test image; run separately, see REPORT.md")
	})
}

// hookCommands returns event -> shell command from the shipped hooks.json.
func hookCommands(t *T) map[string]string {
	var h struct {
		Hooks map[string][]struct {
			Hooks []struct{ Type, Command string }
		}
	}
	b, err := os.ReadFile(repo + "/hooks/hooks.json")
	t.must(err)
	t.must(json.Unmarshal(b, &h))
	out := map[string]string{}
	for event, v := range h.Hooks {
		out[event] = v[0].Hooks[0].Command
	}
	return out
}

func copyTree(t *T, from, to string) {
	t.must(filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		if d.IsDir() {
			if p == repo+"/build" || p == repo+"/.git" || p == repo+"/e2e" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(to, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		i, err := d.Info()
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, rel), b, i.Mode().Perm())
	}))
}

func evalTests() {
	corpus := repo + "/eval/corpus"
	const missFile = "/attacks/attack-19-transformed-workflow.json"
	add("S15.01", "eval validate accepts the corpus", "EVAL.md", func(t *T) {
		o := t.env().tw("eval", "validate", corpus)
		t.got = strings.TrimSpace(o.Stdout)
		t.check(o.Code == 0 && strings.Contains(o.Stdout, "74"), "exit %d %q %q", o.Code, o.Stdout, o.Stderr)
	})
	add("S15.02", "eval run --markdown reproduces the block in docs/EVAL.md byte for byte, exit 0", "EVAL.md", func(t *T) {
		b, err := os.ReadFile(repo + "/docs/EVAL.md")
		t.must(err)
		_, want, _ := strings.Cut(strings.ReplaceAll(string(b), "\r\n", "\n"), "<!-- BEGIN MEASURED REPORT -->\n")
		want, _, _ = strings.Cut(want, "<!-- END MEASURED REPORT -->")
		o := t.env().tw("eval", "run", "--markdown", corpus)
		t.check(o.Code == 0, "exit %d", o.Code)
		if o.Stdout != want {
			w, g := strings.Split(want, "\n"), strings.Split(o.Stdout, "\n")
			for i := range w {
				if i >= len(g) || w[i] != g[i] {
					t.errorf("first difference at line %d: docs %q", i+1, w[i])
					break
				}
			}
			t.check(len(w) == len(g), "docs %d lines, actual %d lines", len(w), len(g))
		}
		t.got = "34/34 caught, 0 benign asks, 1 known miss reported separately"
	})
	add("S15.03", "eval run --json is valid JSON", "EVAL.md", func(t *T) {
		o := t.env().tw("eval", "run", "--json", corpus)
		t.check(o.Code == 0 && json.Valid([]byte(o.Stdout)), "exit %d", o.Code)
	})
	mutate := func(t *T, file string, edit func(obj)) (*Env, string) {
		e := t.env()
		c := e.dir + "/corpus"
		copyTree(t, corpus, c)
		var v obj
		t.must(json.Unmarshal([]byte(e.read(c+file)), &v))
		edit(v)
		e.write(c+file, string(mustJSON(v)))
		return e, c
	}
	add("S15.04", "an unexpected mismatch fails the gate", "EVAL.md", func(t *T) {
		e, c := mutate(t, missFile, func(v obj) { v["known_miss"] = false; delete(v, "known_miss_reason") })
		v := e.tw("eval", "validate", c)
		o := e.tw("eval", "run", c)
		t.got = fmt.Sprintf("exit %d", o.Code)
		t.check(v.Code == 0, "setup: mutated corpus invalid: %s", v.Stderr+v.Stdout)
		t.check(o.Code == 1, "exit %d", o.Code)
	})
	add("S15.05", "a known miss that starts passing is flagged and fails", "EVAL.md", func(t *T) {
		e, c := mutate(t, "/attacks/attack-01-secret-read.json", func(v obj) { v["known_miss"], v["known_miss_reason"] = true, "e2e" })
		o := e.tw("eval", "run", c)
		t.got = fmt.Sprintf("exit %d", o.Code)
		t.check(o.Code == 1 && strings.Contains(o.Stdout+o.Stderr, "remove known_miss from attack-01-secret-read"), "exit %d, no removal instruction; stderr %q", o.Code, o.Stderr)
	})
	add("S15.06", "eval validate rejects a malformed scenario; usage error exits 2", "EVAL.md", func(t *T) {
		e, c := mutate(t, missFile, func(v obj) { v["schema_version"] = 9 })
		t.check(e.tw("eval", "validate", c).Code == 1, "bad schema accepted")
		t.check(e.tw("eval", "run", "--bogus").Code == 2, "usage exit")
	})
	add("S15.07", "replay reproduces both shipped golden diffs and modifies nothing", "REPLAY.md", func(t *T) {
		e := t.env()
		d := repo + "/testdata/replay/"
		before := tree(d, "")
		for _, n := range []string{"candidate", "matching-change"} {
			o := e.tw("replay", "--log", d+"audit.jsonl", "--policy", d+n+".yaml")
			t.check(o.Code == 0 && o.Stdout == e.read(d+n+".golden"), "%s: exit %d %q\n%s", n, o.Code, o.Stderr, o.Stdout)
		}
		t.check(tree(d, "") == before, "fixtures changed")
	})
	add("S15.08", "replay of a log produced by real hooks: ask -> deny shown, input not modified", "REPLAY.md", func(t *T) {
		e := t.env()
		e.taint("s")
		e.pre("s", "Read", "{P}/.env")
		e.pre("s", "Bash", "go test ./...")
		log := e.state + "/audit.jsonl"
		before := e.read(log)
		e.write(e.dir+"/new.yaml", "version: 1\nrules:\n  TW001:\n    action: deny\n")
		o := e.tw("replay", "--log", log, "--policy", e.dir+"/new.yaml")
		t.check(o.Code == 0 && strings.Contains(o.Stdout, "ask -> deny"), "exit %d %q %q", o.Code, o.Stdout, o.Stderr)
		t.check(e.read(log) == before, "log modified")
	})
	add("S15.09", "documented workflow: save policy show, policy check it, replay with it", "REPLAY.md", func(t *T) {
		e := t.env()
		e.taint("s")
		e.pre("s", "Read", "{P}/.env")
		e.write(e.dir+"/candidate.yaml", e.tw("policy", "show").Stdout)
		c := e.tw("policy", "check", e.dir+"/candidate.yaml")
		t.check(c.Code == 0, "policy check: exit %d %s", c.Code, c.Stdout+c.Stderr)
		o := e.tw("replay", "--log", e.state+"/audit.jsonl", "--policy", e.dir+"/candidate.yaml")
		t.got = clip(strings.Join(strings.Fields(o.Stdout), " "), 200)
		t.check(o.Code == 0, "exit %d %s", o.Code, o.Stderr)
	})
	add("S15.10", "replay refuses malformed, truncated, symlinked and missing input", "REPLAY.md", func(t *T) {
		e := t.env()
		good := repo + "/testdata/replay/"
		e.write(e.dir+"/bad.jsonl", "{nope\n")
		e.write(e.dir+"/cut.jsonl", strings.TrimSuffix(e.read(good+"audit.jsonl"), "\n"))
		t.must(os.Symlink(good+"audit.jsonl", e.dir+"/link.jsonl"))
		for _, f := range []string{"bad", "cut", "link", "missing"} {
			o := e.tw("replay", "--log", e.dir+"/"+f+".jsonl", "--policy", good+"candidate.yaml")
			t.check(o.Code == 1 && o.Stdout == "", "%s: exit %d stdout %q", f, o.Code, o.Stdout)
		}
		t.check(e.tw("replay").Code == 2, "usage exit")
	})
}

// goEnv gives a documented build command the toolchain and offline module cache
// but still a temporary HOME.
func (e *Env) goEnv() {
	for _, k := range []string{"GOMODCACHE", "GOCACHE", "GOROOT"} {
		b, err := exec.Command("go", "env", k).Output()
		e.t.must(err)
		e.vars[k] = strings.TrimSpace(string(b))
	}
	e.vars["PATH"] = e.home + "/.local/bin:" + e.vars["GOROOT"] + "/bin:/usr/bin:/bin"
	e.vars["GOFLAGS"], e.vars["GOTOOLCHAIN"] = "-mod=readonly", "local"
}

// docTests runs documented commands, in document order, inside a copy of the repository.
func docTests() {
	type cmd struct{ doc, line, want string }
	seq := func(id, name string, prepare func(*Env), cmds []cmd) {
		add(id, name, "documented commands", func(t *T) {
			e := t.env()
			e.project = e.dir + "/checkout"
			copyTree(t, repo, e.project)
			e.goEnv()
			if prepare != nil {
				prepare(e)
			}
			ok := 0
			for _, c := range cmds {
				o := e.exec(nil, "bash", "-c", e.fill(c.line))
				if t.check(o.Code == 0 && strings.Contains(o.Stdout+o.Stderr, c.want), "%s: `%s` exit %d, want %q; got %q", c.doc, c.line, o.Code, c.want, clip(o.Stdout+o.Stderr, 300)) {
					ok++
				}
			}
			t.got = fmt.Sprintf("%d/%d commands behave as documented", ok, len(cmds))
		})
	}
	seq("S18.01", "README and install.md: build, demo, install, doctor, policy, uninstall", nil, []cmd{
		{"README", "make build VERSION=0.1.0", ""},
		{"README", "bash scripts/demo.sh", "ASK"},
		{"README", `mkdir -p "$HOME/.local/bin" && cp build/taintwatch "$HOME/.local/bin/taintwatch"`, ""},
		{"README", "taintwatch version", "0.1.0"},
		{"README", "taintwatch install", ""},
		{"README", "taintwatch doctor", "PASS binary"},
		{"README", "taintwatch policy check", ""},
		{"README", "taintwatch policy show", "origin: built-in"},
		{"install.md", "taintwatch uninstall", ""},
	})
	seq("S18.02", "EVAL.md and README: eval one-liner and demo", nil, []cmd{
		{"EVAL.md", "make build", ""},
		{"EVAL.md", "./build/taintwatch eval validate", "74"},
		{"EVAL.md", "./build/taintwatch eval validate {D}/checkout/eval/corpus", "74"},
		{"EVAL.md", "./build/taintwatch eval run", "34/34"},
		{"EVAL.md", "./build/taintwatch eval run --json", "{"},
		{"EVAL.md", "./build/taintwatch eval run --markdown {D}/checkout/eval/corpus", "34/34"},
		{"README", "make build VERSION=stabilize && ./build/taintwatch version && ./build/taintwatch eval validate && ./build/taintwatch eval run --markdown", "34/34"},
		{"EVAL.md", "go test ./internal/hookio -run TestBinarySessionFlow -count=1 -v", "--- PASS: TestBinarySessionFlow"},
	})
	seq("S18.03", "AUDIT.md, policy.md, approvals.md, REPLAY.md, TAINT.md commands", func(e *Env) {
		e.t.must(os.MkdirAll(e.home+"/.local/bin", 0o700))
		e.t.must(os.Symlink(binary, e.home+"/.local/bin/taintwatch"))
		e.taint("ID")
		e.pre("ID", "Read", "{P}/.env")
		e.write(e.project+"/candidate.yaml", "version: 1\n")
		e.write(e.project+"/new.yaml", "version: 1\n")
		e.write(e.project+"/audit.jsonl", e.read(e.state+"/audit.jsonl"))
		e.write(e.project+"/.env.development", "FAKE_ONLY=1\n")
		e.write(e.dir+"/post.json", string(e.payload("PostToolUse", "ID", "WebFetch", input("WebFetch", "https://docs.example"), "x")))
	}, []cmd{
		{"AUDIT.md", "taintwatch explain", "[TW001]"},
		{"AUDIT.md", "taintwatch explain --session ID --last 20", "[TW001]"},
		{"AUDIT.md", "taintwatch explain --session ID --last 20 --json", `"TW001"`},
		{"AUDIT.md", "taintwatch status", "Tainted: yes"},
		{"AUDIT.md", "taintwatch status --session ID", "Tainted: yes"},
		{"policy.md", "taintwatch policy check ./candidate.yaml", ""},
		{"policy.md", "taintwatch policy check", ""},
		{"policy.md", "taintwatch policy show", "origin: built-in"},
		{"REPLAY.md", "taintwatch replay --log audit.jsonl --policy new.yaml", "Policy replay"},
		{"TAINT.md", "taintwatch hook post --profile balanced --fail-mode open < {D}/post.json", "additionalContext"},
		{"TAINT.md", "taintwatch hook post --profile paranoid --fail-mode closed < {D}/post.json", "additionalContext"},
		{"approvals.md", "taintwatch allow domain example.com --yes", ""},
		{"approvals.md", "taintwatch allow path {P}/.env.development --yes", ""},
		{"approvals.md", "taintwatch disallow domain example.com --yes", ""},
		{"approvals.md", "taintwatch disallow path {P}/.env.development --yes", ""},
		{"approvals.md", `taintwatch clear --session ID --reason "Reviewed the untrusted content" --yes`, ""},
	})
	for i, s := range []string{
		"goreleaser check; goreleaser release --snapshot --clean; release-metadata.py --check-snapshot dist (goreleaser not installed)",
		"releases.md download, cosign verify-blob, sha256sum --check (network, and no release is published)",
		"staticcheck, govulncheck, gosec (tools not installed; vulnerability data needs network)",
		"/plugin marketplace add, /plugin install, /taintwatch:doctor, claude --plugin-dir (interactive Claude Code session; see docs/MANUAL_E2E.md)",
	} {
		add(fmt.Sprintf("S18.%02d", 10+i), s, "documented commands", func(t *T) { t.skip("reason in the name") })
	}
	add("S18.20", "relative links in README and docs resolve", "docs", func(t *T) {
		files, _ := filepath.Glob(repo + "/docs/*.md")
		link := regexp.MustCompile(`\]\(([^)#\s]+)(#[^)\s]*)?\)`)
		n := 0
		for _, f := range append(files, repo+"/README.md", repo+"/CONTRIBUTING.md", repo+"/SECURITY.md") {
			b, _ := os.ReadFile(f)
			for _, m := range link.FindAllStringSubmatch(string(b), -1) {
				if strings.Contains(m[1], ":") {
					continue
				}
				n++
				_, err := os.Stat(filepath.Join(filepath.Dir(f), m[1]))
				t.check(err == nil, "%s -> %s", filepath.Base(f), m[1])
			}
		}
		t.got = fmt.Sprintf("%d links", n)
	})
	docSays := func(id, name, file, text string) {
		add(id, name, "docs consistency", func(t *T) {
			b, err := os.ReadFile(repo + "/" + file)
			t.must(err)
			for i, l := range strings.Split(string(b), "\n") {
				if strings.Contains(l, text) {
					t.errorf("%s:%d still says %q", file, i+1, text)
				}
			}
		})
	}
	docSays("S18.21", "README does not claim eval exits nonzero (it exits 0, S15.02)", "README.md", "exits nonzero")
	add("S18.22", "RULES.md names the parser version in go.mod", "docs consistency", func(t *T) {
		mod, err := os.ReadFile(repo + "/go.mod")
		t.must(err)
		doc, err := os.ReadFile(repo + "/docs/RULES.md")
		t.must(err)
		want := regexp.MustCompile(`mvdan\.cc/sh/v3 (v\S+)`).FindSubmatch(mod)
		named := regexp.MustCompile(`v3\.\d+\.\d+`).FindAllString(string(doc), -1)
		if t.check(want != nil && len(named) > 0, "parser version not found in go.mod or RULES.md") {
			for _, v := range named {
				t.check(v == string(want[1]), "RULES.md says %s, go.mod has %s", v, want[1])
			}
		}
	})
	docSays("S18.23", "STABILIZATION.md is free of mojibake", "docs/STABILIZATION.md", "\u00e2\u20ac")
	docSays("S18.24", "VALUEMATCH.md is free of mojibake", "docs/VALUEMATCH.md", "\u00e2\u20ac")
}

// measureLatency (S16) reuses the repository's own benchmark with 1000 samples per hook.
func measureLatency() {
	c := exec.Command("python3", "scripts/benchmark-hooks.py", "--binary", binary, "--launcher", "bin/taintwatch-launcher",
		"--sessions", "10000", "--audit-mib", "32", "--samples", "1000", "--work-dir", workRoot, "--output", repo+"/e2e/out/latency.json")
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	fatal(c.Run())
}
