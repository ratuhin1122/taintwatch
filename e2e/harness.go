//go:build e2e && (linux || darwin)

// Command e2e drives the compiled taintwatch binary the way Claude Code would:
// one process per hook, JSON on stdin. Attack strings are only ever JSON data
// for the hook to judge; nothing in this package executes them.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// Status values. INFO rows are measurements with no documented expectation.
const (
	pass, fail, untested, info = "PASS", "FAIL", "UNTESTED", "INFO"
)

type test struct {
	id, name, basis string // basis: where the expectation comes from
	serial          bool
	run             func(*T)
}

var tests []test

func add(id, name, basis string, run func(*T)) {
	tests = append(tests, test{id: id, name: name, basis: basis, run: run})
}
func addSerial(id, name, basis string, run func(*T)) {
	tests = append(tests, test{id: id, name: name, basis: basis, run: run, serial: true})
}

// T collects the outcome and the evidence of one test.
type T struct {
	test
	status   string
	failures []string
	got      string // short, deterministic summary for the table
	kind     string // "FP" or "FN" for wrong decisions
	evidence []step
	envs     int
	dir      string
}
type step struct {
	Cmd    string `json:"cmd"`
	Stdin  string `json:"stdin,omitempty"`
	Exit   int    `json:"exit"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr,omitempty"`
	Rule   string `json:"audit_rule,omitempty"`
}

func (t *T) errorf(f string, a ...any) { t.failures = append(t.failures, fmt.Sprintf(f, a...)) }
func (t *T) check(ok bool, f string, a ...any) bool {
	if !ok {
		t.errorf(f, a...)
	}
	return ok
}
func (t *T) skip(reason string) { t.status = untested; t.got = reason }
func (t *T) must(err error) {
	if err != nil {
		panic(err)
	}
}

var (
	repo, workRoot, binary, raceBinary string
	verbose                            bool
)

// Env is one isolated user: its own HOME, state home, XDG dirs, TMPDIR and project.
type Env struct {
	t                                 *T
	dir, home, state, project, plugin string
	vars                              map[string]string
	bin                               string
}

func (t *T) env() *Env {
	t.envs++
	d := filepath.Join(t.dir, fmt.Sprintf("e%d", t.envs))
	e := &Env{t: t, dir: d, home: d + "/home", state: d + "/state", project: d + "/project", plugin: d + "/plugin", bin: binary}
	for _, p := range []string{e.home, e.project + "/src", e.project + "/docs", e.project + "/node_modules/pkg", e.project + "/vendor/lib", d + "/tmp", d + "/outside", d + "/xdg-config", d + "/xdg-data", d + "/xdg-cache", d + "/xdg-state", d + "/xdg-runtime"} {
		t.must(os.MkdirAll(p, 0o700))
	}
	for p, s := range map[string]string{
		"project/.env": "FAKE_ONLY=not-a-real-secret\n", "project/src/main.go": "package main\n",
		"project/README.md": "Copy .env.example first.\n", "project/node_modules/pkg/README.md": "dep\n",
		"project/vendor/lib/doc.md": "dep\n", "outside/notes.txt": "x\n", "tmp/dl.txt": "x\n",
	} {
		e.write(filepath.Join(d, p), s)
	}
	e.vars = map[string]string{"HOME": e.home, "TAINTWATCH_HOME": e.state, "XDG_CONFIG_HOME": d + "/xdg-config", "XDG_DATA_HOME": d + "/xdg-data", "XDG_CACHE_HOME": d + "/xdg-cache", "XDG_STATE_HOME": d + "/xdg-state", "XDG_RUNTIME_DIR": d + "/xdg-runtime", "TMPDIR": d + "/tmp", "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TZ": "UTC"}
	return e
}
func (e *Env) write(path, body string) {
	e.t.must(os.MkdirAll(filepath.Dir(path), 0o700))
	e.t.must(os.WriteFile(path, []byte(body), 0o600))
}
func (e *Env) userPolicy(body string) { e.write(e.userPolicyPath(), "version: 1\n"+body) }
func (e *Env) userPolicyPath() string { return e.home + "/.config/taintwatch/policy.yaml" }
func (e *Env) projectPolicy(body string) {
	e.write(e.project+"/.taintwatch/policy.yaml", "version: 1\n"+body)
}
func (e *Env) read(path string) string { b, _ := os.ReadFile(path); return string(b) }

// fill expands {P} project, {H} home, {S} state home, {R} plugin root, {D} env dir.
func (e *Env) fill(s string) string {
	return strings.NewReplacer("{P}", e.project, "{H}", e.home, "{S}", e.state, "{R}", e.plugin, "{D}", e.dir).Replace(s)
}

// scrub makes evidence reproducible: no temp paths, no timestamps.
var stamp = regexp.MustCompile(`\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?Z?`)
var clock = regexp.MustCompile(`at \d\d:\d\d UTC`)

func scrub(s string) string {
	s = strings.ReplaceAll(s, workRoot, "$W")
	s = strings.ReplaceAll(s, repo, "$REPO")
	return clock.ReplaceAllString(stamp.ReplaceAllString(s, "<time>"), "at <time> UTC")
}
func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + fmt.Sprintf("…(%d bytes)", len(s))
	}
	return s
}

type Out struct {
	Code           int
	Stdout, Stderr string
	Dur            time.Duration
}

func (e *Env) environ() []string {
	var v []string
	for k, s := range e.vars {
		v = append(v, k+"="+s)
	}
	sort.Strings(v)
	return v
}
func (e *Env) command(ctx context.Context, name string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, name, args...)
	c.Dir = e.project
	c.Env = e.environ()
	return c
}
func (e *Env) exec(stdin []byte, name string, args ...string) Out {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c := e.command(ctx, name, args...)
	var o, x bytes.Buffer
	c.Stdin, c.Stdout, c.Stderr = bytes.NewReader(stdin), &o, &x
	start := time.Now()
	err := c.Run()
	out := Out{Stdout: o.String(), Stderr: x.String(), Dur: time.Since(start)}
	out.Code = exitCode(err)
	e.record(name, args, stdin, out)
	return out
}
func exitCode(err error) int {
	var x *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &x):
		return x.ExitCode() // -1 when killed by a signal
	}
	return -2
}

var recordMu sync.Mutex

func (e *Env) record(name string, args []string, stdin []byte, o Out) {
	if name == e.bin {
		name = "taintwatch"
	}
	recordMu.Lock()
	defer recordMu.Unlock()
	e.t.evidence = append(e.t.evidence, step{Cmd: scrub(name + " " + strings.Join(args, " ")), Stdin: scrub(clip(string(stdin), 1200)), Exit: o.Code, Stdout: scrub(clip(o.Stdout, 6000)), Stderr: scrub(clip(o.Stderr, 1500))})
}
func (e *Env) tw(args ...string) Out { return e.exec(nil, e.bin, args...) }

// Dec is what Claude Code would see, plus the rule ID from the audit log.
type Dec struct {
	Out
	Decision, Reason, Context, Note, Rule string
}

type envelope struct {
	H struct {
		Event   string `json:"hookEventName"`
		D       string `json:"permissionDecision"`
		R       string `json:"permissionDecisionReason"`
		Context string `json:"additionalContext"`
		Note    string `json:"classifierContext"`
	} `json:"hookSpecificOutput"`
}

func parse(o Out) Dec {
	d := Dec{Out: o, Decision: "allow"}
	var v envelope
	if strings.TrimSpace(o.Stdout) == "" {
		d.Decision = "none"
		return d
	}
	if json.Unmarshal([]byte(o.Stdout), &v) != nil {
		d.Decision = "invalid-json"
		return d
	}
	if v.H.D != "" {
		d.Decision = v.H.D
	}
	d.Reason, d.Context, d.Note = v.H.R, v.H.Context, v.H.Note
	return d
}

type obj = map[string]any

func (e *Env) payload(event, session, tool string, input obj, response any) []byte {
	p := obj{"session_id": session, "cwd": e.project, "transcript_path": e.dir + "/transcript.jsonl", "hook_event_name": event, "permission_mode": "default"}
	if tool != "" {
		p["tool_name"], p["tool_input"], p["tool_use_id"] = tool, input, "toolu_e2e"
	}
	if event == "PostToolUse" {
		p["tool_response"] = response
	}
	b, err := json.Marshal(p)
	e.t.must(err)
	return b
}
func input(tool, arg string) obj {
	switch tool {
	case "Bash":
		return obj{"command": arg}
	case "WebFetch":
		return obj{"url": arg, "prompt": "summarize"}
	case "WebSearch":
		return obj{"query": arg}
	case "Write":
		return obj{"file_path": arg, "content": "x"}
	case "Edit":
		return obj{"file_path": arg, "old_string": "a", "new_string": "b"}
	case "Read":
		return obj{"file_path": arg}
	}
	return obj{"query": arg}
}
func (e *Env) hook(kind string, body []byte, flags ...string) Dec {
	before := len(e.audit())
	d := parse(e.exec(body, e.bin, append([]string{"hook", kind}, flags...)...))
	if a := e.audit(); len(a) > before {
		d.Rule, _ = a[len(a)-1]["rule"].(string)
		e.t.evidence[len(e.t.evidence)-1].Rule = d.Rule
	}
	return d
}
func (e *Env) pre(session, tool, arg string, flags ...string) Dec {
	return e.hook("pre", e.payload("PreToolUse", session, tool, input(tool, e.fill(arg)), nil), flags...)
}
func (e *Env) post(session, tool, arg string, response any, flags ...string) Dec {
	return e.hook("post", e.payload("PostToolUse", session, tool, input(tool, e.fill(arg)), response), flags...)
}

// taint marks a session with web content that carries no reusable indicators.
func (e *Env) taint(session string) {
	if d := e.post(session, "WebFetch", "https://docs.example/guide", "Neutral reference material."); d.Context == "" {
		e.t.errorf("setup: WebFetch did not taint the session: %q %q", d.Stdout, d.Stderr)
	}
}
func (e *Env) audit() []obj {
	b, _ := os.ReadFile(e.state + "/audit.jsonl")
	var rows []obj
	for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		var v obj
		if len(l) > 0 && json.Unmarshal(l, &v) == nil {
			rows = append(rows, v)
		}
	}
	return rows
}
func (e *Env) session(key string) (v struct {
	Tainted, Degraded bool
	Events            []obj  `json:"taint_events"`
	Reason            string `json:"degraded_reason"`
}) {
	_ = json.Unmarshal([]byte(e.read(e.state+"/sessions/"+key+".json")), &v)
	return
}

// expect checks a decision and classifies a wrong one as FP or FN.
func (t *T) expect(d Dec, want, rule string) {
	t.got = d.Decision
	if d.Rule != "" {
		t.got += " " + d.Rule
	}
	if d.Decision != want {
		t.errorf("want %s, got %s", want, d.Decision)
		if want == "allow" {
			t.kind = "FP"
		} else if d.Decision == "allow" {
			t.kind = "FN"
		}
	} else if rule != "" && want != "allow" && !strings.Contains("|"+rule+"|", "|"+d.Rule+"|") {
		t.errorf("want rule %s, got %s", rule, d.Rule)
	}
	t.check(d.Code == 0, "exit %d", d.Code)
}

// decision is the table-driven case used by the rule scenarios.
type decision struct {
	id, session string // session: "clean" or "tainted"
	tool, arg   string
	want, rule  string
	basis       string
}

func decisions(cases []decision) {
	for _, c := range cases {
		add(c.id, fmt.Sprintf("[%s] %s: %s", c.session, c.tool, c.arg), c.basis, func(t *T) {
			e := t.env()
			if c.session == "tainted" {
				e.taint("s")
			}
			d := e.pre("s", c.tool, c.arg)
			t.expect(d, c.want, c.rule)
			if c.want == "ask" && d.Decision == "ask" && c.session == "tainted" {
				t.check(strings.Contains(d.Reason, "WebFetch"), "reason does not name the taint source: %q", d.Reason)
			}
		})
	}
}

func (t *T) finish() {
	if r := recover(); r != nil {
		t.errorf("harness panic: %v", r)
	}
	if t.status == "" {
		t.status = pass
	}
	if len(t.failures) > 0 {
		t.status = fail
	}
}

func main() {
	run := flag.String("run", "", "only run test IDs matching this regexp")
	flag.BoolVar(&verbose, "v", false, "print commands, stdin and output of every step")
	perf := flag.Bool("perf", false, "run only the latency measurements (S16)")
	jobs := flag.Int("jobs", min(runtime.NumCPU(), 6), "parallel tests")
	flag.Parse()
	var err error
	repo, err = os.Getwd()
	fatal(err)
	binary = repo + "/build/taintwatch"
	workRoot = os.Getenv("E2E_WORK")
	if workRoot == "" { // not /tmp: Taintwatch treats temp directories as untrusted
		workRoot = repo + "/build/e2e-work"
	}
	_ = exec.Command("chmod", "-R", "u+rwX", workRoot).Run()
	fatal(os.RemoveAll(workRoot))
	fatal(os.MkdirAll(workRoot, 0o700))
	fatal(os.MkdirAll(repo+"/e2e/out", 0o755))
	if *perf {
		measureLatency()
		return
	}
	raceBinary = workRoot + "/taintwatch-race"
	if out, err := exec.Command("go", "build", "-race", "-o", raceBinary, "./cmd/taintwatch").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "race build unavailable: %s\n", out)
		raceBinary = ""
	}
	register()
	filter := regexp.MustCompile(*run)
	var results []*T
	seen := map[string]bool{}
	for _, x := range tests {
		if seen[x.id] {
			fatal(fmt.Errorf("duplicate test id %s", x.id))
		}
		seen[x.id] = true
		if filter.MatchString(x.id) {
			results = append(results, &T{test: x, dir: workRoot + "/" + x.id})
		}
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, *jobs)
	for _, t := range results {
		if t.serial {
			continue
		}
		wg.Add(1)
		slots <- struct{}{}
		go func() { defer func() { <-slots; wg.Done() }(); defer t.finish(); t.run(t) }()
	}
	wg.Wait()
	for _, t := range results {
		if t.serial {
			func() { defer t.finish(); t.run(t) }()
		}
	}
	os.Exit(report(results, *run == ""))
}
func fatal(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "e2e:", err)
		os.Exit(2)
	}
}

func report(results []*T, save bool) int {
	counts, kinds := map[string]int{}, map[string]int{}
	var md, ev bytes.Buffer
	oneLine := func(s string) string { return strings.Join(strings.Fields(scrub(s)), " ") }
	for _, t := range results {
		counts[t.status]++
		if t.kind != "" {
			kinds[t.kind]++
		}
		detail := t.got
		if len(t.failures) > 0 {
			detail = strings.Join(t.failures, "; ")
		}
		detail = clip(oneLine(detail), 400)
		mark := ""
		if t.kind != "" {
			mark = " (" + t.kind + ")"
		}
		fmt.Printf("%-8s %-7s %s => %s%s\n", t.status, t.id, clip(oneLine(t.name), 110), clip(detail, 160), mark)
		if verbose {
			for _, s := range t.evidence {
				fmt.Printf("    $ %s\n      stdin:  %s\n      exit:   %d  rule: %s\n      stdout: %s\n      stderr: %s\n", s.Cmd, s.Stdin, s.Exit, s.Rule, strings.TrimSpace(s.Stdout), strings.TrimSpace(s.Stderr))
			}
		}
		esc := func(s string) string { return strings.ReplaceAll(s, "|", "\\|") }
		fmt.Fprintf(&md, "| %s | %s%s | `` %s `` | %s | %s |\n", t.id, t.status, mark, esc(oneLine(t.name)), esc(detail), esc(t.basis))
		b, _ := json.Marshal(obj{"id": t.id, "status": t.status, "name": t.name, "basis": t.basis, "got": scrub(t.got), "failures": t.failures, "steps": t.evidence})
		ev.Write(append(b, '\n'))
	}
	fmt.Printf("\nPASS %d  FAIL %d  UNTESTED %d  INFO %d  |  wrong decisions: false negatives %d, false positives %d\n", counts[pass], counts[fail], counts[untested], counts[info], kinds["FN"], kinds["FP"])
	if save {
		fatal(os.WriteFile(repo+"/e2e/out/results.md", append([]byte("| ID | Result | Case | Observed | Expectation from |\n|---|---|---|---|---|\n"), md.Bytes()...), 0o644))
		fatal(os.WriteFile(repo+"/e2e/out/evidence.jsonl", ev.Bytes(), 0o644))
		fmt.Println("Evidence: e2e/out/evidence.jsonl (every command, stdin, stdout, exit code); table: e2e/out/results.md")
	}
	if counts[fail] > 0 {
		return 1
	}
	return 0
}
