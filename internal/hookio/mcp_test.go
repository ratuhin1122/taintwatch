package hookio

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func mcpArgs(t *testing.T, input string) MCPArguments {
	t.Helper()
	a, err := ToolEventInput{ToolName: "mcp__s__t", ToolInput: json.RawMessage(input)}.MCPArguments()
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestMCPArguments(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  MCPArguments
	}{
		{`{"path":".env"}`, MCPArguments{Paths: []string{".env"}}},
		{`{"filePath":"a","new-path":"b","pathInProject":"c"}`, MCPArguments{Paths: []string{"a", "b", "c"}}},
		{`{"paths":["a","b"]}`, MCPArguments{Paths: []string{"a", "b"}}},
		{`{"files":[{"path":"a","content":"/x/.env"}]}`, MCPArguments{Paths: []string{"a"}}},
		{`{"uri":"file:///p/%2Eenv"}`, MCPArguments{Paths: []string{"/p/.env"}}},
		{`{"url":"https://a.example/x"}`, MCPArguments{URLs: []string{"https://a.example/x"}}},
		{`{"url":"a.example/x"}`, MCPArguments{URLs: []string{"https://a.example/x"}}},
		{`{"target_thing":"https://a.example"}`, MCPArguments{URLs: []string{"https://a.example"}}},
		{`{"host":"a.example"}`, MCPArguments{Hosts: []string{"a.example"}}},
		{`{"sql":"SELECT 1"}`, MCPArguments{SQL: []string{"SELECT 1"}}},
		{`{"command":"ls -la"}`, MCPArguments{Command: "ls -la"}},
		{`{"command":"cat","args":["a b","it's"]}`, MCPArguments{Command: `cat 'a b' 'it'\''s'`}},
		{`{"command":["cat",".env"]}`, MCPArguments{Command: `'cat' '.env'`}},
		{`{"commands":["ls","pwd"]}`, MCPArguments{Command: "ls\npwd"}},
		// Not actions: prose, repository locations, resource IDs, relative links.
		{`{"body":"see https://a.example and .env","title":"rm -rf /","message":"x"}`, MCPArguments{}},
		{`{"repo_path":"/work/taintwatch","projectPath":"/p","cwd":"/p"}`, MCPArguments{}},
		{`{"uri":"notes://today","url":"/api/users","id":3,"flag":true,"none":null}`, MCPArguments{}},
	} {
		if got := mcpArgs(t, tc.input); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s\n got %+v\nwant %+v", tc.input, got, tc.want)
		}
	}
}

func TestMCPArgumentBounds(t *testing.T) {
	many := func(n int) string {
		var p []string
		for i := range n {
			p = append(p, fmt.Sprintf("%q", fmt.Sprint("f", i)))
		}
		return `{"paths":[` + strings.Join(p, ",") + `]}`
	}
	if a := mcpArgs(t, many(mcpMaxValues)); a.Incomplete || len(a.Paths) != mcpMaxValues {
		t.Fatal("limit itself must be complete")
	}
	if a := mcpArgs(t, many(mcpMaxValues+1)); !a.Incomplete || len(a.Paths) != mcpMaxValues {
		t.Fatal("overflow must be reported")
	}
	deep := strings.Repeat(`{"a":`, 40) + `{"path":".env"}` + strings.Repeat("}", 40)
	if !mcpArgs(t, deep).Incomplete {
		t.Fatal("depth overflow must be reported")
	}
}

func TestMCPArgumentsIgnoreOtherTools(t *testing.T) {
	a, err := ToolEventInput{ToolName: "Task", ToolInput: json.RawMessage(`{"path":".env"}`)}.MCPArguments()
	if err != nil || !reflect.DeepEqual(a, MCPArguments{}) {
		t.Fatal(a, err)
	}
}

func FuzzMCPArguments(f *testing.F) {
	for _, s := range []string{`{"path":".env"}`, `{"command":["a"],"args":["b"]}`, `{"url":"file://%"}`, `{"a":[[{"sql":"x"}]]}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		a, _ := ToolEventInput{ToolName: "mcp__s__t", ToolInput: b}.MCPArguments()
		if n := len(a.Paths) + len(a.URLs) + len(a.Hosts) + len(a.SQL); n > mcpMaxValues {
			t.Fatal(n)
		}
	})
}
