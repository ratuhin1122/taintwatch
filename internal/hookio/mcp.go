package hookio

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

const (
	mcpMaxDepth  = 16
	mcpMaxValues = 128
)

// MCPArguments holds the action facts found in an MCP tool input. MCP servers
// define their own schemas, so facts come from argument names, not from a
// verified schema. Free text such as a message body is never collected.
type MCPArguments struct {
	Paths, URLs, Hosts, SQL []string
	Command                 string
	// Incomplete means the input exceeded a bound, so facts may be missing.
	Incomplete bool
}

// MCPArguments extracts action facts from an mcp__* tool input. Other tools
// return no facts.
func (in ToolEventInput) MCPArguments() (MCPArguments, error) {
	var args MCPArguments
	if !strings.HasPrefix(in.ToolName, "mcp__") {
		return args, nil
	}
	var root map[string]any
	if err := json.Unmarshal(in.ToolInput, &root); err != nil {
		return args, fmt.Errorf("decode MCP arguments: %w", err)
	}
	w := mcpWalker{args: &args}
	w.object(root, 0)
	args.Command = strings.Join(w.commands, "\n")
	return args, nil
}

type mcpWalker struct {
	args     *MCPArguments
	commands []string
	count    int
}

func (w *mcpWalker) object(o map[string]any, depth int) {
	keys := make([]string, 0, len(o))
	for k := range o {
		keys = append(keys, k)
	}
	sort.Strings(keys) // stable evidence and bounds
	var argv []any
	for _, k := range keys {
		if n := normalKey(k); n == "args" || n == "arguments" || n == "argv" {
			argv, _ = o[k].([]any)
		}
	}
	for _, k := range keys {
		key := normalKey(k)
		if commandKey(key) {
			w.command(key, o[k], argv)
		}
		w.value(key, o[k], depth)
	}
}

func (w *mcpWalker) value(key string, v any, depth int) {
	if depth > mcpMaxDepth {
		w.args.Incomplete = true
		return
	}
	switch v := v.(type) {
	case map[string]any:
		w.object(v, depth+1)
	case []any:
		for _, item := range v {
			w.value(key, item, depth+1)
		}
	case string:
		w.text(key, v)
	}
}

func (w *mcpWalker) text(key, s string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return
	}
	switch {
	case proseKey(key) || commandKey(key):
	case codeKey(key):
		w.code(s)
	case sqlKey(key):
		w.add(&w.args.SQL, s)
	case hostKey(key):
		w.add(&w.args.Hosts, s)
	case urlKey(key), strings.Contains(s, "://") && !strings.ContainsAny(s, " \t\r\n"):
		w.location(s, urlKey(key))
	case pathKey(key):
		w.add(&w.args.Paths, s)
	}
}

// location separates file URLs from network destinations. Other schemes name
// server-specific resources, whose meaning is unknown.
func (w *mcpWalker) location(s string, named bool) {
	scheme, _, ok := strings.Cut(s, "://")
	if !ok {
		// Browsers and fetchers accept "host/path". A leading slash or dot is a
		// path relative to an unknown base, and "a:b" is an opaque URI.
		first, _, _ := strings.Cut(s, "/")
		if named && strings.Contains(first, ".") && !strings.HasPrefix(s, ".") && !strings.ContainsAny(s, " \t\r\n") {
			w.add(&w.args.URLs, "https://"+s)
		}
		return
	}
	switch strings.ToLower(scheme) {
	case "http", "https", "ws", "wss", "ftp", "ftps", "sftp", "ssh":
		w.add(&w.args.URLs, s)
	case "file":
		if u, err := url.Parse(s); err == nil && u.Path != "" {
			w.add(&w.args.Paths, u.Path)
		} else {
			w.add(&w.args.Paths, s[len("file://"):])
		}
	}
}

func (w *mcpWalker) command(key string, v any, argv []any) {
	switch v := v.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return
		}
		if key != "commands" {
			for _, a := range argv {
				if s, ok := a.(string); ok {
					v += " " + quote(s)
				}
			}
		}
		w.addCommand(v)
	case []any:
		var words []string
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				continue // nested objects are visited by value
			}
			if key == "commands" {
				w.addCommand(s)
			} else {
				words = append(words, quote(s))
			}
		}
		if len(words) > 0 {
			w.addCommand(strings.Join(words, " "))
		}
	}
}

func (w *mcpWalker) addCommand(s string) {
	if w.count++; w.count > mcpMaxValues {
		w.args.Incomplete = true
		return
	}
	w.commands = append(w.commands, s)
}

func (w *mcpWalker) add(list *[]string, s string) {
	if w.count++; w.count > mcpMaxValues {
		w.args.Incomplete = true
		return
	}
	*list = append(*list, s)
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func normalKey(k string) string {
	return strings.NewReplacer("_", "", "-", "", ".", "", " ", "").Replace(strings.ToLower(k))
}

func oneOf(s string, options string) bool {
	return strings.Contains(" "+options+" ", " "+s+" ")
}

func proseKey(k string) bool {
	return oneOf(k, "body content contents text message messages description title summary comment prompt instructions instruction note notes subject oldstring newstring oldtext newtext oldstr newstr filetext")
}
func commandKey(k string) bool { return oneOf(k, "command commands cmd commandline shellcommand") }
func sqlKey(k string) bool {
	return oneOf(k, "sql query queries statement statements sqlquery sqlstatement")
}
func hostKey(k string) bool { return oneOf(k, "host hostname") }
func urlKey(k string) bool {
	return oneOf(k, "uri uris href link links endpoint webhook") || strings.HasSuffix(k, "url") || strings.HasSuffix(k, "urls") || strings.HasSuffix(k, "uri")
}

// pathKey excludes locations of a whole repository or workspace. They say where
// a tool works, not which file it reads or writes.
func pathKey(k string) bool {
	for _, p := range []string{"repo", "project", "workspace", "root", "cwd", "workingdir", "workdir"} {
		if strings.HasPrefix(k, p) {
			return false
		}
	}
	if oneOf(k, "source sources src destination dest dst target from to input output pathinproject") {
		return true
	}
	for _, s := range []string{"path", "paths", "file", "files", "filename", "filenames", "dir", "directory", "directories", "folder"} {
		if strings.HasSuffix(k, s) {
			return true
		}
	}
	return false
}
