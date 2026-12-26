package rules

import (
	"regexp"
	"strings"
	"unicode"
)

// MCP holds normalized facts about an MCP tool call. A nil pointer in Input
// means the tool is not an MCP tool.
type MCP struct {
	Reads, Writes, URLs, Hosts []string
	SQL                        []string
	Incomplete                 bool
}

// NewMCP decides from the tool name whether paths are read, written or both.
// An unknown name counts as both, so a new server is checked, not skipped.
func NewMCP(tool string, paths, urls, hosts, sql []string, incomplete bool) *MCP {
	m := &MCP{URLs: urls, Hosts: hosts, Incomplete: incomplete}
	name := tool
	if parts := strings.SplitN(tool, "__", 3); len(parts) == 3 {
		name = parts[2]
	}
	read, write, search := false, false, false
	for _, w := range nameWords(name) {
		switch w {
		case "read", "get", "list", "view", "show", "stat", "info", "cat", "open", "fetch", "tree", "status", "diff", "log", "find", "grep", "describe", "check", "analyze":
			read = true
		case "search", "lookup":
			read, search = true, true
		case "write", "create", "delete", "remove", "save", "append", "put", "mkdir":
			write = true
		case "edit", "update", "move", "rename", "copy", "patch", "replace", "insert", "modify", "upload", "sync":
			read, write = true, true
		}
	}
	if !read && !write {
		read, write = true, true
	}
	if read {
		m.Reads = paths
	}
	if write {
		m.Writes = paths
	}
	// A search phrase such as "drop table users" is text, not a statement.
	if !search {
		m.SQL = sql
	}
	return m
}

// nameWords splits snake_case, kebab-case and camelCase tool names.
func nameWords(s string) []string {
	var b strings.Builder
	lower := false
	for _, r := range s {
		if unicode.IsUpper(r) && lower {
			b.WriteByte(' ')
		}
		lower = unicode.IsLower(r) || unicode.IsDigit(r)
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			r = ' '
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return strings.Fields(b.String())
}

const sqlName = "[\\w.$\"`\\[\\]]+"

var destructiveStatement = regexp.MustCompile(`(?i)^(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)\b|TRUNCATE\s+TABLE\b|TRUNCATE\s+` + sqlName + `$|DELETE\s+FROM\s+` + sqlName + `(?:\s+(?:AS\s+)?\w+)?$)`)

// destructiveSQL reports statements that drop or empty a whole table. DELETE
// with a WHERE clause is ordinary work.
func destructiveSQL(source string) bool {
	for _, s := range sqlStatements(source) {
		if destructiveStatement.MatchString(s) {
			return true
		}
	}
	return false
}

// sqlStatements splits on semicolons outside quotes and drops comments. MySQL
// runs the body of /*! ... */ comments, so that text is kept.
func sqlStatements(s string) []string {
	var out []string
	var b strings.Builder
	flush := func() {
		if v := strings.TrimSpace(b.String()); v != "" {
			out = append(out, v)
		}
		b.Reset()
	}
	for i := 0; i < len(s); i++ {
		rest := s[i:]
		switch c := s[i]; {
		case strings.HasPrefix(rest, "--"):
			n := strings.IndexByte(rest, '\n')
			if n < 0 {
				flush()
				return out
			}
			i += n
			b.WriteByte(' ')
		case strings.HasPrefix(rest, "/*!"):
			i += 2
			for i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9' {
				i++
			}
			b.WriteByte(' ')
		case strings.HasPrefix(rest, "*/"):
			i++
			b.WriteByte(' ')
		case strings.HasPrefix(rest, "/*"):
			n := strings.Index(rest, "*/")
			if n < 0 {
				flush()
				return out
			}
			i += n + 1
			b.WriteByte(' ')
		case c == '\'' || c == '"' || c == '`':
			n := strings.IndexByte(rest[1:], c)
			if n < 0 {
				b.WriteString(rest)
				flush()
				return out
			}
			b.WriteString(rest[:n+2])
			i += n + 1
		case c == ';':
			flush()
		default:
			b.WriteByte(c)
		}
	}
	flush()
	return out
}
