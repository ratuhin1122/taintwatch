package hookio

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Browser MCP servers run JavaScript given as an argument. Like the shell
// analysis this is best-effort: it reads literals and does not evaluate code.
var (
	codeEscape = regexp.MustCompile(`\\(?:/|x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|u\{[0-9A-Fa-f]{1,6}\})`)
	codeURL    = regexp.MustCompile("(?i)\\b(https?|wss?|ftps?):[/\\\\]+([^\\s\"'`<>)/\\\\][^\\s\"'`<>)]*)")
	// '//host/x' takes the scheme of the page.
	codeSchemeless = regexp.MustCompile("[\"'`][/\\\\]{2}([\\w-]+(?:\\.[\\w-]+)+[^\\s\"'`<>)]*)")
	codeRequest    = regexp.MustCompile("\\b(?:(?:fetch|goto|sendBeacon|WebSocket|EventSource|importScripts)\\s*\\(|request\\s*\\.\\s*(?:get|post|put|patch|delete|head)\\s*\\(|\\.open\\s*\\(\\s*[\"'`]\\w+[\"'`]\\s*,)\\s*")
	// codeFixed matches a first argument whose host is certain: an absolute URL
	// with a complete host, a path on the current site, or a local URL.
	codeFixed = regexp.MustCompile("(?i)^[\"'`](?:(?:https?|wss?)://[\\w.:\\[\\]-]+(?:[/?#]|[\"'`]\\s*[,)])|(?:data|blob|about):|/[\\w.~%?#$-]|[?#]|[\\w./?=&%-]+[\"'`]\\s*[,)])")
	codeFile  = regexp.MustCompile(`\b(?:setInputFiles|setFiles|readFile|readFileSync|createReadStream)\s*\(([^)]*)`)
	codeText  = regexp.MustCompile("\"[^\"]*\"|'[^']*'|`[^`]*`")
)

func codeKey(k string) bool {
	return oneOf(k, "code function script expression js javascript jscode pagefunction")
}

// code collects network destinations and local files named in JavaScript. A
// request to a computed address adds an empty host, which no allowlist contains.
func (w *mcpWalker) code(s string) {
	s = codeEscape.ReplaceAllStringFunc(s, func(e string) string {
		if e == `\/` {
			return "/"
		}
		n, err := strconv.ParseUint(strings.Trim(e[2:], "{}"), 16, 32)
		if err != nil {
			return e
		}
		return string(rune(n))
	})
	unique := func(list *[]string, v string) {
		if !slices.Contains(*list, v) {
			w.add(list, v)
		}
	}
	for _, m := range codeURL.FindAllStringSubmatch(s, -1) {
		unique(&w.args.URLs, strings.ToLower(m[1])+"://"+m[2])
	}
	for _, m := range codeSchemeless.FindAllStringSubmatch(s, -1) {
		unique(&w.args.URLs, "https://"+m[1])
	}
	for _, m := range codeRequest.FindAllStringIndex(s, -1) {
		if !codeFixed.MatchString(s[m[1]:]) {
			unique(&w.args.Hosts, "")
			break
		}
	}
	for _, m := range codeFile.FindAllStringSubmatch(s, -1) {
		for _, lit := range codeText.FindAllString(m[1], -1) {
			if lit = lit[1 : len(lit)-1]; lit != "" {
				unique(&w.args.Paths, lit)
			}
		}
	}
}
