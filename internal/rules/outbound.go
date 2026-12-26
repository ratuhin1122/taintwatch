package rules

import "strings"

// Hooks receive no description of an MCP action except its tool name, so TW010
// reads the name as a verb plus an object. Any argument can carry private text,
// so arguments are not inspected.
var (
	readVerbs = words("read get list search view show find fetch lookup query describe count check download export watch wait")
	// sendVerbs deliver content by themselves.
	sendVerbs = words("send publish post broadcast tweet forward reply comment share invite notify announce submit upload push email deploy")
	// nounVerbs are also nouns: "issue_comment_list" reads.
	nounVerbs = words("post comment share email")
	// changeVerbs send only when other people see the changed object. Browser
	// verbs such as new_page and open_page are left out.
	changeVerbs = words("create add write update edit insert append schedule merge fork put save")
	sharedNouns = words("issue issues ticket tickets comment comments review reviews pull pr prs release releases gist gists snippet discussion discussions message messages email emails mail page pages post posts thread threads event events invitation share webhook repository repo")
	// remoteServers keep their content on a service, so any change goes there.
	remoteServers = words("github gitlab bitbucket slack discord teams telegram whatsapp gmail outlook jira atlassian confluence linear notion asana trello clickup hubspot zendesk intercom gdrive dropbox sharepoint")
	// A draft of these is already visible to others; an email draft is not.
	visibleDrafts = words("pull pr prs release releases issue issues")
)

func words(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

func hasWord(ws []string, set map[string]bool) bool {
	for _, w := range ws {
		if set[w] {
			return true
		}
	}
	return false
}

// outboundTool reports whether an MCP tool name says it posts or sends content.
func outboundTool(tool string) bool {
	server, name, ok := strings.Cut(strings.TrimPrefix(tool, "mcp__"), "__")
	if !ok {
		return false
	}
	ws := nameWords(name)
	if contains("draft", ws...) && !contains("send", ws...) && !hasWord(ws, visibleDrafts) {
		return false
	}
	// The first verb is the action: get_comments reads, add_comment sends.
	for _, w := range ws {
		switch {
		case readVerbs[w]:
			return false
		case sendVerbs[w] && !(nounVerbs[w] && hasWord(ws, readVerbs)):
			return true
		case changeVerbs[w]:
			return hasWord(ws, sharedNouns) || hasWord(nameWords(server), remoteServers)
		}
	}
	return false
}

func outbound(in Input) []string {
	if in.MCP != nil && outboundTool(in.Tool) {
		return []string{"outbound MCP action"}
	}
	return nil
}
