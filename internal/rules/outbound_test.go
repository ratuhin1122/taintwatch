package rules

import (
	"strings"
	"testing"
)

// Names follow published MCP servers: GitHub, GitLab, Slack, Gmail, Notion,
// Atlassian, Linear, Sentry, Playwright, Chrome DevTools, filesystem, git,
// memory, Supabase, Vercel, Figma, Context7 and claude.ai connectors.
func TestOutboundTools(t *testing.T) {
	sends := strings.Fields(`
		github__create_issue github__issue_write github__add_issue_comment github__create_pull_request
		github__pull_request_review_write github__add_comment_to_pending_review github__create_or_update_file
		github__push_files github__create_repository github__fork_repository github__merge_pull_request
		github__create_gist github__create_branch gitlab__create_merge_request gitlab__create_note
		slack__slack_post_message slack__conversations_add_message slack__chat_postMessage slack__slack_reply_to_thread
		gmail__send_email 2b3dd04f-5245-4dc1-8509-fed0a0f076cf__send_message 2b3dd04f__reply 2b3dd04f__forward
		mail__send_draft composio__GMAIL_SEND_EMAIL composio__SLACK_SEND_MESSAGE
		notion__notion-create-pages 1a59c906__notion-update-page notion__API-post-page notion__notion-create-comment
		atlassian__addCommentToJiraIssue atlassian__createJiraIssue atlassian__createConfluencePage
		linear__create_issue linear__save_comment linear__save_issue sentry__update_issue
		calendar__create_event twitter__post_tweet social__post_status git__git_push
		playwright__browser_file_upload vercel__deploy_to_vercel supabase__deploy_edge_function
		x__create_draft_pull_request x__publish_post drive__share_file plugin_github_github__create_issue`)
	quiet := strings.Fields(`
		github__get_issue github__issue_read github__list_issues github__search_code github__get_file_contents
		github__pull_request_read github__list_pull_requests github__get_issue_comments github__list_commits
		slack__slack_get_channel_history slack__conversations_history slack__slack_list_channels slack__search_messages
		gmail__search_threads gmail__read_email gmail__get_message gmail__create_draft gmail__draft_email gmail__label_message
		x__issue_comment_list x__email_search x__get_share_link x__check_send_status
		notion__notion-search notion__notion-fetch atlassian__getJiraIssue sentry__get_issue_details sentry__search_events
		filesystem__read_file filesystem__write_file filesystem__edit_file filesystem__create_directory filesystem__move_file
		git__git_commit git__git_add git__git_status git__git_create_branch git__git_diff
		memory__create_entities memory__add_observations memory__read_graph sequential-thinking__sequentialthinking
		playwright__browser_navigate playwright__browser_click playwright__browser_snapshot playwright__browser_type playwright__browser_tabs
		chrome-devtools__new_page chrome-devtools__list_pages chrome-devtools__take_screenshot chrome-devtools__evaluate_script
		supabase__execute_sql supabase__apply_migration supabase__list_tables context7__resolve-library-id context7__query-docs
		figma__get_design_context ide__getDiagnostics ide__executeCode serena__find_symbol serena__replace_symbol_body serena__write_memory
		shell__run_command fetch__fetch time__get_current_time taskmaster__add_task`)
	for _, n := range sends {
		if d := Evaluate(mcpInput(t, "mcp__"+n, `{"body":"x"}`, true)); d.Action != Ask || d.RuleID != "TW010" {
			t.Errorf("%s must ask: %+v", n, d)
		}
		if d := Evaluate(mcpInput(t, "mcp__"+n, `{"body":"x"}`, false)); d.Action != Allow {
			t.Errorf("%s asked in a clean session: %+v", n, d)
		}
	}
	for _, n := range quiet {
		if d := Evaluate(mcpInput(t, "mcp__"+n, `{"body":"x"}`, true)); d.Action != Allow {
			t.Errorf("%s must not ask: %+v", n, d)
		}
	}
	for _, n := range []string{"SendMessage", "mcp__broken", "Task", "post_message"} {
		if outboundTool(n) && strings.HasPrefix(n, "mcp__") || len(outbound(Input{Tool: n})) > 0 {
			t.Errorf("%s is not an MCP tool", n)
		}
	}
}
