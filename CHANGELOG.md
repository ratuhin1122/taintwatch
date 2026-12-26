# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Cross-platform GoReleaser snapshots with archives, SHA-256 checksums and SPDX SBOMs.
- Tag-triggered release workflow with version/changelog checks and keyless checksum signing.
- Advisory govulncheck/gosec CI reports and pinned action commits.
- `make e2e`: end-to-end tests against the compiled binary; see `e2e/REPORT.md`.
- `allow` and `disallow` write audit records.
- MCP tool calls are checked by the existing rules: paths, URLs, hosts, shell commands and
  destructive SQL in their arguments. See `docs/RULES.md`.
- TW010 asks before an MCP tool posts or sends content in a tainted session.
- TW011 asks before running or installing a package that the project does not declare and that is
  not widely used, in a tainted session.
- TW012 asks before a recognized step that gives administrator rights, in a tainted session.
- Commands run through `su -c`, `doas`, `pkexec` and `runuser` are checked like those run through `sudo`.
- JavaScript given to browser MCP tools is checked for addresses outside the allowlist.
- Experimental: untrusted results carry a note (`classifierContext`) for Claude Code's auto mode
  classifier.
- Demo GIF rendered from recorded binary output (`scripts/demo-capture.py`, `scripts/demo-render.py`).

### Changed

- `clear` asks for confirmation; non-interactive use needs `--yes`.
- Replay snapshot version is now 5; older snapshots are reported as unreplayable.

### Fixed

- Parallel hooks no longer lose a decision or a taint source when the state lock is busy.
- Shell analysis covers `exec`, curl/wget upload options, literal `echo | xargs`, `cd`/`pushd`
  with `$HOME`, `--` or flags, `ln`, `rm -Rf`, `openssl base64 -d`, and `gh` options before
  the subcommand. `rm --force file` no longer counts as recursive.
- Renamed or computed Taintwatch commands (`clear --session ... --reason`, `uninstall`) ask.
- The launcher applies the fail mode when the binary is broken and ignores relative state paths.
- A closed output pipe gives the documented exit code instead of ending the hook with SIGPIPE.
- A slow disk no longer drops the closed-mode warning after a post-hook deadline.
- Bearer tokens directly after an underscore are redacted.
- TW009 recognises a URL from untrusted content when invisible characters, Markdown marks, quotes
  or a colon are attached to it.
- `curl -d @file` and other body or header values containing `@` no longer count as a destination.
