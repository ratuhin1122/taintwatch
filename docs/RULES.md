# Pre-tool action checks (M1.5)

`taintwatch hook pre [--fail-mode open|closed]` loads the session snapshot and
evaluates the Go rule table with the loaded YAML policy and rule overrides.
See [policy.md](policy.md). No hook is installed automatically. Only `hookio` decodes tool arguments and
writes Claude Code output. Safe actions emit `{}` with exit 0, preserving native
permissions. Risk matches emit a verified PreToolUse `ask`, also with exit 0.
No default rule denies. Every evaluated decision is recorded with its stable rule
ID, reason, evidence, and state provenance; raw command bodies are omitted.

Rules run in this order: TW006 self-protection, TW007 decode-and-run, TW001 secret
read, TW003 publication, TW004 destruction, TW005 protected write, TW002 egress,
TW010 outbound MCP action, TW011 untrusted package, TW012 privilege escalation, TW008 uncertain shell analysis, TW009 value provenance. TW006 and TW007 apply even when clean; the rest
require session taint. The strongest matching action wins (deny, ask, allow), with
table order breaking ties; default force-push still reports TW003. Tainted
reasons include the latest recorded source tool and its UTC time.

TW009 additionally names the matched indicator's source tool, which can differ
from the latest taint event. It asks on exact and enumerated encoded matches in
sensitive-action arguments; bare allowlisted hostnames alone are excluded. Ordinary
source reads and printed references do not ask solely because their path was supplied. See [VALUEMATCH.md](VALUEMATCH.md) for bounds and gaps.

TW002 uses exact host matching, never domain suffix matching. In a curl command, `@`
in a body, form or header value names a file or text, not a host; if curl has an
option the parser does not know, such values still count as possible destinations. Unknown destinations
ask. Default allowed hosts are github.com, api.github.com, raw.githubusercontent.com,
objects.githubusercontent.com, registry.npmjs.org, pypi.org, files.pythonhosted.org,
proxy.golang.org, and sum.golang.org. Redirects, DNS results, SSH aliases and Git
remote configuration are not resolved. These host exceptions are not a promise
that sending secrets to an allowed host is safe.

The parser uses mvdan.cc/sh/v3/syntax v3.15.0: [module declaration](https://github.com/mvdan/sh/blob/v3.15.0/go.mod).
It visits Bash syntax without executing anything, retaining commands, pipelines,
lists, redirections, heredocs, substitutions and subshells. Literal quoting and
common wrappers are recognized, including `sudo`, `doas`, `pkexec`, `runuser -u` and the
`-c` string of `su` and `runuser`. Literal shell `-c` scripts and eval are inspected
recursively, capped at eight levels; input is capped at 64 KiB. Unresolved
expansions and parse failures ask in tainted sessions through TW008.

## MCP actions

Inputs of `mcp__<server>__<tool>` calls are turned into the same facts as built-in
tool calls, then judged by the same rules.

| Argument name (case, `_` and `-` ignored) | Used as | Rules |
| --- | --- | --- |
| ends in `path`, `file`, `filename`, `dir`, `directory`, `folder` (or plural); `source`, `destination`, `from`, `to` and similar; `file://` URIs | file path | TW001, TW005, TW006, TW009 |
| ends in `url` or `uri`; `href`, `link`, `endpoint`, `webhook`; any value that is one network URL; `host`, `hostname` | network destination | TW002, TW009 |
| `command`, `commands`, `cmd`, `commandline`, `shellcommand`, with sibling `args` | Bash source | all shell rules |
| `code`, `function`, `script`, `expression` and similar | JavaScript: addresses in it, requests to a computed address, and files given to `setInputFiles` or `readFile` | TW001, TW002, TW009 |
| `sql`, `query`, `statement` (or plural) | SQL | TW004 for `DROP TABLE/DATABASE/SCHEMA`, `TRUNCATE`, `DELETE` without `WHERE` |

The tool name decides whether a path is read or written: `read_file` reads,
`write_file` writes, `move_file` does both. An unknown name counts as both. Tools
named like a search never have their query read as SQL.

Not used: message text (`body`, `content`, `text`, `title`, `message` and similar)
and arguments starting with `repo`, `project`, `workspace`, `root` or `cwd`, which
say where a tool works. At most 128 values and 16 levels are read; a larger input
asks through TW008 after taint. `trusted_servers` stops a server's results from
tainting; it does not exempt its actions.

To use a local app through a browser MCP server without asks, run
`taintwatch allow domain localhost`.

## TW010: outbound MCP action

After taint, asks before an MCP tool posts, sends or publishes content. The
decision uses the tool name only, because any argument can carry private text:

- A sending verb asks: `send`, `post`, `reply`, `publish`, `share`, `upload`,
  `push`, `deploy` and similar.
- A changing verb (`create`, `add`, `update`, `save`, `merge` and similar) asks
  when the object is one other people see, such as an issue, comment, message,
  page or event, or when the server is a known online service such as GitHub.
- If the first verb reads (`get`, `list`, `search`), it does not ask.

Local work does not ask: filesystem writes, `git_commit`, memory notes, browser
clicks and email drafts. A tool with several modes is judged by its name, so some
harmless calls can ask. The rule cannot tell a comment you requested from one an
attacker wanted; the ask is where you check. To turn it off, in the user policy:

```yaml
version: 1
rules:
  TW010:
    enabled: false
```

## TW011: untrusted package

After taint, asks before a command downloads a package to run or install it, such
as `npx`, `npm install NAME`, `pip install NAME`, `uvx`, `go run HOST/PATH@v` or
`cargo install`. It stays quiet when:

- a dependency file between the current directory and the repository root names
  the package: `package.json`, `requirements*.txt`, `pyproject.toml`, `Pipfile`,
  `go.mod` or `Cargo.toml`;
- `npx` would run a program already in `node_modules/.bin`;
- the name is on a fixed list of about 290 widely used packages and a few npm
  scopes in `internal/pkgref/known.go`;
- no package is named (`npm install`, `npm ci`, `pip install -r FILE`), or the
  operand is a local path.

It always asks for a package from a URL, a git repository, a GitHub `user/repo` or
an npm alias (`react@npm:other`), and for a registry option whose host is not in
`egress.allow_domains`. Lockfiles are not consulted.

If an install or run command in earlier untrusted content named the same package,
the reason says which tool returned it. Up to 16 such names per result are kept
in session state. Taintwatch never contacts a registry.

## TW012: privilege escalation

After taint, asks before a recognized step that gives administrator rights now or
prepares them for later:

- reading `/etc/shadow`, `/etc/gshadow` or the sudo rules;
- writing, or changing the owner or mode of, `/etc/passwd`, `/etc/group`,
  `/etc/shadow`, `/etc/sudoers`, `/etc/sudoers.d`, `/etc/doas.conf`, `/etc/pam.d`
  or `/etc/polkit-1`, and `visudo` unless it only checks;
- adding a user to an administrator group (`sudo`, `wheel`, `admin`, `docker` and
  similar) or creating one with user ID 0;
- setting setuid or setgid bits with `chmod` or `install`, and `setcap`;
- starting a `docker`, `podman` or `nerdctl` container with `--privileged`, a
  broad `--cap-add`, or a mount of `/`, `/etc` or the Docker socket.

`sudo` alone does not ask, because `sudo apt-get install` is ordinary work; the
command after it is checked by every rule. An interactive root shell (`su`,
`sudo -i`) asks through TW008. Once a program runs as root, hooks cannot see or
limit what it does; use a container or virtual machine for that.

## TW007: decode and execute (M2.4)

`internal/detect/decoderun` uses the retained Bash AST, not the flattened command
list. It follows decoder stdout through connected pipelines, command/process
substitutions, here-strings, executable heredoc input, and simple variable
assignments into eval, source, shell `-c`, or interpreter script input. Supported
decoders include base64 `-d`/`--decode`/`-D`, xxd `-r` (including `-r -p`), and
openssl `enc -d`, `base64 -d` and cipher names such as `aes-256-cbc -d`. Interpreter sinks include sh/bash/zsh/dash/ksh, Python versions,
node/nodejs, perl and ruby. Static quoting and common wrappers are resolved.

Literal Python `-c` and Node `-e`/`--eval` arguments receive a bounded expression
scan that tracks decoder results into execution calls, including simple local
assignments. This scanner understands call nesting and skips comments/quoted
data; it is not a complete Python or JavaScript parser. It does not decode
payloads, execute scripts, import modules, or inspect file contents.

Default matches always ask, in clean and tainted sessions, with the reason
`This command decodes data and executes it`. Explicit policy overrides still
apply as documented above. Download-to-execution remains covered with a separate
factual download reason. All detector evidence is constant text, without payloads.

Redirection to a regular output file, a later unrelated shell command, encoding
without a decode flag, printing decoded data, and passing decoded stdin to an
interpreter running an independent literal script do not by themselves match
TW007. Other rules can still ask about those actions, particularly TW008 in a
tainted session. See [LIMITATIONS.md](LIMITATIONS.md); benign-corpus false-positive
measurement is deferred to M3, not inferred from the unit cases.

Package manifests are protected conservatively even when the proposed content
does not contain scripts. `truncate` asks for any operand unless a caller supplies
a tracked-file list; hooks do not spawn Git. Self-protection recognizes conventional
Taintwatch paths, the actual state home, hook files and Claude settings. The
shell file-operand extractors are conservative candidates, not syscall tracing.

Errors default to open (diagnostic and `{}`). Closed errors return ask. A known
risk decision is retained if auditing fails. Input, filesystem and output failures
can prevent durable audit records; diagnostics are the fallback. A worker deadline
uses a 1.8-second context budget (1.35 seconds for evaluation, the remainder for
output); the process watchdog is two seconds. A broken output pipe cannot
reliably transmit an ask: closed pre-hooks use the documented blocking exit 2
as a last resort, while open pre-hooks and all post-hooks exit 0. A closed pipe is reported as a write
error instead of ending the hook with SIGPIPE. Until policy
loading establishes a mode, timeout handling is conservative (closed), unless
an explicit `--fail-mode open` was supplied. Evaluation deadline expiry now asks
even in open mode. Dated performance results are in [HARDENING.md](HARDENING.md);
the large-state fixture missed the median target on several paths.

See [LIMITATIONS.md](LIMITATIONS.md). Real Claude Code payload captures remain pending.
