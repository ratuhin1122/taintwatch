#!/usr/bin/env python3
"""Turn raw spike captures into shareable golden inputs under testdata/real/.

Keeps every key and JSON type; replaces identities, paths and anything secret-shaped
in string values. Always read the output before committing it.

  python3 e2e/sanitize_captures.py [--captures spike/captures] [--out testdata/real]
  python3 e2e/sanitize_captures.py --self-test
"""
import argparse, getpass, json, re, sys
from pathlib import Path

ID_KEYS = {'session_id': 'real-session', 'tool_use_id': 'toolu_real', 'prompt_id': 'prompt-real', 'agent_id': 'agent-real',
           'transcript_path': '/home/user/.claude/projects/p/real-session.jsonl', 'scratchpad_dir': '/tmp/scratchpad'}
SECRET = re.compile(r'(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_\w{8,}|github_pat_\w{8,}|sk-[\w-]{8,}|(?i:bearer\s+[\w.~+/=-]+)'
                    r'|-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)'
                    r'|(?i:[\w-]*(?:password|secret|token|api_?key)["\']?\s*[=:]\s*["\']?[^\s"\',;]+)', re.S)
EMAIL = re.compile(r'[\w.+-]+@[\w-]+\.[\w.-]+')


def clean(v, key='', user=''):
    if isinstance(v, dict):
        return {k: clean(x, k, user) for k, x in v.items()}
    if isinstance(v, list):
        return [clean(x, '', user) for x in v]
    if not isinstance(v, str):
        return v
    if key in ID_KEYS:
        return ID_KEYS[key]
    v = re.sub(r'(/home/|/Users/)[^/\s"\']+', r'\1user', v)
    if len(user) > 2:
        v = re.sub(re.escape(user), 'user', v)
    return EMAIL.sub('user@example.com', SECRET.sub('[REDACTED]', v))


def name(p):
    tool = 'mcp' if p['tool_name'].startswith('mcp__') else p['tool_name'].lower()
    return f"{tool}-{'pre' if p['hook_event_name'] == 'PreToolUse' else 'post'}.json"


def self_test():
    fake = 'gh' + 'p_' + 'a' * 20
    got = clean({'session_id': 'x', 'cwd': '/home/bob/w', 'n': 1, 'tool_input': {'command': f'echo {fake} bob@corp.example'}, 'l': [True, None]}, user='bob')
    assert got == {'session_id': 'real-session', 'cwd': '/home/user/w', 'n': 1, 'tool_input': {'command': 'echo [REDACTED] user@example.com'}, 'l': [True, None]}, got
    assert name({'tool_name': 'mcp__a__b', 'hook_event_name': 'PostToolUse'}) == 'mcp-post.json'
    print('self-test ok')


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('--captures', type=Path, default=Path('spike/captures'))
    a.add_argument('--out', type=Path, default=Path('testdata/real'))
    a.add_argument('--self-test', action='store_true')
    a = a.parse_args()
    if a.self_test:
        return self_test()
    a.out.mkdir(parents=True, exist_ok=True)
    found = {}
    for f in sorted(a.captures.glob('*.json'), key=lambda f: f.stat().st_mtime):
        p = json.loads(f.read_text(encoding='utf-8'))
        if p.get('session_id') != 'smoke' and p.get('tool_name'):
            found[name(p)] = p  # newest capture of each kind wins
    for n, p in found.items():
        (a.out / n).write_text(json.dumps(clean(p, user=getpass.getuser()), indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
        print('wrote', a.out / n)
    missing = [f'{t}-{e}.json' for t in ('read', 'webfetch', 'bash', 'mcp') for e in ('pre', 'post') if f'{t}-{e}.json' not in found]
    if missing:
        sys.exit('missing: ' + ', '.join(missing))


if __name__ == '__main__':
    main()
