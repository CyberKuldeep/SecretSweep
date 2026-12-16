# SecretSweep

AI-written code leaks secrets in predictable places: provider keys pasted into frontend files, `.env` committed to git, tokens inside MCP server configs. SecretSweep scans your working tree — and optionally your git history — for exactly those patterns, and never prints a secret value.

## Features

- Provider patterns: AWS access keys, GitHub tokens, Slack tokens, Stripe secret keys, Razorpay secrets, Google API keys, private-key blocks, JWTs, and generic hard-coded `api_key = "…"` assignments (placeholders and env-var references are ignored)
- Knows public identifiers from secrets: Stripe publishable keys (`pk_…`) and Razorpay key IDs (`rzp_…`) are reported as `info` only and do not fail the scan
- Frontend exposure: a secret in `.js/.jsx/.ts/.tsx/.html/.vue/.svelte` is bumped in severity and flagged `FRONTEND-EXPOSED`
- `.env` present in the tree, and `.env` not covered by `.gitignore`
- Secrets inside MCP config `env` blocks (`mcp.json`, `.mcp.json`, `claude_desktop_config.json`)
- `--history` also scans `git log -p` added lines (deleting a file does not un-leak a secret — rotate it)
- Allowlist file (`rule:path-glob` or `path-glob` per line), `--json` and SARIF-lite (`--format sarif`) output
- `--hook` installs a pre-commit hook into `.git/hooks/pre-commit` (only when explicitly asked)
- Values are never printed: findings show type, `file:line` and `<redacted len=N>` only. Binary and >1 MB files are skipped; `.git`, `node_modules`, `venv` and similar dirs are not scanned

## Install

```bash
git clone https://github.com/CyberKuldeep/SecretSweep.git
cd SecretSweep
pip install .
```

Python 3.11+; standard library only, no dependencies.

## Usage

```bash
secretsweep .                          # scan the working tree
secretsweep . --history                # also scan git history
secretsweep . --json                   # machine-readable report
secretsweep . --format sarif           # SARIF-lite for code-scanning tools
secretsweep . --allowlist allow.txt    # suppress accepted findings
secretsweep . --hook                   # install the pre-commit hook
secretsweep examples/demo-app          # bundled demo (fake secrets, see below)
```

Exit codes: `0` clean, `1` findings, `2` usage error.

## Example output

Real output from the bundled example (`secretsweep examples/demo-app`, exit code 1):

```text
SecretSweep 0.1.0 - scanned 4 file(s)
Findings: critical=3, high=3, medium=1, low=0, info=2

[CRITICAL] generic-assignment: Hard-coded credential assignment
  examples/demo-app/mcp.json:7  value: <redacted len=23>
  note: Secret inside MCP config env block - these files get shared/committed often.
[CRITICAL] generic-assignment: Hard-coded credential assignment
  examples/demo-app/src/config.js:5  value: <redacted len=25>
  note: FRONTEND-EXPOSED: secret in a client-side file ships to every browser.
[CRITICAL] generic-assignment: Hard-coded credential assignment
  examples/demo-app/src/config.js:6  value: <redacted len=25>
  note: FRONTEND-EXPOSED: secret in a client-side file ships to every browser.
[HIGH] generic-assignment: Hard-coded credential assignment
  examples/demo-app/server.py:5  value: <redacted len=24>
[HIGH] generic-assignment: Hard-coded credential assignment
  examples/demo-app/server.py:6  value: <redacted len=24>
[HIGH] generic-assignment: Hard-coded credential assignment
  examples/demo-app/server.py:7  value: <redacted len=26>
[MEDIUM] env-not-ignored: .env is not covered by .gitignore
  examples/demo-app/.gitignore  value: <redacted>
  note: Add a line containing exactly: .env
[INFO] stripe-publishable-key: Stripe publishable key (safe to expose)
  examples/demo-app/src/config.js:7  value: <redacted len=29>
  note: Publishable keys are designed for browsers; listed for visibility only.
[INFO] razorpay-key-id: Razorpay key ID (public identifier)
  examples/demo-app/src/config.js:8  value: <redacted len=22>
  note: Key IDs are public; the paired Razorpay secret is what must stay server-side.
```

## How it works

Files are walked (skipping VCS/dependency dirs, binaries and large files) and matched line-by-line against provider and generic-assignment patterns. Severity is adjusted by context: client-side file or MCP `env` block bumps it up; publishable keys and key IDs stay `info`. History mode parses added lines from `git log -p` the same way. Only the secret's type, location and length are ever reported.

## About the example secrets

Everything under `examples/` is **clearly fake** and exists only so the
scanner has something to find. Demo values are deliberately not
provider-shaped, so GitHub secret scanning does not alert on them;
SecretSweep flags them as hard-coded credential assignments (provider
patterns are covered by tests, which assemble fake secrets at runtime so
the test suite itself stays scanner-clean).

## Roadmap

- Entropy-based detection for unknown token formats
- Staged-files-only mode for faster pre-commit runs
- More providers (cloud, payment and AI APIs)

## Authorized use

Use this tool only on code, configs and repositories you own or are explicitly authorized to assess. It is a defensive, read-only scanner: it never executes the files it inspects. Findings are heuristic — review each one before acting, and rotate any real secret that was exposed.

## License

MIT — see [LICENSE](LICENSE).

Built by Veylance Security — Want a complete VAPT? Book a free 30-minute scoping call: contact@veylancesecurity.com
