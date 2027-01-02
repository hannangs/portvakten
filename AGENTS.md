# AGENTS.md

Instructions for AI agents (Claude Code, OpenCode, Codex, etc.) working in the
Portvakten project. Read this before making changes. A human reviews and approves
every change before it is merged.

## Project map

Portvakten is an SSH brute-force detector written in Bash. It reads a log file,
counts failed SSH logins per IP, and flags IP addresses that exceed a threshold.

| Path | Purpose |
|---|---|
| `portvakten.sh` | Main script: argument parsing, validation, log analysis |
| `test-auth.log` | Sample log for testing (safe, documentation IP ranges) |
| `README.md` | Human documentation: purpose, inline flowchart, usage, flags |
| `.gitignore` | Excludes secrets (`.env`, `*.key`) and output files (`*.csv`) |

## Code standard

- Language is Bash; the script must pass `shellcheck` with no warnings.
- Always quote variables (`"$VAR"`) to avoid word-splitting.
- Exit codes: `0` on success/help/version, `1` on any error. No uncontrolled crashes.
- Errors go to stderr (`>&2`) with a clear `[ERROR] ...` message.
- Each section has a short comment explaining why, in the existing style.
- Take the IP from after `from` in the log line (never the first IP-looking token)
  to avoid log injection.

## Guardrails and limitations for agents

Agents must NOT:
- Commit secrets, tokens, API keys, `.env` files, or real personal data. Real IP
  addresses count as personal data under GDPR, so use the sample log. The AbuseIPDB
  key used by `--enrich` is read only from the `ABUSEIPDB_API_KEY` environment
  variable, never a flag, a file, or the repo; tests stub the network via the
  `PV_ABUSE_FETCH` hook so they need no key and make no real requests.
- Weaken or remove the security logic (log-injection protection, input validation).
- Run destructive or system-changing commands (`rm -rf`, `chmod 777`, installs)
  without explicit human approval.
- Push directly to `main` (it is protected) or merge their own pull requests.

Agents MUST:
- Run `shellcheck portvakten.sh` and test the script before opening a pull request.
- Work on a feature branch (`feat/...`, `fix/...`, `security/...`, `docs/...`) and
  open a pull request for human review.
- Apply the relevant skill in `.opencode/skills/` and note which skills were used in
  the pull request.
- State in each pull request what changed, why, how AI was used, and which tests ran.
- Author commits under the AI's own identity (for example `Claude
  <noreply@anthropic.com>`), not a human's, with an `Assisted-by: Claude` trailer. The
  disclosure lives in the authorship and the trailer, never in a human byline; a human
  still reviews and merges.

## Skills

Reusable Agent Skills live in `.opencode/skills/`. Load and apply the relevant one
for the task, and record which skills were applied in the pull request.

| Skill | Use it when |
|---|---|
| `security-review` | Parsing log lines or other attacker-controlled text. Checks for the log-injection and detection-suppression bug class. |
| `test-with-teeth` | Writing a regression test. Prove the test fails on the old code before trusting that it passes. |
| `pr-review` | Reviewing a branch or pull request before merge, as an independent reviewer that did not write the change. Advises; does not approve or merge. |

## How to test a change

Before opening a pull request, run and confirm:
- `shellcheck portvakten.sh`: no warnings
- `./portvakten.sh -f test-auth.log -t 5`: flags 203.0.113.42 and 192.0.2.55
- `./portvakten.sh -f missing.log`: prints an error and exits 1
- `./portvakten.sh -t abc -f test-auth.log`: rejects the non-numeric threshold, exits 1
- `bash tests/event-matching-test.sh`, `bash tests/stats-test.sh`, `bash tests/ipv6-test.sh`, `bash tests/skip-prefix-test.sh`, `bash tests/export-test.sh`, `bash tests/enrich-test.sh`, `bash tests/window-test.sh`, and `bash tests/stress-test.sh --sizes "3000 6000"`: all pass

CI (`.github/workflows/ci.yml`) runs all of these on every pull request, so a red check
blocks the merge. Run them locally first anyway; a reviewer confirms, it does not assume.

A change is acceptable only when shellcheck is clean, the script still flags the
expected IPs, and the error cases still exit with code 1.

## Human-in-the-loop

AI may plan, draft, and review code, but a human verifies every change against the
tests above and approves it before merge. The human is responsible for understanding
the code, not just accepting it.

Each change passes through three roles before it merges:

1. **Author** (AI): drafts the change on a feature branch and opens the pull request.
2. **Reviewer** (a separate AI session, ideally a different model from the author):
   reviews the diff with the `pr-review` skill, runs the checks, and posts findings. The
   reviewer must not be the session that wrote the change, and never merges.
3. **Approver** (the human): reads the review, understands the change, and merges.

The reviewer is advisory. A clean AI review is not approval, and nothing merges on it
alone. An AI never merges its own work or another AI's.
