---
name: pr-review
description: Use when reviewing a branch or pull request before it is merged, as an independent reviewer that did not write the change. Replaces the second-set-of-eyes peer review; it advises, it does not approve or merge.
license: MIT
---

# PR review: an independent second set of eyes

Apply this skill when asked to review a Portvakten branch or pull request before
merge. The goal is the review Ferdinand's AI used to give: catch what the author
missed. You advise; a human still approves and merges.

## Independence comes first

1. You must not be the session that wrote the change. If you drafted this code in
   this conversation, say so and stop: a reviewer cannot review its own work. A
   different model from the author is best (for example review Claude's code from a
   Big Pickle session, or the reverse).
2. Do not trust the pull request's own claims that tests pass or that something is
   safe. Verify it yourself by running it.

## Review procedure

1. **Read what changed.** `git fetch` the branch and read `git diff main...<branch>`.
   Note what the PR says it does, so you can check it does that and nothing more.

2. **Run the gate yourself**, do not just read it:
   - `shellcheck portvakten.sh` (no warnings)
   - `bash tests/event-matching-test.sh`
   - `bash tests/stress-test.sh --sizes "3000 6000"`
   - The AGENTS.md checks: `-f test-auth.log -t 5` flags 203.0.113.42 and 192.0.2.55;
     a missing log and a non-numeric threshold each exit 1.
   CI runs these too, but run them anyway: a reviewer confirms, it does not assume.

3. **Apply the project's review skills to the diff:**
   - `security-review` for any line that parses a log line, username, or other
     attacker-controlled text: anchoring to the real message, multi-match extraction,
     framing and suppression, octet validation, failing safely.
   - `test-with-teeth` for any new or changed test: was it shown to fail on the old
     code? Is the change actually covered, or could it regress with the suite still
     green?

4. **Check the AGENTS.md guardrails:** no secrets, tokens, or real IPs (documentation
   ranges only); the security logic is not weakened; variables are quoted; errors go to
   stderr with a clear message and exit 1; sections are commented in the existing style.

5. **Check scope and honesty:** the change does what the PR says and no more; the AI
   disclosure is present; the description matches the diff.

## Writing the review

Separate blocking issues from nits, and be specific (file and line, with a concrete
failing input where you can show one, as `security-review` asks). End with a plain
verdict:

- **Request changes**, with the blocking issues listed, or
- **Looks good to me**, nits optional, or
- **Needs human judgment**, for anything a reviewer should not decide alone.

Never merge, never approve on the human's behalf, and never weaken a guardrail to make
a check pass. If the branch is clean, say so and hand it back to the human to merge.
