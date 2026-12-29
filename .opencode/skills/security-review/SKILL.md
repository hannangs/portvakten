---
name: security-review
description: Use when writing or reviewing code that parses log lines, usernames, or any other attacker-controlled text. Checks for the log-injection bug class, where attacker-controlled input is trusted as structure.
license: MIT
---

# Security review: don't trust attacker-controlled text as structure

Apply this skill whenever a change reads or parses a log line, or any input where
part of the content is attacker-controlled, especially sshd auth logs.

## The core rule

In an sshd log line, only the fields sshd writes itself are trustworthy. Everything
an attacker can influence is not: the username, the authenticating-user string, and
the disconnect reason. Attacker-controlled text must never change a parsing or
classification decision.

The real message always begins right after the first `sshd[pid]: ` prefix. Decide
from that message, not from the whole raw line.

## Reviewer checklist

1. **No unanchored substring tests on attacker text.**
   A check like `[[ "$line" == *"Received disconnect"* ]]` can be defeated by
   planting that keyword inside a username. Strip to the message after the first
   `sshd[pid]: ` and match on the message prefix instead.

2. **Guard against multiple matches when extracting a field.**
   A line can contain more than one `from <IP> port`. A crafted username or
   disconnect reason can plant a fake one. Pick the real field from sshd's fixed
   structure (which match is the real source depends on the line type), never a
   blind "first" or "last" match.

3. **Check both attack directions.**
   - Framing: can an attacker make a fake IP get flagged, by planting a
     `from <fake-IP> port` in text they control?
   - Suppression: can an attacker make a real attempt not count, for example by
     planting an "Accepted ..." string so a success-exclusion skips the line?

4. **Validate ranges.** IPv4 octets must be 0-255; reject malformed input.

5. **Fail safely, not silently.** Bad input exits with a clear error and a non-zero
   exit code, never a crash or a silent hang.

## When you find an issue

Reproduce it with a concrete crafted log line first, then fix it, then lock it down
with a regression test. See the `test-with-teeth` skill.
