---
name: test-with-teeth
description: Use when writing or reviewing tests, especially a regression test for a bug fix. Ensures a test can actually fail before you trust that it passes.
license: MIT
---

# Tests with teeth: prove the test can fail before you trust it

A test that passes tells you nothing on its own. A test that *cannot* fail is
worthless (toothless): it will pass on broken code too. Before you trust a test,
prove it has teeth.

## The rule

A regression test must be shown to FAIL on the broken (old) code before you accept
that it PASSES on the fixed code.

## Procedure for a bug-fix regression test

1. Write the test that reproduces the bug.
2. Run it against the old, unfixed code (or deliberately broken code) and confirm it
   **fails**. If it passes here, the test is toothless; rewrite it until it fails.
3. Apply the fix.
4. Run the test again and confirm it **passes**.
5. Only now is the test trustworthy. Keep it in the suite.

## Do not trust a self-review of a test

An AI, or a human, reading a test and judging that it "looks correct" is not enough.
The only proof a test works is running it against code the fix was meant to repair.
Run it; do not just read it.

## In this project

Every injection and suppression fix in Portvakten shipped with a regression test
(event-matching cases 3b through 3e, and 4b) that was confirmed to fail on the
version before its fix. Follow the same pattern for any new fix.
