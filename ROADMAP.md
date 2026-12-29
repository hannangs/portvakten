# Portvakten Roadmap

Portvakten is a working SSH brute-force detector. This roadmap sequences the planned
work by dependency, so each phase builds on the one before it. Items map to tracked
issues where they exist.

## Phase 1 — Foundation: single-pass parser

Rewrite `extract_ip` and `is_ssh_auth_event` as a single pass (awk, or pure bash with
no per-line subprocess).

- Removes the roughly 30% per-line performance cost of the current approach.
- Consolidates all log-injection and classification logic in one place.
- Exposes the line's timestamp, which Phase 2 depends on.

Everything else builds on this, so it comes first.

## Phase 2 — Smarter detection (needs Phase 1)

- **Time-windowed thresholds** (#15): count failures per IP within a sliding window
  (N failures in M minutes), fail2ban style, instead of counting cumulatively.
- **Bounded memory** (#16): age out stale per-IP state so a long `--follow` run keeps
  a flat memory footprint.

These two pair naturally (both need the timestamp), so build them together.

## Phase 3 — Enrichment and reach

- **AbuseIPDB reputation** (#4): enrich flagged IPs with an external reputation lookup.
- **IPv6 support** alongside the current IPv4-only parsing.

## Phase 4 — Productionizing

- A **systemd service unit** so follow mode runs as a managed, restart-on-crash service.
- A **GitHub Actions CI pipeline** running the security checks (shellcheck and the test
  suites) on every pull request.

## Cross-cutting (ongoing)

- **Agent Skills** in `.opencode/skills/` steer how AI reviews and tests code
  (`security-review`, `test-with-teeth`).
- **Real-log testing**: validate against live `auth.log` from an internet-exposed,
  hardened host to see real brute-force traffic. Only documentation IP ranges go in the
  repo; real attacker IPs are personal data under GDPR and stay out of version control.
