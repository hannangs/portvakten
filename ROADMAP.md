# Portvakten Roadmap

Portvakten is a working SSH brute-force detector. This roadmap sequences the planned
work by dependency, so each phase builds on the one before it. Items map to tracked
issues where they exist.

Portvakten is a **detection and visibility** layer: it tells you when a host is being
brute-forced, it does not block the attack (that is fail2ban's job). The goal is to run
it for real as a monitoring layer on top of the actual controls (key-only SSH, patching,
a strong master password). The roadmap is aimed at making it reliable and informative
enough to trust in production.

## Phase 1: Foundation, single-pass parser

Rewrite `extract_ip` and `is_ssh_auth_event` as a single pass (awk, or pure bash with
no per-line subprocess).

- Removes the roughly 30% per-line performance cost of the current approach.
- Consolidates all log-injection and classification logic in one place.
- Exposes the line's timestamp, which Phase 2 depends on.

Everything else builds on this, so it comes first.

## Phase 2: Smarter detection (needs Phase 1)

- **Time-windowed thresholds** (#15): count failures per IP within a sliding window
  (N failures in M minutes), fail2ban style, instead of counting cumulatively.
- **Bounded memory** (#16): age out stale per-IP state so a long `--follow` run keeps
  a flat memory footprint.

These two pair naturally (both need the timestamp), so build them together.

## Phase 3: Traffic statistics and visibility

Summarise the traffic Portvakten already sees. Every count here is an aggregate, so it
is not personal data under GDPR: the IP is read in memory only, the same way the
detector already counts it, and is never stored or printed.

- **Attack-type breakdown**: group attempts by what sshd actually reported, for example
  password failures against existing users, invalid-user attempts (username
  enumeration), and `[preauth]` disconnects (pre-auth scanning). This maps onto MITRE
  T1110 (Brute Force) and needs no new data or dependency, so it is the first piece to
  build. Two related stats fall out for free: the most-guessed usernames (root, admin,
  test, and so on) and how many distinct usernames an attacker tried (a high count is an
  enumeration signal).
- **Country breakdown**: count attempts by the source IP's registered country. To stay
  offline (so no IP is sent to any third party), look the IP up against a local GeoIP
  database (for example MaxMind GeoLite2-Country or the DB-IP lite set) and keep only
  the per-country totals. Two honest limits to document: it reports where the IP is
  registered, which for attacks is often a hosting provider and not the operator; and it
  shows nothing on the RFC 5737 sample logs, so it only becomes meaningful once the Pi
  honeypot is collecting real traffic. It shares the offline-lookup concern with the
  AbuseIPDB work in Phase 4, so the two can share plumbing.

- ~~**Structured export (CSV / TSV / JSON)**~~ (done): `--format csv|tsv|json` emits one
  record per source IP (attempts, per-type breakdown, flagged) on stdout with no banner,
  so the data can go into a spreadsheet, a SIEM, or a map. `--skip-private` and
  `--skip-prefix` still shape what is exported. XLSX is deferred (it needs a library, not
  pure Bash); a one-line `--format csv | ...` into a converter covers it in the meantime.

- ~~**AbuseIPDB enrichment**~~ (done): `--enrich` looks up each flagged IP on AbuseIPDB
  and adds its abuse score, report count and country to the report and the export.
  Opt-in and one-time; needs `jq` and an `ABUSEIPDB_API_KEY` env var. The network call
  sits behind a `PV_ABUSE_FETCH` hook so the tests run offline. GeoIP/country breakdown
  is the natural next piece and can reuse this plumbing.

Build the attack-type breakdown first (local, demoable immediately); pair the country
breakdown with the honeypot, when there is real data to point it at.

## Phase 4: Enrichment and reach

- **AbuseIPDB reputation** (#4): enrich flagged IPs with an external reputation lookup.
- ~~**IPv6 support**~~ (done): both IPv4 and IPv6 sources are detected, filtered by
  `--skip-private` (link-local, unique-local, loopback), and counted in the stats.
- ~~**`--skip-prefix <cidr>` own-network filter**~~ (done): drop sources inside an
  operator-named IPv4 or IPv6 CIDR. Needed because IPv6 has no NAT, so your own devices
  have globally routable addresses in a public `/64` that `--skip-private` cannot know
  is yours. A natural follow-up is accepting several prefixes at once (home `/64` plus a
  VPN range).

## Phase 5: Productionizing

- A **systemd service unit** so follow mode runs as a managed, restart-on-crash service.
- **Alerting / notifications**: turn a detection into something you actually find out
  about, by email, a push (for example ntfy), or writing to syslog so existing monitoring
  picks it up. Today it only prints to the terminal.
- A **GitHub Actions CI pipeline** running the security checks (shellcheck and the test
  suites) on every pull request.

## Cross-cutting (ongoing)

- **Agent Skills** in `.opencode/skills/` steer how AI reviews and tests code
  (`security-review`, `test-with-teeth`).
- **Real-log testing**: validate against live `auth.log` from an internet-exposed,
  hardened host to see real brute-force traffic. Only documentation IP ranges go in the
  repo; real attacker IPs are personal data under GDPR and stay out of version control.
