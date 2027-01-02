# Portvakten Roadmap

Portvakten is a working SSH brute-force detector. This roadmap sequences the planned
work by dependency, so each phase builds on the one before it. Items map to tracked
issues where they exist.

Portvakten is a **detection and visibility** layer: it tells you when a host is being
brute-forced, it does not block the attack (that is fail2ban's job). The goal is to run
it for real as a monitoring layer on top of the actual controls (key-only SSH, patching,
a strong master password). The roadmap is aimed at making it reliable and informative
enough to trust in production.

## Phase 1: Foundation, single-pass parser (done)

Done: `extract_ip` and `is_ssh_auth_event` are a single awk pass, with no per-line
subprocess.

- Removed the roughly 30% per-line performance cost of the old approach.
- Consolidated all log-injection and classification logic in one place.
- Exposes the line's data in one pass, which the later phases build on.

Everything else builds on this, so it came first.

## Phase 2: Smarter detection (needs Phase 1)

- ~~**Time-windowed thresholds**~~ (#15, done): `--window <minutes>` flags an IP for more
  than `--threshold` events within a sliding window, instead of cumulatively, using a
  per-IP ring of the last `threshold+1` event timestamps, with a mawk-safe epoch
  calculation (no `mktime`).
- ~~**Bounded memory**~~ (#16, done): with `--window` in `--follow`, stale per-IP state is
  aged out so a long run keeps a flat memory footprint.
- ~~**Timestamp format support**~~ (done): `--window` auto-detects both timestamp styles
  sshd logs use, ISO 8601 and traditional BSD syslog (`Jan  2 10:00:01`), per line. The
  traditional style has no year, so the host's current year is assumed, with a future-dated
  line read as the previous year's to keep a log that spans New Year in order.

All done, built together as the roadmap planned (all needed the timestamp). The one-time
scan's cumulative detection, stats and exports never read the timestamp, so they work on any
log format regardless of date style; only `--window` parses it.

## Phase 3: Traffic statistics and visibility

Summarise the traffic Portvakten already sees. Every count here is an aggregate, so it
is not personal data under GDPR: the IP is read in memory only, the same way the
detector already counts it, and is never stored or printed.

- ~~**Attack-type breakdown**~~ (done, in `--stats`): group attempts by what sshd actually reported, for example
  password failures against existing users, invalid-user attempts (username
  enumeration), and `[preauth]` disconnects (pre-auth scanning). This maps onto MITRE
  T1110 (Brute Force) and needs no new data or dependency, so it is the first piece to
  build. Two related stats fall out for free: the most-guessed usernames (root, admin,
  test, and so on) and how many distinct usernames an attacker tried (a high count is an
  enumeration signal).
- ~~**Country breakdown**~~ (partly done): with `--enrich`, `--stats` and `--format json`
  now group the flagged IPs by country (attempts and IP count per country, busiest first),
  built from the AbuseIPDB country data. Still open: a fully offline version that needs no
  `--enrich`, looking the IP up against a local GeoIP database (for example MaxMind
  GeoLite2-Country or the DB-IP lite set). Two honest limits to document for that: it
  reports where the IP is registered, which for attacks is often a hosting provider and
  not the operator; and it shows nothing on the RFC 5737 sample logs, so it only becomes
  meaningful against real honeypot traffic.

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

The attack-type breakdown and the enrichment-based country breakdown are done; a fully
offline GeoIP country lookup (above) is the remaining Phase 3 item.

## Phase 4: Enrichment and reach

- ~~**AbuseIPDB reputation**~~ (#4, done): `--enrich` looks up flagged IPs on AbuseIPDB (see Phase 3).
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
- ~~**GitHub Actions CI pipeline**~~ (done): shellcheck and all the test suites run on
  every pull request.

## Cross-cutting (ongoing)

- **Agent Skills** in `.opencode/skills/` steer how AI reviews and tests code
  (`security-review`, `test-with-teeth`).
- **Real-log testing**: validate against live `auth.log` from an internet-exposed,
  hardened host to see real brute-force traffic. Only documentation IP ranges go in the
  repo; real attacker IPs are personal data under GDPR and stay out of version control.
