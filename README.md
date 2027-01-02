# Portvakten

An SSH brute-force detector written in Bash. Portvakten reads a log file, counts
failed SSH logins per IP address, and flags the ones that exceed a threshold - a
simple way to spot brute-force attacks against SSH.

## Purpose and goals

Servers with SSH open to the internet face constant automated login attempts
(brute force). The log files are long and hard to read by hand. Portvakten
automates the analysis: it finds the IP addresses responsible for an unusual
number of failed attempts, so an administrator can quickly see which ones are
suspected attackers. Maps to MITRE ATT&CK T1110 (Brute Force).

## Flowchart

```mermaid
flowchart TD
    A["Read log (whole file, or tail -F with --follow)"] --> B{"sshd auth line?"}
    B -->|no| X["skip line"]
    B -->|yes| C{"successful login?"}
    C -->|yes| X
    C -->|no| D["Classify: Failed password / Invalid user / preauth (with -p)"]
    D --> E["Extract source IP from the 'from IP port' field<br/>(log-injection guard; validate IPv4 / IPv6)"]
    E --> F{"private range or --skip-prefix match?"}
    F -->|yes| X
    F -->|no| G["Count attempts per IP"]
    G --> H{"over threshold?"}
    H -->|no| K["counted, not flagged"]
    H -->|yes| I["Flag as suspected attacker"]
    I --> O["Report: flagged list, --stats, or --format csv/tsv/json"]
    O --> P["Optional --enrich: AbuseIPDB score, reports,<br/>country + country breakdown"]
    O --> N["Detection and visibility only: no blocking<br/>(pair with fail2ban for prevention)"]

    classDef core fill:#cfe3ff,stroke:#3b6fb0,color:#08203a;
    classDef opt fill:#fff2cc,stroke:#b38f00,color:#3a2f00;
    classDef note fill:#eeeeee,stroke:#999999,color:#333333;
    class A,B,C,D,E,F,G,H,I,K,O core;
    class P opt;
    class N note;
```

Blue is the core detection path, yellow is the optional AbuseIPDB enrichment.
Portvakten detects and reports; it does not block the attack (that is fail2ban's job).

## System requirements, installation and usage

**Requirements:** Linux with Bash and awk (mawk or gawk; `--follow` also uses `tail -F`). Runs as a normal user.

**Installation:**
```bash
git clone https://github.com/hannangs/portvakten.git
cd portvakten
chmod +x portvakten.sh
```

**Usage:**
```bash
# Analyse a log file with threshold 5
./portvakten.sh -f test-auth.log -t 5

# Include [preauth] disconnect lines (noisier)
./portvakten.sh -f /var/log/auth.log -t 5 --include-preauth

# Defaults: /var/log/auth.log and threshold 5
./portvakten.sh

# Help and version
./portvakten.sh --help
./portvakten.sh --version
```

### Counted SSH auth events

Both one-time mode and `--follow` feed every line through the same matching rules (one single-pass awk engine), so they can never drift:

- **By default:** lines containing `Failed password` (password failures) and lines
  containing `Invalid user ` together with ` from ` (invalid-user attempts).
- **With `-p` / `--include-preauth`:** additionally lines containing `[preauth]`
  that have the `from <ip> port` field, such as
  `Received disconnect from <ip> port ... [preauth]` and
  `Disconnected from <ip> port ... [preauth]`.
- **Never counted:** successful logins (`Accepted password`, `Accepted publickey`).

**One attempt = one matched auth-event line** that yields an IPv4 or IPv6 source
from the real `from <ip> port` field (the unchanged log-injection guard). Only lines with
that `from <ip> port` structure are counted; lines without it are skipped, even
if they match an auth event above. Per-connection/PID de-duplication is out of
scope: a single connection can produce several counted lines.

**False-positive trade-off:** `[preauth]` disconnect lines are noisy. Legitimate
clients that drop mid-handshake, health checks and NAT gateways can generate many
disconnects from one IP and cross the threshold. Keep `--include-preauth` off
unless you accept that extra noise; it is off by default.

### Real-time monitoring

Watch a log file for new SSH auth events and alert as an IP crosses the threshold.
Use `Ctrl+C` to stop. Add `--include-preauth` to also monitor pre-auth disconnects.

```bash
./portvakten.sh -f /var/log/auth.log -t 5 --follow
./portvakten.sh -f /var/log/auth.log -t 5 --follow --include-preauth
```

![Live monitoring alert](example-run_follow.png)

## Flags

| Flag | Long form | Description | Default |
|---|---|---|---|
| `-f` | `--file` | Log file to analyse | `/var/log/auth.log` |
| `-t` | `--threshold` | Matched auth-event lines before an alert | `5` |
| | `--window <minutes>` | Flag an IP for more than `--threshold` events within a sliding window of this many minutes, instead of cumulatively (reads ISO 8601 or traditional syslog timestamps) | off |
| `-w` | `--follow` | Watch the log in real time with tail -F; Ctrl+C to stop | off |
| `-p` | `--include-preauth` | Also count `[preauth]` disconnect lines (noisy) | off |
| `-s` | `--stats` | Print a statistics summary instead of the alert list (one-time mode) | off |
| | `--skip-private` | Ignore private/LAN source IPs (IPv4 10.x, 172.16-31.x, 192.168.x, 127.x, 169.254.x; IPv6 `::1`, `fe80::/10`, `fc00::/7`) | off |
| | `--skip-prefix <cidr>` | Ignore source IPs inside a CIDR you specify (IPv4 or IPv6), e.g. your own home IPv6 `/64` | off |
| | `--format <fmt>` | Output format: `text` (default), `csv`, `tsv` or `json` for export (one-time mode) | `text` |
| | `--enrich` | Look up each flagged IP on AbuseIPDB and add its abuse score, report count and country (one-time; needs `jq` and an API key) | off |
| `-v` | `--version` | Show version and exit | |
| `-h` | `--help` | Show help text and exit | |

Invalid input (missing file, non-numeric threshold, unknown flag) prints a clear
error message to stderr and exits with code 1 - no uncontrolled crashes.

## Time-windowed detection

By default Portvakten counts cumulatively: an IP is flagged once its total matched events
exceed the threshold, however long that takes. `--window <minutes>` switches to a sliding
window, so an IP is flagged only when more than `--threshold` events fall within that many
minutes (fail2ban style). This catches real bursts and ignores a slow, harmless trickle
that would eventually cross a cumulative count.

```bash
# Flag an IP that makes more than 5 attempts within any 10-minute span.
./portvakten.sh -f /var/log/auth.log -t 5 --window 10
```

It reads the timestamp at the start of each line and understands both styles sshd logs
appear with: ISO 8601 (`2027-01-02T10:00:01+01:00`), which modern rsyslog writes, and
traditional BSD syslog (`Jan  2 10:00:01`), still the default on many systems. The style is
detected per line, so a log in either format (but not a log that mixes them) works without
a flag. The traditional style carries no year, so Portvakten assumes the host's current
year, reading a date more than a day in the future as the previous year's (which keeps a
log that spans New Year in order); it carries no timezone either, so its times are read as
the local wall clock, which is fine because the window only measures spans between them. For
ISO the timestamp's shape is validated, not its calendar values, so a well-formed but
nonsensical date (say, month 99) is taken at face value, and a line whose timestamp cannot
be parsed at all is still counted but is skipped for windowing. It
works in every mode (`--stats`, `--format`, `--enrich`, and `--follow`), and in `--follow`
it also keeps memory flat by ageing out IPs with no recent activity, so an IP that falls
quiet for longer than the window and then bursts again is alerted again. The window assumes
the log is in chronological order, as `auth.log` and `--follow` both are.

## Statistics

`--stats` turns a whole log into a full report: the flagged attackers, plus total
attempts, unique source IPs, how many crossed the threshold, a breakdown by attack
type (failed-password vs invalid-user vs pre-auth), and the most-guessed usernames.
Usernames are counted once per guess (from the invalid-user line, or a failed-password
line for a real account), so nonexistent and existing accounts are weighted the same.
It is a one-time report, so it cannot be combined with `--follow`.

`--skip-private` drops source IPs in the private, loopback and link-local ranges.
On an internet-facing honeypot a real attacker is never on one of those, so this
removes your own LAN and admin traffic from both detection and the stats, leaving
only the outside world.

```bash
./portvakten.sh -f /var/log/auth.log -t 5 -p --stats --skip-private
```

`--skip-prefix <cidr>` drops source IPs inside a CIDR you name, for either family.
It exists because of a quirk of IPv6: with no NAT, your own devices have globally
routable addresses, so your home network sits in a public `/64` that `--skip-private`
cannot know is yours. Point `--skip-prefix` at that `/64` and your own IPv6 traffic
stops showing up as an attacker, the same way `192.168.x` does under `--skip-private`.
The value is validated as a CIDR up front, and a prefix only ever filters its own
family, so an IPv4 prefix never affects IPv6 sources or vice versa. Host bits are
masked off, so `203.0.113.42/24` behaves as `203.0.113.0/24`; use `/32` (or `/128`
for IPv6) when you mean a single host.

```bash
# Your ISP gave you 2001:db8:abcd:1234::/64; drop your own devices in it.
./portvakten.sh -f /var/log/auth.log -t 5 --stats --skip-prefix 2001:db8:abcd:1234::/64
```

## Export (CSV / TSV / JSON)

`--format csv`, `--format tsv` or `--format json` turns the one-time analysis into a
machine-readable export on stdout, with no banner, for a spreadsheet, a SIEM, or a map.
Every source IP becomes one record with its attempt count, the per-type breakdown, and
whether it crossed the threshold:

```
ip,attempts,failed,invalid,preauth,flagged
203.0.113.42,350,0,342,8,true
198.51.100.7,4,2,1,1,false
```

The JSON form wraps the same per-IP records in a `summary` and `attack_types` envelope.
All the usual filters still apply, so `--skip-private` and `--skip-prefix` shape what is
exported. A structured `--format` takes precedence over `--stats` (you get the records,
not the text report). Records are emitted in no particular order, so pipe through `sort`
if you want them ranked, keeping the header on top:

```bash
./portvakten.sh -f /var/log/auth.log -t 5 --format json > attackers.json
# busiest first, header preserved:
./portvakten.sh -f /var/log/auth.log -t 5 --format csv \
  | { IFS= read -r h; printf '%s\n' "$h"; sort -t, -k2,2nr; }
```

## AbuseIPDB enrichment

`--enrich` looks up each flagged IP on [AbuseIPDB](https://www.abuseipdb.com/) and adds
its abuse confidence score, total report count and country to the report and to the
json/csv/tsv export. It turns "18 flagged IPs" into "18 flagged IPs, most already
reported thousands of times":

```
[!] Suspected attacker: 103.170.122.68  (350 attempts)  [abuse 100%, 1523 reports, NL]
```

It is opt-in and one-time (not usable with `--follow`). To use it you need:

- **`jq`** installed, to parse AbuseIPDB's JSON (`apt install jq`).
- **An API key** in the `ABUSEIPDB_API_KEY` environment variable. Get a free key at
  abuseipdb.com; the free tier allows 1000 checks/day, and `--enrich` only looks up the
  flagged IPs, so a normal run is well within it. The key is read only from the
  environment, never a flag or a file, so it is never committed.

```bash
export ABUSEIPDB_API_KEY=your_key_here
./portvakten.sh -f /var/log/auth.log -t 5 -p --stats --enrich
```

With `--stats` or `--format json`, `--enrich` also groups the flagged IPs by country, so
you can see where the traffic concentrates (busiest country first):

```
[*] Flagged by country:
    RO: 300 attempts from 5 IPs
    CN: 120 attempts from 2 IPs
```

**Privacy note:** enrichment sends each flagged IP to AbuseIPDB over the network. That is
the point of the lookup, but it does mean the attacker IPs leave the machine; the default
(offline) behaviour is unchanged when `--enrich` is not given. A lookup that fails (no
network, rate limit, bad key) is shown as `[abuse: lookup failed]` and leaves the rest of
the run intact.

## Example run

One-time scan (`demo.png`):

![Portvakten running](demo.png)

Portvakten flags IP addresses over the threshold, most attempts first. The IP is
taken from after "from" in the log line, which protects against log injection (an
attacker using another IP as the username).

## Testing

The test suites live in `tests/` and all run on every pull request via CI
(`.github/workflows/ci.yml`), alongside `shellcheck`. They use RFC 5737 / RFC 3849
documentation IP ranges only, never real addresses, and clean up their temp files:

- `event-matching-test.sh`: event selection, successful-login exclusion, and the log-injection guard.
- `stats-test.sh`: the `--stats` report (totals, attack types, top usernames) and `--skip-private`.
- `ipv6-test.sh`: IPv6 detection, validation, and filtering.
- `skip-prefix-test.sh`: `--skip-prefix` CIDR matching for both families.
- `export-test.sh`: the `--format csv/tsv/json` export.
- `enrich-test.sh`: `--enrich` (AbuseIPDB) and the country breakdown, via an offline stub (needs `jq`; no network or API key).
- `window-test.sh`: `--window` sliding-window detection with ISO 8601 timestamps (window vs cumulative, the exact edge, un-parseable stamps, validation).
- `syslog-test.sh`: traditional BSD syslog timestamp parsing under `--window` (auto-detection, the New Year rollover, padded days), with a mutant check for teeth.
- `stress-test.sh`: a large synthetic log (50,000 lines by default), timing each run and checking every attacker IP is flagged with its exact count while normal and injected IPs are not.

```bash
bash tests/event-matching-test.sh
bash tests/stats-test.sh
bash tests/ipv6-test.sh
bash tests/skip-prefix-test.sh
bash tests/export-test.sh
bash tests/enrich-test.sh
bash tests/window-test.sh
bash tests/syslog-test.sh
./tests/stress-test.sh
```

The stress test also takes a size: `./tests/stress-test.sh -n 100000 -t 5` (or
`STRESS_LINES` / `STRESS_THRESHOLD`), and `--sizes "10000 100000"` runs the full
generate, detect and assert cycle at several sizes with a size to run-time summary.
