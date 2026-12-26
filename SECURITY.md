# Security Notes

Portvakten is a defensive tool for detecting SSH brute-force activity. These
notes describe its security-relevant behaviour and its limits.

## Log-injection protection
Portvakten reads the source IP only from the trusted `from <ip> port` field of each log line, using an anchored pattern that also validates each IPv4 octet.
Text an attacker controls, such as the username they tried, cannot inject a second IP into the results.

## Scope and limitations
- IPv4 only, by design. IPv6 source addresses are not parsed.
- By default, `Failed password` and `Invalid user ... from` lines are counted;
  `[preauth]` disconnect lines are opt-in via `-p` / `--include-preauth` because
  they are noisy. Successful logins are never counted.
- Portvakten detects and alerts. It does not block or firewall IPs.

## Privacy
Portvakten reads local log files only. It does not send data anywhere.

## Reporting
Found a problem? Please open an issue on this repository.

Title: Add SECURITY.md

Description:

https://github.com/hannangs/portvakten

## Purpose
Adds a `SECURITY.md` that documents Portvakten's security-relevant behaviour
and limitations for operators and contributors.

## Changes
- `SECURITY.md` (new):
  - **Log-injection protection:** source IPs are read only from the anchored
    `from <ip> port` field with IPv4 octet validation, so attacker-controlled
    text (such as a username) cannot inject a fake IP into the results.
  - **Scope and limitations:** IPv4 only by design; detects and alerts only
    (does not block or firewall IPs); by default counts `Failed password` and
    `Invalid user ... from` lines, with noisy `[preauth]` disconnects opt-in via
    `-p` / `--include-preauth`, and never counts successful logins.
  - **Privacy:** reads local log files only and sends data nowhere.
  - **Reporting:** problems can be reported by opening an issue on this
    repository.

## AI use
Innehåll skrivet med hjälp av AI (Claude).

## Testing
Documentation-only change; no code modified.
