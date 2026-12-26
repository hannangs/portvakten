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
